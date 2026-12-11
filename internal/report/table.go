package report

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/policy"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
	"github.com/Dany-Pereira/bindscope/internal/scan"
)

const (
	maxNameCell = 28
	ansiReset   = "\x1b[0m"
)

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + ansiReset
}

func (p palette) bold(s string) string { return p.wrap("1", s) }
func (p palette) dim(s string) string  { return p.wrap("2", s) }

func (p palette) severity(s scan.Severity, text string) string {
	switch s {
	case scan.SeverityCritical:
		return p.wrap("1;31", text)
	case scan.SeverityHigh:
		return p.wrap("31", text)
	case scan.SeverityMedium:
		return p.wrap("33", text)
	case scan.SeverityLow:
		return p.wrap("36", text)
	default:
		return p.wrap("2", text)
	}
}

func (p palette) unknown(text string) string {
	if strings.Contains(text, "UNKNOWN") {
		return p.wrap("35", text)
	}
	return text
}

// Table writes the human-readable report. color enables ANSI styling.
func Table(w io.Writer, r *scan.Report, m Meta, color bool) error {
	p := palette{on: color}
	var b strings.Builder

	fmt.Fprintf(&b, "%s %s  snapshot of %s at %s\n\n", p.bold("bindscope"), m.Version,
		Terminal(m.Host, 64), m.Time.UTC().Format(time.RFC3339))
	writeVisibility(&b, r, p)

	if len(r.Findings) == 0 {
		b.WriteString("\nNo TCP listeners and no published TCP ports found in this network namespace.\n")
	} else {
		b.WriteString("\n")
		writeRows(&b, r, p)
	}
	writeSummary(&b, r, m, p)
	_, err := io.WriteString(w, b.String())
	return err
}

func writeVisibility(b *strings.Builder, r *scan.Report, p palette) {
	b.WriteString(p.bold("VISIBILITY") + "\n")
	line := func(label, value string) {
		fmt.Fprintf(b, "  %-14s %s\n", label, value)
	}

	user := fmt.Sprintf("uid %d (not root: other users' sockets cannot be attributed)", r.EUID)
	if r.Root {
		user = "uid 0 (root)"
	}
	line("user", user)
	ns := r.NetNS
	if ns == "" {
		ns = "UNKNOWN (ns_unreadable)"
	}
	line("namespace", Terminal(ns, 64)+"; only this network namespace is covered")

	var tables []string
	for _, t := range r.Tables {
		tables = append(tables, fmt.Sprintf("%s %s (%d listening)", t.Proto, statusOf(r, t.Proto), t.Listening))
	}
	tables = append(tables, fmt.Sprintf("skipped lines %d", r.SkippedLines()))
	line("kernel tables", strings.Join(tables, ", "))

	for _, s := range r.Sources {
		switch s.Name {
		case "processes":
			v := s.Status
			if s.Detail != "" {
				v += ": " + s.Detail
			}
			if s.Reason != "" {
				v += " (" + s.Reason + ")"
			}
			line("processes", v)
		case "engine":
			line("engine", engineLine(r.Engine))
		}
	}

	switch {
	case !r.BindV6Only.Known:
		line("bindv6only", "UNKNOWN ("+r.BindV6Only.Reason+")")
	case r.BindV6Only.Value == 0:
		line("bindv6only", "0 (IPv6 wildcard sockets accept IPv4 unless they set IPV6_V6ONLY)")
	default:
		line("bindv6only", "1 (IPv6 wildcard sockets are IPv6-only unless they clear IPV6_V6ONLY)")
	}

	if len(r.Unknown) == 0 {
		line("unknown", "none: every column was observed")
	} else {
		var parts []string
		for _, u := range r.Unknown {
			parts = append(parts, fmt.Sprintf("%s on %d row(s) (%s)", strings.ToUpper(u.Column), u.Rows, u.Reason))
		}
		line("unknown", strings.Join(parts, "; "))
	}
	if r.PolicyUsed {
		line("policy", Terminal(r.PolicyFile, 80))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(b, "  %s %s\n", p.dim("note"), Terminal(n, 512))
	}
}

func statusOf(r *scan.Report, proto string) string {
	for _, s := range r.Sources {
		if s.Name == proto {
			if s.Reason != "" {
				return s.Status + " (" + s.Reason + ")"
			}
			return s.Status
		}
	}
	return "unknown"
}

func engineLine(e scan.EngineInfo) string {
	switch e.Status {
	case engine.StatusOK:
		fix := map[string]string{"fixed": "loopback L2 fix present", "not_fixed": "older than 28.0.0", "unknown": "version unparseable"}[e.LoopbackL2Fix]
		return fmt.Sprintf("ok: version %s, API %s, %d published TCP port(s), %s, %s",
			Terminal(e.Version, 32), Terminal(e.APIVersion, 16), e.Published, fix, Terminal(e.SocketPath, 64))
	case engine.StatusDisabled:
		return "off (--docker off): published ports without a userland proxy are not visible"
	case engine.StatusAbsent:
		return "absent: no engine socket at the default rootful path"
	default:
		return "UNKNOWN (" + e.Reason + "): " + Terminal(e.SocketPath, 64)
	}
}

type row struct {
	cells []string
	sev   scan.Severity
	notes []string
}

var headers = []string{"PORT", "PROTO", "BIND", "SCOPE", "PROCESS", "SOURCE", "SEVERITY", "VERDICT"}

func writeRows(b *strings.Builder, r *scan.Report, p palette) {
	rows := make([]row, 0, len(r.Findings))
	for _, f := range r.Findings {
		rw := row{sev: f.Severity, cells: []string{
			strconv.Itoa(int(f.Port)),
			string(f.Proto),
			Terminal(f.AddrText, 45),
			scopeCell(f),
			processCell(f),
			sourceCell(f),
			strings.ToUpper(f.Severity.String()),
			f.Verdict,
		}}
		if f.Action != "" {
			rw.notes = append(rw.notes, "action: "+f.Action)
		}
		if f.Caveat != "" {
			rw.notes = append(rw.notes, "caveat: "+f.Caveat)
		}
		if f.Policy.Status == policy.StatusViolation {
			rw.notes = append(rw.notes, "policy violation: "+Terminal(f.Policy.Detail, 160))
		} else if f.Policy.Status == policy.StatusAllowed {
			rw.notes = append(rw.notes, "policy: allowed by "+f.Policy.Detail)
		}
		rows = append(rows, rw)
	}

	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, rw := range rows {
		for i, c := range rw.cells {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}

	var hdr []string
	for i, h := range headers {
		hdr = append(hdr, pad(h, widths[i], i == len(headers)-1))
	}
	b.WriteString(p.bold(strings.Join(hdr, "  ")) + "\n")
	indent := strings.Repeat(" ", widths[0]+2)
	for _, rw := range rows {
		cells := make([]string, len(rw.cells))
		for i, c := range rw.cells {
			padded := pad(c, widths[i], i == len(rw.cells)-1)
			switch i {
			case 6, 7:
				cells[i] = p.severity(rw.sev, padded)
			case 4, 5:
				cells[i] = p.unknown(padded)
			default:
				cells[i] = padded
			}
		}
		b.WriteString(strings.Join(cells, "  ") + "\n")
		for _, n := range rw.notes {
			b.WriteString(indent + p.dim("-> ") + n + "\n")
		}
	}
}

func pad(s string, w int, last bool) string {
	if last {
		return s
	}
	n := utf8.RuneCountInString(s)
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}

func scopeCell(f scan.Finding) string {
	if f.Scope == "" {
		for _, u := range f.Unknowns {
			if u.Field == "address" {
				return "UNKNOWN (" + u.Reason + ")"
			}
		}
		return "UNKNOWN (unclassified)"
	}
	s := string(f.Scope)
	if f.V4Mapped {
		s += " (v4-mapped)"
	}
	if f.Proto == procfs.ProtoTCP6 && f.Scope == procfs.ScopeWildcard && f.DualStack == scan.DualStackDefault {
		s += " (v4+v6)"
	}
	return s
}

func processCell(f scan.Finding) string {
	if !f.SocketObserved {
		return "no socket (NAT)"
	}
	if r := f.ProcessUnknown(); r != "" {
		return "UNKNOWN (" + r + ")"
	}
	if len(f.Processes) == 0 {
		return "UNKNOWN (owner_not_found)"
	}
	first := f.Processes[0]
	name := Terminal(first.Name, maxNameCell)
	if first.Name == "" {
		name = "UNKNOWN (" + first.NameReason + ")"
	}
	cell := fmt.Sprintf("%s (%d)", name, first.PID)
	if extra := len(f.Processes) - 1; extra > 0 {
		cell += fmt.Sprintf(" +%d", extra)
	}
	return cell
}

func sourceCell(f scan.Finding) string {
	switch {
	case f.Published && len(f.Containers) > 0:
		cell := "container:" + Terminal(f.Containers[0].Name, maxNameCell)
		if extra := len(f.Containers) - 1; extra > 0 {
			cell += fmt.Sprintf(" +%d", extra)
		}
		return cell
	case f.Published:
		return "container:UNKNOWN (" + f.SourceUnknown() + ")"
	case f.SourceUnknown() != "":
		return "UNKNOWN (" + f.SourceUnknown() + ")"
	default:
		return "host"
	}
}

func writeSummary(b *strings.Builder, r *scan.Report, m Meta, p palette) {
	counts := map[scan.Severity]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	var parts []string
	for s := scan.SeverityCritical; s >= scan.SeverityInfo; s-- {
		parts = append(parts, p.severity(s, fmt.Sprintf("%d %s", counts[s], s)))
	}
	fmt.Fprintf(b, "\n%s %s", p.bold("SUMMARY"), strings.Join(parts, ", "))
	if r.PolicyUsed {
		fmt.Fprintf(b, "; policy violations %d", r.Violations())
	}
	fmt.Fprintf(b, "; fail-on %s", m.FailOn)
	if m.Strict {
		b.WriteString("; strict")
	}
	fmt.Fprintf(b, "; exit %d\n", m.ExitCode)
}

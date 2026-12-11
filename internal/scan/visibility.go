package scan

import (
	"fmt"
	"sort"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
)

func tableDiags(ts []procfs.TableStats) []TableDiag {
	out := make([]TableDiag, 0, len(ts))
	for _, t := range ts {
		out = append(out, TableDiag{
			Proto: string(t.Proto), Lines: t.Lines, Listening: t.Listening,
			Malformed: t.Malformed, PortZero: t.PortZero, Truncated: t.Truncated,
		})
	}
	return out
}

func engineInfo(s engine.Snapshot) EngineInfo {
	ei := EngineInfo{
		Status: s.Status, Reason: s.Reason, SocketPath: s.SocketPath,
		Version: s.Version, APIVersion: s.APIVersion, UDPPublished: s.UDPPublished,
		LoopbackL2Fix: "unknown",
	}
	if s.Status == engine.StatusOK {
		if fixed, known := engine.LoopbackL2Fixed(s.Version); known {
			ei.LoopbackL2Fix = map[bool]string{true: "fixed", false: "not_fixed"}[fixed]
		}
		for _, c := range s.Containers {
			ei.Published += len(c.Ports)
		}
	}
	return ei
}

func sources(in Input, r *Report) []Source {
	var out []Source
	for _, t := range in.Tables {
		out = append(out, Source{Name: string(t.Proto), Status: t.Status, Reason: t.Reason})
	}

	ps := Source{Name: "processes", Status: procfs.StatusOK}
	unresolved := 0
	for _, f := range r.Findings {
		if f.ProcessUnknown() != "" || f.unknown("process_name") != "" {
			unresolved++
		}
	}
	switch {
	case in.Owners.Err != "":
		ps.Status, ps.Reason = procfs.StatusError, in.Owners.Err
	case unresolved > 0:
		ps.Status = procfs.StatusPartial
		ps.Reason = dominantProcessReason(r.Findings)
		ps.Detail = fmt.Sprintf("%d of %d sockets attributed", attributed(r.Findings), observed(r.Findings))
	}
	out = append(out, ps)

	es := Source{Name: "engine", Status: in.Engine.Status, Reason: in.Engine.Reason}
	if in.Engine.Status == engine.StatusDisabled {
		es.Reason = "docker_off"
	}
	out = append(out, es)

	bs := Source{Name: "bindv6only", Status: procfs.StatusOK}
	if !in.BindV6Only.Known {
		bs.Status, bs.Reason = procfs.StatusPartial, in.BindV6Only.Reason
		if !hasTCP6Wildcard(r.Findings) {
			// Only tcp6 wildcard rows need the setting.
			bs.Status = procfs.StatusAbsent
		}
	}
	out = append(out, bs)
	return out
}

func attributed(fs []Finding) int {
	n := 0
	for _, f := range fs {
		if f.SocketObserved && len(f.Processes) > 0 && f.ProcessUnknown() == "" {
			n++
		}
	}
	return n
}

func observed(fs []Finding) int {
	n := 0
	for _, f := range fs {
		if f.SocketObserved {
			n++
		}
	}
	return n
}

func hasTCP6Wildcard(fs []Finding) bool {
	for _, f := range fs {
		if f.Proto == procfs.ProtoTCP6 && f.Scope == procfs.ScopeWildcard {
			return true
		}
	}
	return false
}

func dominantProcessReason(fs []Finding) string {
	counts := map[string]int{}
	for _, f := range fs {
		if r := f.ProcessUnknown(); r != "" {
			counts[r]++
		}
	}
	best, n := "incomplete_walk", 0
	for r, c := range counts {
		if c > n || (c == n && r < best) {
			best, n = r, c
		}
	}
	return best
}

func unknownColumns(fs []Finding) []UnknownColumn {
	type ck struct{ col, reason string }
	counts := map[ck]int{}
	for _, f := range fs {
		for _, u := range f.Unknowns {
			counts[ck{u.Field, u.Reason}]++
		}
	}
	out := make([]UnknownColumn, 0, len(counts))
	for k, n := range counts {
		out = append(out, UnknownColumn{Column: k.col, Reason: k.reason, Rows: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Column != out[j].Column {
			return out[i].Column < out[j].Column
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

func notes(in Input, r *Report) []string {
	ns := "this network namespace"
	if in.NetNS != "" {
		ns = "network namespace " + in.NetNS
	}
	out := []string{
		"Only sockets in " + ns + " are listed; listeners inside other namespaces, such as ports a container does not publish, are not covered.",
		"Verdicts state what the host firewall can and cannot see. They do not prove reachability from other networks.",
	}
	switch in.Engine.Status {
	case engine.StatusOK:
	case engine.StatusAbsent:
		out = append(out, "No engine socket at the default rootful paths. If containers run under another socket path, pass --docker <path>; ports published without a userland proxy are otherwise not visible.")
	default:
		out = append(out, "Container engine not read ("+engineReason(in.Engine)+"): ports published without a userland proxy have no listening socket and are not visible in this run.")
	}
	if !r.Root {
		out = append(out, "Not running as root: sockets owned by other users cannot be attributed to a process.")
	}
	if in.Hidepid.Active && !r.Root {
		out = append(out, "procfs is mounted with hidepid="+in.Hidepid.Value+": other users' processes are hidden.")
	}
	if in.Engine.UDPPublished > 0 {
		out = append(out, fmt.Sprintf("%d published UDP port(s) not evaluated; v0.1 covers TCP only.", in.Engine.UDPPublished))
	}
	if r.Duplicates > 0 {
		out = append(out, fmt.Sprintf("%d duplicate socket row(s) merged (same protocol, address and port).", r.Duplicates))
	}
	if in.TimedOut {
		out = append(out, "The time budget ("+in.TimeBudget+") ended the read early; results are partial.")
	}
	return out
}

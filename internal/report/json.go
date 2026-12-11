package report

import (
	"bytes"
	"encoding/json"
	"io"
	"time"

	"github.com/Dany-Pereira/bindscope/internal/procfs"
	"github.com/Dany-Pereira/bindscope/internal/scan"
)

// SchemaVersion is the version of the --json document. Fields are only
// added within a version; renames and removals bump it.
const SchemaVersion = 1

// Meta carries run metadata that the scan itself does not know.
type Meta struct {
	Version  string
	Host     string
	Time     time.Time
	FailOn   scan.Severity
	Strict   bool
	ExitCode int
}

type jsonDoc struct {
	SchemaVersion int            `json:"schema_version"`
	Tool          jsonTool       `json:"tool"`
	GeneratedAt   string         `json:"generated_at"`
	Host          string         `json:"host"`
	Visibility    jsonVisibility `json:"visibility"`
	Diagnostics   jsonDiag       `json:"diagnostics"`
	Summary       jsonSummary    `json:"summary"`
	Findings      []jsonFinding  `json:"findings"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonVisibility struct {
	EUID           int                  `json:"euid"`
	Root           bool                 `json:"root"`
	NetNamespace   string               `json:"net_namespace"`
	ProcRoot       string               `json:"proc_root"`
	Sources        []scan.Source        `json:"sources"`
	Engine         jsonEngine           `json:"engine"`
	BindV6Only     jsonBindV6Only       `json:"ipv6_bindv6only"`
	Hidepid        string               `json:"procfs_hidepid"`
	UnknownColumns []scan.UnknownColumn `json:"unknown_columns"`
	Notes          []string             `json:"notes"`
}

type jsonEngine struct {
	Status        string  `json:"status"`
	Reason        *string `json:"reason"`
	SocketPath    *string `json:"socket_path"`
	Version       *string `json:"version"`
	APIVersion    *string `json:"api_version"`
	LoopbackL2Fix string  `json:"loopback_l2_fix"`
	PublishedTCP  int     `json:"published_tcp_ports"`
	PublishedUDP  int     `json:"published_udp_ports_not_evaluated"`
}

type jsonBindV6Only struct {
	Value  *int    `json:"value"`
	Reason *string `json:"reason"`
}

type jsonDiag struct {
	Tables           []scan.TableDiag `json:"tables"`
	SkippedLines     int              `json:"skipped_lines"`
	DuplicatesMerged int              `json:"duplicates_merged"`
	TimedOut         bool             `json:"timed_out"`
	TimeBudget       string           `json:"time_budget"`
}

type jsonSummary struct {
	Findings         int            `json:"findings"`
	BySeverity       map[string]int `json:"by_severity"`
	PolicyFile       *string        `json:"policy_file"`
	PolicyViolations int            `json:"policy_violations"`
	FailOn           string         `json:"fail_on"`
	AtOrAboveFailOn  int            `json:"at_or_above_fail_on"`
	Strict           bool           `json:"strict"`
	VisibilityGaps   bool           `json:"visibility_gaps"`
	ExitCode         int            `json:"exit_code"`
}

type jsonFinding struct {
	Port            uint16         `json:"port"`
	Protocol        string         `json:"protocol"`
	Address         string         `json:"address"`
	Scope           string         `json:"scope"`
	V4Mapped        bool           `json:"v4_mapped"`
	DualStack       *string        `json:"dual_stack"`
	SocketObserved  bool           `json:"socket_observed"`
	UID             *uint32        `json:"uid"`
	Inodes          []uint64       `json:"inodes"`
	Processes       []jsonProcess  `json:"processes"`
	Source          jsonSource     `json:"source"`
	CriticalService *string        `json:"critical_service"`
	Verdict         string         `json:"verdict"`
	VerdictCode     string         `json:"verdict_code"`
	Severity        string         `json:"severity"`
	Reason          string         `json:"reason"`
	Action          *string        `json:"action"`
	Caveat          *string        `json:"caveat"`
	Confidence      string         `json:"confidence"`
	UnknownFields   []scan.Unknown `json:"unknown_fields"`
	Policy          jsonPolicy     `json:"policy"`
}

type jsonProcess struct {
	PID        int     `json:"pid"`
	Name       *string `json:"name"`
	NameReason *string `json:"name_unknown_reason"`
}

type jsonSource struct {
	Kind       string          `json:"kind"` // host | container | unknown
	Containers []jsonContainer `json:"containers"`
}

type jsonContainer struct {
	Name          string `json:"name"`
	ID            string `json:"id"`
	ContainerPort uint16 `json:"container_port"`
}

type jsonPolicy struct {
	Status string  `json:"status"`
	Rule   *int    `json:"rule"`
	Detail *string `json:"detail"`
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// JSON writes the report as one JSON document.
func JSON(w io.Writer, r *scan.Report, m Meta) error {
	doc := jsonDoc{
		SchemaVersion: SchemaVersion,
		Tool:          jsonTool{Name: "bindscope", Version: m.Version},
		GeneratedAt:   m.Time.UTC().Format(time.RFC3339),
		Host:          m.Host,
		Visibility: jsonVisibility{
			EUID: r.EUID, Root: r.Root, NetNamespace: orUnknown(r.NetNS), ProcRoot: r.ProcRoot,
			Sources: nonNil(r.Sources), UnknownColumns: nonNil(r.Unknown), Notes: nonNil(r.Notes),
			Engine: jsonEngine{
				Status: r.Engine.Status, Reason: strp(r.Engine.Reason), SocketPath: strp(r.Engine.SocketPath),
				Version: strp(r.Engine.Version), APIVersion: strp(r.Engine.APIVersion),
				LoopbackL2Fix: r.Engine.LoopbackL2Fix, PublishedTCP: r.Engine.Published, PublishedUDP: r.Engine.UDPPublished,
			},
			Hidepid: hidepidText(r.Hidepid),
		},
		Diagnostics: jsonDiag{
			Tables: nonNil(r.Tables), SkippedLines: r.SkippedLines(), DuplicatesMerged: r.Duplicates,
			TimedOut: r.TimedOut, TimeBudget: r.TimeBudget,
		},
		Summary:  summary(r, m),
		Findings: make([]jsonFinding, 0, len(r.Findings)),
	}
	if r.BindV6Only.Known {
		v := r.BindV6Only.Value
		doc.Visibility.BindV6Only.Value = &v
	} else {
		doc.Visibility.BindV6Only.Reason = strp(r.BindV6Only.Reason)
	}
	for _, f := range r.Findings {
		doc.Findings = append(doc.Findings, finding(f))
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := w.Write(escapeJSON(buf.Bytes()))
	return err
}

func summary(r *scan.Report, m Meta) jsonSummary {
	by := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range r.Findings {
		by[f.Severity.String()]++
	}
	s := jsonSummary{
		Findings: len(r.Findings), BySeverity: by, PolicyViolations: r.Violations(),
		FailOn: m.FailOn.String(), Strict: m.Strict, VisibilityGaps: r.VisibilityGaps(), ExitCode: m.ExitCode,
	}
	if r.PolicyUsed {
		s.PolicyFile = strp(r.PolicyFile)
	}
	if m.FailOn != scan.SeverityNone {
		s.AtOrAboveFailOn = r.Count(m.FailOn)
	}
	return s
}

func finding(f scan.Finding) jsonFinding {
	jf := jsonFinding{
		Port: f.Port, Protocol: string(f.Proto), Address: f.AddrText, Scope: string(f.Scope),
		V4Mapped: f.V4Mapped, DualStack: strp(f.DualStack), SocketObserved: f.SocketObserved,
		UID: f.UID, Inodes: nonNil(f.Inodes), Processes: []jsonProcess{},
		CriticalService: strp(f.Critical), Verdict: f.Verdict, VerdictCode: f.VerdictCode,
		Severity: f.Severity.String(), Reason: f.Reason, Action: strp(f.Action), Caveat: strp(f.Caveat),
		Confidence: f.Confidence, UnknownFields: nonNil(f.Unknowns),
		Policy: jsonPolicy{Status: f.Policy.Status, Detail: strp(f.Policy.Detail)},
	}
	if jf.Scope == "" {
		jf.Scope = "unknown"
	}
	if f.Policy.Rule >= 0 && f.Policy.Status != "" && f.Policy.Status != "not_evaluated" && f.Policy.Status != "unlisted" {
		rule := f.Policy.Rule
		jf.Policy.Rule = &rule
	}
	for _, p := range f.Processes {
		jf.Processes = append(jf.Processes, jsonProcess{PID: p.PID, Name: strp(p.Name), NameReason: strp(p.NameReason)})
	}
	jf.Source = jsonSource{Kind: "host", Containers: []jsonContainer{}}
	switch {
	case f.Published:
		jf.Source.Kind = "container"
	case f.SourceUnknown() != "":
		jf.Source.Kind = "unknown"
	}
	for _, c := range f.Containers {
		jf.Source.Containers = append(jf.Source.Containers, jsonContainer{Name: c.Name, ID: c.ID, ContainerPort: c.ContainerPort})
	}
	return jf
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func hidepidText(h procfs.Hidepid) string {
	switch {
	case !h.Known:
		return "unknown"
	case h.Active:
		return h.Value
	default:
		return "off"
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

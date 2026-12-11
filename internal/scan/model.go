// Package scan merges kernel sockets, process owners and container engine
// metadata into findings with a verdict, a severity and an explicit list of
// everything that could not be observed.
package scan

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Dany-Pereira/bindscope/internal/policy"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
)

// Verdict codes. The display form of HOST_FIREWALL_BYPASS carries the bind
// address, for example "HOST_FIREWALL_BYPASS (Docker NAT on 0.0.0.0)".
const (
	VerdictLoopbackOnly      = "LOOPBACK_ONLY"
	VerdictSpecificAddress   = "SPECIFIC_ADDRESS_BIND"
	VerdictWildcard          = "WILDCARD_BIND"
	VerdictBypass            = "HOST_FIREWALL_BYPASS"
	VerdictLoopbackPublished = "LOOPBACK_PUBLISHED"
	VerdictUnknown           = "UNKNOWN"
)

// Operator actions printed under findings.
const (
	ActionBypass = "validate cloud/security-group rules or add a DOCKER-USER rule; host INPUT rules do not protect this port."
	// ActionWildcardCritical is the action for a host socket. Host INPUT
	// rules do govern it, so the bypass wording would be false here.
	ActionWildcardCritical = "validate cloud/security-group and host INPUT rules, or bind this service to loopback or a private address."
	// ActionSourceUnknown applies when engine metadata was not read and the
	// owner is unknown, so the socket may belong to a published port.
	ActionSourceUnknown = "source unknown: if a container publishes this port, host INPUT rules do not protect it; validate cloud/security-group, DOCKER-USER and host INPUT rules."
)

// Confidence values.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Dual-stack values for tcp6 wildcard listeners.
const (
	DualStackDefault = "system_default_dual_stack" // bindv6only=0
	DualStackV6Only  = "system_default_v6only"     // bindv6only=1
	DualStackUnknown = "unknown"
)

// Severity orders findings and drives --fail-on.
type Severity int

const (
	SeverityNone Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"none", "info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "none"
	}
	return severityNames[s]
}

// ParseSeverity parses a --fail-on value.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return SeverityNone, fmt.Errorf("invalid severity %q (want none, info, low, medium, high or critical)", s)
}

// Unknown names a field that could not be determined and why.
type Unknown struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// ContainerRef is a container that publishes a finding's port.
type ContainerRef struct {
	Name          string
	ID            string
	ContainerPort uint16
}

// Finding is one listener or published port.
type Finding struct {
	Port     uint16
	Proto    procfs.Proto
	Addr     netip.Addr // invalid when AddrText could not be parsed
	AddrText string     // the bind address as text
	Scope    procfs.Scope
	V4Mapped bool
	// DualStack is set on tcp6 wildcard listeners only.
	DualStack string

	SocketObserved bool // false: published port with no listening socket
	UID            *uint32
	Inodes         []uint64
	Processes      []procfs.Process

	Published      bool
	PublishedByTag bool // inferred from a docker-proxy owner, not engine metadata
	Containers     []ContainerRef

	Critical    string // critical service label, "" when not critical
	VerdictCode string
	Verdict     string
	Severity    Severity
	Reason      string
	Action      string
	Caveat      string
	Confidence  string
	Unknowns    []Unknown
	Policy      policy.Decision
}

// unknown returns the reason recorded for field, or "".
func (f *Finding) unknown(field string) string {
	for _, u := range f.Unknowns {
		if u.Field == field {
			return u.Reason
		}
	}
	return ""
}

// ProcessUnknown returns the reason the owning process is unknown, or "".
func (f *Finding) ProcessUnknown() string { return f.unknown("process") }

// SourceUnknown returns the reason the source is unknown, or "".
func (f *Finding) SourceUnknown() string { return f.unknown("source") }

func (f *Finding) addUnknown(field, reason string) {
	if reason == "" {
		reason = "unspecified"
	}
	if f.unknown(field) == "" {
		f.Unknowns = append(f.Unknowns, Unknown{Field: field, Reason: reason})
	}
}

// Source is the read status of one input.
type Source struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// EngineInfo summarizes the container engine read.
type EngineInfo struct {
	Status        string
	Reason        string
	SocketPath    string
	Version       string
	APIVersion    string
	LoopbackL2Fix string // fixed | not_fixed | unknown
	Published     int
	UDPPublished  int
}

// UnknownColumn counts rows where a column is unknown for one reason.
type UnknownColumn struct {
	Column string `json:"column"`
	Reason string `json:"reason"`
	Rows   int    `json:"rows"`
}

// TableDiag reports parse diagnostics for one kernel table.
type TableDiag struct {
	Proto     string `json:"table"`
	Lines     int    `json:"lines"`
	Listening int    `json:"listening"`
	Malformed int    `json:"malformed_lines_skipped"`
	PortZero  int    `json:"port_zero_skipped"`
	Truncated bool   `json:"truncated"`
}

// Report is the complete result of one run.
type Report struct {
	EUID       int
	Root       bool
	NetNS      string
	ProcRoot   string
	BindV6Only procfs.BindV6Only
	Hidepid    procfs.Hidepid
	Sources    []Source
	Engine     EngineInfo
	Unknown    []UnknownColumn
	Notes      []string
	Tables     []TableDiag
	Duplicates int
	Findings   []Finding
	PolicyUsed bool
	PolicyFile string
	TimeBudget string
	TimedOut   bool
}

// SkippedLines is the total of malformed and port-0 rows across tables.
func (r *Report) SkippedLines() int {
	n := 0
	for _, t := range r.Tables {
		n += t.Malformed + t.PortZero
	}
	return n
}

// Count returns how many findings are at or above sev and not allowed by
// policy.
func (r *Report) Count(sev Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity >= sev && f.Policy.Status != policy.StatusAllowed {
			n++
		}
	}
	return n
}

// Violations returns the number of policy violations.
func (r *Report) Violations() int {
	n := 0
	for _, f := range r.Findings {
		if f.Policy.Status == policy.StatusViolation {
			n++
		}
	}
	return n
}

// VisibilityGaps reports whether --strict must fail: any unknown field on
// any finding, or any source that was only partially read or not read.
func (r *Report) VisibilityGaps() bool {
	for _, f := range r.Findings {
		if len(f.Unknowns) > 0 {
			return true
		}
	}
	for _, s := range r.Sources {
		switch s.Status {
		case procfs.StatusPartial, procfs.StatusDenied, procfs.StatusError:
			return true
		}
	}
	return false
}

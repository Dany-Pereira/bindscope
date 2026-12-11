package policy

import (
	"fmt"
	"slices"
)

// Decision status values.
const (
	StatusNotEvaluated = "not_evaluated" // no policy file
	StatusAllowed      = "allowed"
	StatusUnlisted     = "unlisted" // default allow, no matching entry
	StatusViolation    = "violation"
)

// Facts are the observed attributes of one listener.
type Facts struct {
	Port            uint16
	Protocol        string
	Scope           string
	Processes       []string
	ProcessKnown    bool
	ProcessReason   string // why ProcessKnown is false
	Containers      []string
	ContainerKnown  bool
	ContainerReason string
}

// Decision is the policy outcome for one listener.
type Decision struct {
	Status string
	Rule   int // index of the matching allow entry, or -1
	Detail string
}

// Evaluate applies the policy to one listener. A nil policy is not
// evaluated. An entry that names a process or container matches only when
// that identity was observed; an identity that could not be observed is
// never assumed to match.
func (p *Policy) Evaluate(f Facts) Decision {
	if p == nil {
		return Decision{Status: StatusNotEvaluated, Rule: -1}
	}
	mismatch, unverifiable := -1, -1
	unverifiableReason := ""
	for _, r := range p.Allow {
		if r.Port != f.Port || r.Protocol != f.Protocol {
			continue
		}
		ok, reason := identityMatches(r, f)
		if reason != "" {
			if unverifiable == -1 {
				unverifiable, unverifiableReason = r.Index, reason
			}
			continue
		}
		if !ok {
			continue
		}
		if r.Scope == "any" || r.Scope == f.Scope {
			return Decision{Status: StatusAllowed, Rule: r.Index, Detail: fmt.Sprintf("allow[%d]", r.Index)}
		}
		if mismatch == -1 {
			mismatch = r.Index
		}
	}
	if mismatch != -1 {
		return Decision{Status: StatusViolation, Rule: mismatch,
			Detail: fmt.Sprintf("scope_mismatch: allow[%d] expects %s, observed %s", mismatch, p.Allow[mismatch].Scope, f.Scope)}
	}
	if p.Default == "deny" {
		if unverifiable != -1 {
			return Decision{Status: StatusViolation, Rule: unverifiable,
				Detail: fmt.Sprintf("cannot_verify_identity: allow[%d] needs %s", unverifiable, unverifiableReason)}
		}
		return Decision{Status: StatusViolation, Rule: -1, Detail: "not_allowlisted (default deny)"}
	}
	if unverifiable != -1 {
		return Decision{Status: StatusUnlisted, Rule: -1,
			Detail: fmt.Sprintf("allow[%d] could not be verified: %s", unverifiable, unverifiableReason)}
	}
	return Decision{Status: StatusUnlisted, Rule: -1}
}

// identityMatches checks the optional process and container constraints.
// A non-empty reason means the constraint could not be verified.
func identityMatches(r Rule, f Facts) (bool, string) {
	if r.Process != "" {
		if !f.ProcessKnown {
			return false, "process identity, which is unknown (" + f.ProcessReason + ")"
		}
		if !slices.Contains(f.Processes, r.Process) {
			return false, ""
		}
	}
	if r.Container != "" {
		if !f.ContainerKnown {
			return false, "container identity, which is unknown (" + f.ContainerReason + ")"
		}
		if !slices.Contains(f.Containers, r.Container) {
			return false, ""
		}
	}
	return true, ""
}

package policy

import (
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse("p.json", []byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEvaluate(t *testing.T) {
	deny := mustParse(t, `{"schema_version": 1, "default": "deny", "allow": [
		{"port": 22, "protocol": "tcp", "scope": "wildcard", "process": "sshd"},
		{"port": 5432, "protocol": "tcp", "scope": "loopback", "container": "billing-db"},
		{"port": 443, "protocol": "tcp6", "scope": "any"}
	]}`)
	allow := mustParse(t, `{"schema_version": 1, "default": "allow", "allow": [
		{"port": 5432, "protocol": "tcp", "scope": "loopback"},
		{"port": 22, "protocol": "tcp", "scope": "wildcard", "process": "sshd"}
	]}`)

	tests := []struct {
		name   string
		p      *Policy
		f      Facts
		status string
		detail string
	}{
		{"nil policy", nil, Facts{Port: 1}, StatusNotEvaluated, ""},
		{"allowed with process", deny, Facts{Port: 22, Protocol: "tcp", Scope: "wildcard", ProcessKnown: true, Processes: []string{"sshd"}}, StatusAllowed, "allow[0]"},
		{"wrong process", deny, Facts{Port: 22, Protocol: "tcp", Scope: "wildcard", ProcessKnown: true, Processes: []string{"nc"}}, StatusViolation, "not_allowlisted"},
		{"process unknown", deny, Facts{Port: 22, Protocol: "tcp", Scope: "wildcard", ProcessReason: "no_root"}, StatusViolation, "cannot_verify_identity"},
		{"scope drift", deny, Facts{Port: 5432, Protocol: "tcp", Scope: "wildcard", ContainerKnown: true, Containers: []string{"billing-db"}, ProcessKnown: true}, StatusViolation, "scope_mismatch: allow[1] expects loopback, observed wildcard"},
		{"protocol differs", deny, Facts{Port: 443, Protocol: "tcp", Scope: "wildcard", ProcessKnown: true}, StatusViolation, "not_allowlisted"},
		{"any scope", deny, Facts{Port: 443, Protocol: "tcp6", Scope: "public", ProcessKnown: true}, StatusAllowed, "allow[2]"},
		{"default allow unlisted", allow, Facts{Port: 8080, Protocol: "tcp", Scope: "wildcard"}, StatusUnlisted, ""},
		{"default allow still flags drift", allow, Facts{Port: 5432, Protocol: "tcp", Scope: "wildcard"}, StatusViolation, "scope_mismatch"},
		{"default allow unverifiable", allow, Facts{Port: 22, Protocol: "tcp", Scope: "wildcard", ProcessReason: "hidepid"}, StatusUnlisted, "could not be verified"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.p.Evaluate(tc.f)
			if d.Status != tc.status || !strings.Contains(d.Detail, tc.detail) {
				t.Errorf("got %s %q, want %s containing %q", d.Status, d.Detail, tc.status, tc.detail)
			}
		})
	}
}

// Package policy loads and evaluates the optional JSON policy file.
//
// Loading is strict: unknown keys, duplicate keys, trailing data, wrong types
// and oversized files are rejected, and every error carries line:column.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"unicode"
)

// MaxFileBytes caps the policy file before parsing.
const MaxFileBytes = 1 << 20

// MaxRules caps the number of allow entries.
const MaxRules = 4096

// SchemaVersion is the only policy schema this build accepts.
const SchemaVersion = 1

// Scope values accepted in allow entries. "any" matches every scope.
var validScopes = set("loopback", "wildcard", "private", "public", "link-local", "cgnat", "any")

// Rule is one allow entry.
type Rule struct {
	Index     int
	Port      uint16
	Protocol  string // tcp | tcp6
	Scope     string
	Process   string // optional, exact process name (comm)
	Container string // optional, exact container name
}

// CriticalPort extends the built-in critical-port list.
type CriticalPort struct {
	Port  uint16
	Label string
}

// Policy is a validated policy file.
type Policy struct {
	Default        string // allow | deny
	Allow          []Rule
	CriticalAdd    []CriticalPort
	CriticalRemove []uint16
}

// Error is a policy error located at line:column of the file.
type Error struct {
	File string
	Line int // 0 when the error is not tied to a position
	Col  int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line == 0 {
		return fmt.Sprintf("%s: %s", e.File, e.Msg)
	}
	return fmt.Sprintf("%s:%d:%d: %s", e.File, e.Line, e.Col, e.Msg)
}

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	// Reject non-regular files before opening: opening a FIFO blocks.
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, &Error{File: path, Msg: "policy path is not a regular file"}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &Error{File: path, Msg: "cannot open policy file: " + reasonOf(err)}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, &Error{File: path, Msg: "cannot stat policy file"}
	}
	if !fi.Mode().IsRegular() {
		return nil, &Error{File: path, Msg: "policy path is not a regular file"}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, &Error{File: path, Msg: "cannot read policy file"}
	}
	return Parse(path, data)
}

func reasonOf(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "file does not exist"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	default:
		return "read error"
	}
}

type rawPolicy struct {
	SchemaVersion *int         `json:"schema_version"`
	Default       *string      `json:"default"`
	Allow         []rawRule    `json:"allow"`
	CriticalPorts *rawCritical `json:"critical_ports"`
}

type rawRule struct {
	Port      *int    `json:"port"`
	Protocol  *string `json:"protocol"`
	Scope     *string `json:"scope"`
	Process   *string `json:"process"`
	Container *string `json:"container"`
}

type rawCritical struct {
	Add    []rawCriticalAdd `json:"add"`
	Remove []int            `json:"remove"`
}

type rawCriticalAdd struct {
	Port  *int    `json:"port"`
	Label *string `json:"label"`
}

// Parse validates policy bytes. name is used in error messages.
func Parse(name string, data []byte) (*Policy, error) {
	if len(data) > MaxFileBytes {
		return nil, &Error{File: name, Msg: fmt.Sprintf("policy file exceeds the %d byte cap", MaxFileBytes)}
	}
	at := func(off int64, msg string) error {
		l, c := lineCol(data, off)
		return &Error{File: name, Line: l, Col: c, Msg: msg}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, at(0, "policy file is empty")
	}

	pos, err := prepass(data)
	if err != nil {
		var pe *posError
		if errors.As(err, &pe) {
			return nil, at(pe.off, pe.msg)
		}
		return nil, at(0, err.Error())
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawPolicy
	if err := dec.Decode(&raw); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			field := te.Field
			if field == "" {
				field = "value"
			}
			return nil, at(valueAt(pos, te.Offset), fmt.Sprintf("%s: expected %s, got %s", field, kindOf(te.Type), te.Value))
		}
		return nil, at(dec.InputOffset(), "invalid policy: "+err.Error())
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, at(valueStart(data, dec.InputOffset()), "unexpected data after the top-level object")
	}

	posOf := func(path string) int64 {
		if off, ok := pos[path]; ok {
			return off
		}
		return 0
	}
	return validate(raw, posOf, at)
}

func validate(raw rawPolicy, posOf func(string) int64, at func(int64, string) error) (*Policy, error) {
	p := &Policy{}
	if raw.SchemaVersion == nil {
		return nil, at(0, `missing required key "schema_version"`)
	}
	if *raw.SchemaVersion != SchemaVersion {
		return nil, at(posOf("schema_version"), fmt.Sprintf("unsupported schema_version %d (this build supports %d)", *raw.SchemaVersion, SchemaVersion))
	}
	if raw.Default == nil {
		return nil, at(0, `missing required key "default" ("allow" or "deny")`)
	}
	switch *raw.Default {
	case "allow", "deny":
		p.Default = *raw.Default
	default:
		return nil, at(posOf("default"), `"default" must be "allow" or "deny"`)
	}

	if len(raw.Allow) > MaxRules {
		return nil, at(posOf("allow"), fmt.Sprintf("too many allow entries (max %d)", MaxRules))
	}
	for i, r := range raw.Allow {
		base := "allow[" + strconv.Itoa(i) + "]"
		fieldAt := func(f string) int64 {
			if off, ok := pathPos(posOf, base+"."+f); ok {
				return off
			}
			return posOf(base)
		}
		rule := Rule{Index: i}
		if r.Port == nil {
			return nil, at(posOf(base), base+`: missing required key "port"`)
		}
		if *r.Port < 1 || *r.Port > 65535 {
			return nil, at(fieldAt("port"), base+".port: must be between 1 and 65535")
		}
		rule.Port = uint16(*r.Port)
		if r.Protocol == nil {
			return nil, at(posOf(base), base+`: missing required key "protocol" ("tcp" or "tcp6")`)
		}
		if *r.Protocol != "tcp" && *r.Protocol != "tcp6" {
			return nil, at(fieldAt("protocol"), base+`.protocol: must be "tcp" or "tcp6"`)
		}
		rule.Protocol = *r.Protocol
		if r.Scope == nil {
			return nil, at(posOf(base), base+`: missing required key "scope"`)
		}
		if !validScopes[*r.Scope] {
			return nil, at(fieldAt("scope"), base+".scope: must be one of loopback, wildcard, private, public, link-local, cgnat, any")
		}
		rule.Scope = *r.Scope
		if r.Process != nil {
			if err := checkName(*r.Process, 64); err != "" {
				return nil, at(fieldAt("process"), base+".process: "+err)
			}
			rule.Process = *r.Process
		}
		if r.Container != nil {
			if err := checkName(*r.Container, 256); err != "" {
				return nil, at(fieldAt("container"), base+".container: "+err)
			}
			rule.Container = *r.Container
		}
		p.Allow = append(p.Allow, rule)
	}

	if cp := raw.CriticalPorts; cp != nil {
		for i, a := range cp.Add {
			base := "critical_ports.add[" + strconv.Itoa(i) + "]"
			if a.Port == nil || a.Label == nil {
				return nil, at(posOf(base), base+`: "port" and "label" are required`)
			}
			if *a.Port < 1 || *a.Port > 65535 {
				return nil, at(posOf(base+".port"), base+".port: must be between 1 and 65535")
			}
			if err := checkName(*a.Label, 64); err != "" {
				return nil, at(posOf(base+".label"), base+".label: "+err)
			}
			p.CriticalAdd = append(p.CriticalAdd, CriticalPort{Port: uint16(*a.Port), Label: *a.Label})
		}
		for i, port := range cp.Remove {
			if port < 1 || port > 65535 {
				path := "critical_ports.remove[" + strconv.Itoa(i) + "]"
				return nil, at(posOf(path), path+": must be between 1 and 65535")
			}
			p.CriticalRemove = append(p.CriticalRemove, uint16(port))
		}
	}
	return p, nil
}

func pathPos(posOf func(string) int64, path string) (int64, bool) {
	off := posOf(path)
	return off, off != 0
}

// checkName rejects empty, oversized and non-printable names. Names are
// echoed in output, so control characters are refused at load time.
func checkName(s string, max int) string {
	if s == "" {
		return "must not be empty"
	}
	if len(s) > max {
		return fmt.Sprintf("longer than %d bytes", max)
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return "contains a non-printable character"
		}
	}
	return ""
}

// valueAt maps the offset reported by UnmarshalTypeError (the end of a
// scalar, or just past the opening delimiter of an object or array) to the
// start of the offending value: the latest value start before that offset.
func valueAt(pos map[string]int64, off int64) int64 {
	best := int64(0)
	for _, start := range pos {
		if start < off && start > best {
			best = start
		}
	}
	return best
}

func kindOf(t reflect.Type) string {
	if t == nil {
		return "a different type"
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.String:
		return "a string"
	case reflect.Slice, reflect.Array:
		return "an array"
	case reflect.Struct, reflect.Map:
		return "an object"
	case reflect.Bool:
		return "a boolean"
	default:
		return t.Kind().String()
	}
}

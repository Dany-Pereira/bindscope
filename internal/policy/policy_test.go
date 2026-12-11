package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dany-Pereira/bindscope/internal/testutil"
)

func TestLoadExample(t *testing.T) {
	p, err := Load(filepath.Join(testutil.Testdata(t), "..", "examples", "policy.json"))
	if err != nil {
		t.Fatalf("example policy rejected: %v", err)
	}
	if p.Default != "deny" || len(p.Allow) != 8 {
		t.Errorf("default %s, %d rules", p.Default, len(p.Allow))
	}
	if len(p.CriticalAdd) != 1 || p.CriticalAdd[0].Port != 8081 || len(p.CriticalRemove) != 1 {
		t.Errorf("critical overrides = %+v %+v", p.CriticalAdd, p.CriticalRemove)
	}
}

// TestRejects checks every hostile input and the exact line:column.
func TestRejects(t *testing.T) {
	tests := []struct {
		name string
		in   string
		loc  string // "line:col", or "" for errors without a position
		msg  string
	}{
		{"empty", "", "1:1", "policy file is empty"},
		{"whitespace", "  \n\t\n", "1:1", "policy file is empty"},
		{"only braces", "{}", "1:1", `missing required key "schema_version"`},
		{"array", "[]", "1:1", "must be a JSON object"},
		{"null", "null", "1:1", "must be a JSON object"},
		{"duplicate top-level key",
			"{\n  \"schema_version\": 1,\n  \"default\": \"deny\",\n  \"default\": \"allow\"\n}", "4:3", `duplicate key "default"`},
		{"duplicate key in allow entry",
			"{\"schema_version\": 1, \"default\": \"allow\", \"allow\": [\n  {\"port\": 22, \"protocol\": \"tcp\", \"scope\": \"wildcard\"},\n  {\"port\": 5432, \"port\": 22, \"protocol\": \"tcp\", \"scope\": \"any\"}\n]}",
			"3:18", `duplicate key "port"`},
		{"unknown top-level key",
			"{\n  \"schema_version\": 1,\n  \"default\": \"deny\",\n  \"allow_all\": true\n}", "4:3", `unknown key "allow_all"`},
		{"unknown key in entry",
			"{\"schema_version\": 1, \"default\": \"deny\",\n \"allow\": [{\"port\": 22, \"protocol\": \"tcp\", \"scope\": \"any\", \"comment\": \"x\"}]}",
			"2:60", `unknown key "comment"`},
		{"trailing object", "{\"schema_version\": 1, \"default\": \"deny\"}\n{}", "2:1", "unexpected data after the top-level object"},
		{"trailing garbage", "{\"schema_version\": 1, \"default\": \"deny\"} x", "1:42", "unexpected data after the top-level object"},
		{"wrong type for port",
			"{\"schema_version\": 1, \"default\": \"deny\",\n  \"allow\": [{\"port\": \"22\", \"protocol\": \"tcp\", \"scope\": \"any\"}]}",
			"2:22", "expected an integer, got string"},
		{"wrong type for allow",
			"{\"schema_version\": 1,\n \"default\": \"deny\",\n \"allow\": {\"port\": 22}}", "3:11", "expected an array, got object"},
		{"string with colon", "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [{\"port\": 22, \"protocol\": \"a:b\", \"scope\": 7}]}",
			"1:93", "expected a string, got number"},
		{"syntax error", "{\n  \"schema_version\": 1,\n  \"default\": deny\n}", "3:14", "invalid JSON"},
		{"unterminated", "{\"schema_version\": 1", "1:21", "unexpected end of input"},
		{"bad schema version", "{\"schema_version\": 2, \"default\": \"deny\"}", "1:20", "unsupported schema_version 2"},
		{"bad default", "{\"schema_version\": 1, \"default\": \"maybe\"}", "1:34", `"default" must be`},
		{"missing default", "{\"schema_version\": 1}", "1:1", `missing required key "default"`},
		{"port out of range", "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [{\"port\": 70000, \"protocol\": \"tcp\", \"scope\": \"any\"}]}",
			"1:61", "allow[0].port: must be between 1 and 65535"},
		{"udp protocol", "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [{\"port\": 53, \"protocol\": \"udp\", \"scope\": \"any\"}]}",
			"1:77", "allow[0].protocol"},
		{"missing scope", "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [{\"port\": 53, \"protocol\": \"tcp\"}]}",
			"1:52", `missing required key "scope"`},
		{"control char in process", "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [{\"port\": 53, \"protocol\": \"tcp\", \"scope\": \"any\", \"process\": \"a\\u001bb\"}]}",
			"1:111", "non-printable"},
		{"multibyte column", "{\"schema_version\": 1, \"default\": \"a\u00e7\u00e3o\", \"x\": 1}", "1:42", `unknown key "x"`},
		{"too deep", "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [{\"port\": [[[[[[[[1]]]]]]]]}]}", "", "nesting is too deep"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("p.json", []byte(tc.in))
			if err == nil {
				t.Fatal("accepted")
			}
			var pe *Error
			if !errors.As(err, &pe) {
				t.Fatalf("error type %T", err)
			}
			if !strings.Contains(pe.Msg, tc.msg) {
				t.Errorf("message %q does not contain %q", pe.Msg, tc.msg)
			}
			if tc.loc != "" {
				if got := strings.TrimPrefix(strings.SplitN(err.Error(), ": ", 2)[0], "p.json:"); got != tc.loc {
					t.Errorf("location %s, want %s (%s)", got, tc.loc, err)
				}
			}
		})
	}
}

func TestSizeCap(t *testing.T) {
	big := "{\"schema_version\": 1, \"default\": \"deny\", \"allow\": [" + strings.Repeat(" ", MaxFileBytes) + "]}"
	if _, err := Parse("p.json", []byte(big)); err == nil || !strings.Contains(err.Error(), "byte cap") {
		t.Errorf("oversized policy: %v", err)
	}
	path := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "byte cap") {
		t.Errorf("oversized policy file: %v", err)
	}
}

func TestLoadNotRegular(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory accepted: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing file: %v", err)
	}
}

func TestLineCol(t *testing.T) {
	data := []byte("ab\ncd\u00e9\nf")
	cases := map[int64][2]int{0: {1, 1}, 2: {1, 3}, 3: {2, 1}, 7: {2, 4}, 8: {3, 1}, 99: {3, 2}, -5: {1, 1}}
	for off, w := range cases {
		if l, c := lineCol(data, off); l != w[0] || c != w[1] {
			t.Errorf("lineCol(%d) = %d:%d, want %d:%d", off, l, c, w[0], w[1])
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"schema_version": 1, "default": "deny", "allow": [{"port": 22, "protocol": "tcp", "scope": "any"}]}`))
	f.Add([]byte(`{"schema_version": 1, "default": "allow", "default": "deny"}`))
	f.Add([]byte(`{"critical_ports": {"add": [{"port": 1, "label": "x"}], "remove": [2]}} {}`))
	f.Add([]byte("{\"a\":\n[1,{\"b\":\"\\u0000\"}]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse("f.json", data)
		if err != nil {
			var pe *Error
			if !errors.As(err, &pe) {
				t.Fatalf("error of type %T", err)
			}
			if pe.Line < 0 || pe.Line > strings.Count(string(data), "\n")+1 {
				t.Fatalf("line %d out of range", pe.Line)
			}
			return
		}
		if p.Default != "allow" && p.Default != "deny" {
			t.Fatalf("accepted default %q", p.Default)
		}
		for _, r := range p.Allow {
			if r.Port == 0 || (r.Protocol != "tcp" && r.Protocol != "tcp6") || !validScopes[r.Scope] {
				t.Fatalf("accepted invalid rule %+v", r)
			}
		}
	})
}

func TestLoadRejectsFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := mkfifo(p); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Load(p); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO policy: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Load blocked on a FIFO")
	}
}

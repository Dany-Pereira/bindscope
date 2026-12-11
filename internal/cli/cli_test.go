package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/testutil"
)

var update = flag.Bool("update", false, "rewrite golden files")

const fakeSocket = "/var/run/docker.sock"

type scenario struct {
	name   string
	proc   string
	euid   int
	engine string // fixture name; "absent", "off" or "denied" select a state
	args   []string
	tty    bool
	env    map[string]string
	exit   int
	golden string // file under testdata/golden; "" skips the golden compare
}

type result struct {
	stdout, stderr string
	code           int
}

func runScenario(t *testing.T, sc scenario) result {
	t.Helper()
	td := testutil.Testdata(t)
	root := testutil.ProcTree(t, sc.proc)
	args := append([]string{"--proc-root", root}, sc.args...)
	var out, errb bytes.Buffer
	env := Env{
		Stdout:   &out,
		Stderr:   &errb,
		Getenv:   func(k string) string { return sc.env[k] },
		IsTTY:    func() bool { return sc.tty },
		EUID:     sc.euid,
		Hostname: "fixture-host",
		Now:      func() time.Time { return time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC) },
		Order:    binary.LittleEndian,
		Version:  "0.1.0",
	}
	switch sc.engine {
	case "absent":
		env.ResolveEngine = func(string) (string, bool, bool) { return "", false, true }
	case "off":
		args = append(args, "--docker", "off")
	case "denied":
		env.ResolveEngine = func(string) (string, bool, bool) { return fakeSocket, false, false }
		env.QueryEngine = func(context.Context, string) engine.Snapshot {
			return engine.Snapshot{Status: engine.StatusDenied, Reason: "engine_socket_denied", SocketPath: fakeSocket}
		}
	default:
		e := testutil.FakeEngine(t, sc.engine)
		env.ResolveEngine = func(string) (string, bool, bool) { return e.Socket, false, false }
		env.QueryEngine = func(ctx context.Context, _ string) engine.Snapshot {
			s := engine.Query(ctx, e.Socket, engine.DefaultLimits)
			s.SocketPath = fakeSocket
			return s
		}
	}
	env.Args = args
	code := Run(context.Background(), env)

	norm := func(s string) string {
		s = strings.ReplaceAll(s, root, "/proc")
		return strings.ReplaceAll(s, filepath.Clean(filepath.Join(td, "..")), ".")
	}
	return result{stdout: norm(out.String()), stderr: norm(errb.String()), code: code}
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join(testutil.Testdata(t), "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden file %s (run go test ./internal/cli -update): %v", name, err)
	}
	if string(want) != got {
		t.Errorf("output differs from %s (run go test ./internal/cli -update after review)\n--- got ---\n%s", name, got)
	}
}

func scenarios(t *testing.T) []scenario {
	policyPath := filepath.Join(testutil.Testdata(t), "..", "examples", "policy.json")
	return []scenario{
		{name: "showcase", proc: "showcase", engine: "showcase", exit: ExitFindings, golden: "showcase.txt"},
		{name: "showcase json", proc: "showcase", engine: "showcase", args: []string{"--json"}, exit: ExitFindings, golden: "showcase.json"},
		{name: "showcase color on a tty", proc: "showcase", engine: "showcase", tty: true, exit: ExitFindings, golden: "showcase.color.txt"},
		{name: "showcase policy", proc: "showcase", engine: "showcase", args: []string{"--policy", policyPath}, exit: ExitPolicy, golden: "showcase.policy.txt"},
		{name: "showcase fail-on none", proc: "showcase", engine: "showcase", args: []string{"--fail-on", "none"}, exit: ExitOK},
		{name: "showcase strict as root", proc: "showcase", engine: "showcase", args: []string{"--strict"}, exit: ExitFindings},
		{name: "proxy on", proc: "proxy-on", engine: "proxy-on", exit: ExitFindings, golden: "proxy-on.txt"},
		{name: "proxy on json", proc: "proxy-on", engine: "proxy-on", args: []string{"--json"}, exit: ExitFindings, golden: "proxy-on.json"},
		{name: "no root", proc: "noroot", euid: 1000, engine: "proxy-on", exit: ExitFindings, golden: "noroot.txt"},
		{name: "no root strict", proc: "noroot", euid: 1000, engine: "proxy-on", args: []string{"--strict"}, exit: ExitVisibility},
		{name: "engine denied", proc: "noroot", euid: 1000, engine: "denied", exit: ExitFindings, golden: "engine-denied.txt"},
		{name: "engine denied json strict", proc: "noroot", euid: 1000, engine: "denied", args: []string{"--json", "--strict"}, exit: ExitVisibility, golden: "engine-denied.json"},
		{name: "hidepid", proc: "hidepid", euid: 1000, engine: "off", exit: ExitFindings, golden: "hidepid.txt"},
		{name: "race", proc: "race", engine: "off", args: []string{"--fail-on", "high"}, exit: ExitFindings, golden: "race.txt"},
		{name: "race json", proc: "race", engine: "off", args: []string{"--json"}, exit: ExitFindings, golden: "race.json"},
		{name: "truncated json", proc: "truncated", engine: "absent", args: []string{"--json", "--fail-on", "medium"}, exit: ExitFindings, golden: "truncated.json"},
		{name: "ipv6", proc: "ipv6", engine: "off", args: []string{"--fail-on", "low"}, exit: ExitFindings, golden: "ipv6.txt"},
		{name: "empty", proc: "empty", engine: "absent", exit: ExitOK, golden: "empty.txt"},
		{name: "empty json", proc: "empty", engine: "absent", args: []string{"--json", "--strict"}, exit: ExitOK, golden: "empty.json"},
		{name: "older engine", proc: "proxy-on", engine: "older", args: []string{"--fail-on", "low"}, exit: ExitFindings, golden: "older-engine.txt"},
		{name: "hostile names", proc: "empty", engine: "hostile", exit: ExitFindings, golden: "hostile.txt"},
		{name: "hostile names json", proc: "empty", engine: "hostile", args: []string{"--json"}, exit: ExitFindings, golden: "hostile.json"},
	}
}

func TestScenarios(t *testing.T) {
	for _, sc := range scenarios(t) {
		t.Run(sc.name, func(t *testing.T) {
			r := runScenario(t, sc)
			if r.code != sc.exit {
				t.Errorf("exit = %d, want %d\nstderr: %s\n%s", r.code, sc.exit, r.stderr, r.stdout)
			}
			if r.stderr != "" {
				t.Errorf("unexpected stderr: %s", r.stderr)
			}
			checkInvariants(t, r.stdout, strings.Contains(sc.golden, ".json") || hasArg(sc.args, "--json"))
			if sc.golden != "" {
				checkGolden(t, sc.golden, r.stdout)
			}
		})
	}
}

func hasArg(args []string, a string) bool {
	for _, x := range args {
		if x == a {
			return true
		}
	}
	return false
}

// forbiddenPhrase is assembled at run time so that this file does not
// contain it.
var forbiddenPhrase = strings.Join([]string{"EXPOSED", "TO", "THE", "INTERNET"}, " ")

var bareUnknown = regexp.MustCompile(`UNKNOWN($|[^ ]| [^(])`)

func checkInvariants(t *testing.T, out string, isJSON bool) {
	t.Helper()
	if strings.Contains(strings.ToUpper(out), forbiddenPhrase) {
		t.Error("output contains the forbidden reachability claim")
	}
	if !isJSON {
		if loc := bareUnknown.FindStringIndex(out); loc != nil {
			t.Errorf("UNKNOWN without a reason near %q", out[loc[0]:min(len(out), loc[1]+20)])
		}
		return
	}
	var doc struct {
		SchemaVersion int `json:"schema_version"`
		Findings      []struct {
			Verdict       string `json:"verdict"`
			VerdictCode   string `json:"verdict_code"`
			Reason        string `json:"reason"`
			Confidence    string `json:"confidence"`
			UnknownFields []struct {
				Field  string `json:"field"`
				Reason string `json:"reason"`
			} `json:"unknown_fields"`
			Processes []struct {
				Name *string `json:"name"`
			} `json:"processes"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc.SchemaVersion != 1 {
		t.Errorf("schema_version = %d", doc.SchemaVersion)
	}
	for i, f := range doc.Findings {
		if f.Verdict == "" || f.VerdictCode == "" || f.Reason == "" {
			t.Errorf("finding %d lacks verdict or reason", i)
		}
		if f.VerdictCode == "UNKNOWN" && (!strings.HasPrefix(f.Verdict, "UNKNOWN (") || len(f.UnknownFields) == 0) {
			t.Errorf("finding %d: UNKNOWN verdict without a reason", i)
		}
		switch f.Confidence {
		case "high", "medium", "low":
		default:
			t.Errorf("finding %d confidence %q", i, f.Confidence)
		}
		for _, u := range f.UnknownFields {
			if u.Field == "" || u.Reason == "" || u.Reason == "unspecified" {
				t.Errorf("finding %d has an unknown field without a reason: %+v", i, u)
			}
		}
		for _, p := range f.Processes {
			if p.Name != nil && strings.TrimSpace(*p.Name) == "" {
				t.Errorf("finding %d has a blank process name", i)
			}
		}
	}
}

func TestNoColorMatchesPlain(t *testing.T) {
	base := scenario{proc: "showcase", engine: "showcase"}
	plain := runScenario(t, base)
	for name, sc := range map[string]scenario{
		"NO_COLOR on a tty": {proc: "showcase", engine: "showcase", tty: true, env: map[string]string{"NO_COLOR": "1"}},
		"TERM=dumb":         {proc: "showcase", engine: "showcase", tty: true, env: map[string]string{"TERM": "dumb"}},
		"--color never":     {proc: "showcase", engine: "showcase", tty: true, args: []string{"--color", "never"}},
		"piped":             {proc: "showcase", engine: "showcase"},
	} {
		if got := runScenario(t, sc); got.stdout != plain.stdout {
			t.Errorf("%s: output differs from plain output", name)
		}
	}
	if strings.Contains(plain.stdout, "\x1b") {
		t.Error("plain output contains an escape sequence")
	}
	colored := runScenario(t, scenario{proc: "showcase", engine: "showcase", args: []string{"--color", "always"}})
	if !strings.Contains(colored.stdout, "\x1b[1;31m") {
		t.Error("--color always produced no color")
	}
}

func TestHostileNamesAreEscaped(t *testing.T) {
	for _, args := range [][]string{nil, {"--json"}, {"--color", "always"}} {
		r := runScenario(t, scenario{proc: "empty", engine: "hostile", args: args})
		out := r.stdout
		if hasArg(args, "--color") {
			// Strip the renderer's own SGR sequences, then look for any
			// escape that came from the data.
			out = regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(out, "")
		}
		for _, bad := range []string{"\x1b", "\x07", "\x7f", "\u0085", "\u202e", "\x1b[2J"} {
			if strings.Contains(out, bad) {
				t.Errorf("args %v: output contains raw %q", args, bad)
			}
		}
		if !strings.Contains(out, "pwned") {
			t.Errorf("args %v: hostile container name was dropped instead of escaped", args)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	tests := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"--fail-on", "severe"}, ExitUsage, "invalid severity"},
		{[]string{"extra"}, ExitUsage, "unexpected argument"},
		{[]string{"--docker", "relative.sock"}, ExitUsage, "--docker must be"},
		{[]string{"--color", "rainbow"}, ExitUsage, "--color must be"},
		{[]string{"--timeout", "0s"}, ExitUsage, "--timeout must be"},
		{[]string{"--timeout", "1h"}, ExitUsage, "--timeout must be"},
		{[]string{"--nope"}, ExitUsage, "flag provided but not defined"},
		{[]string{"--timeout", "abc"}, ExitUsage, "invalid value"},
		{[]string{"--help"}, ExitOK, "Exit codes"},
	}
	for _, tc := range tests {
		var out, errb bytes.Buffer
		code := Run(context.Background(), Env{Args: tc.args, Stdout: &out, Stderr: &errb, Getenv: os.Getenv,
			Now: time.Now, Order: binary.LittleEndian})
		if code != tc.code || !strings.Contains(errb.String(), tc.msg) {
			t.Errorf("%v: exit %d stderr %q; want %d containing %q", tc.args, code, errb.String(), tc.code, tc.msg)
		}
	}
	var out bytes.Buffer
	if code := Run(context.Background(), Env{Args: []string{"--version"}, Stdout: &out, Stderr: &out, Version: "0.1.0"}); code != 0 || out.String() != "bindscope 0.1.0\n" {
		t.Errorf("--version: %d %q", code, out.String())
	}
}

func TestInvalidPolicyExits4(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"dup.json":      "{\n  \"schema_version\": 1,\n  \"default\": \"deny\",\n  \"default\": \"allow\"\n}\n",
		"empty.json":    "",
		"braces.json":   "{}",
		"trailing.json": "{\"schema_version\": 1, \"default\": \"deny\"} []",
	}
	want := map[string]string{
		"dup.json":      "dup.json:4:3: duplicate key \"default\"",
		"empty.json":    "empty.json:1:1: policy file is empty",
		"braces.json":   "braces.json:1:1: missing required key \"schema_version\"",
		"trailing.json": "trailing.json:1:42: unexpected data after the top-level object",
	}
	for name, body := range cases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		r := runScenario(t, scenario{proc: "empty", engine: "absent", args: []string{"--policy", p}})
		if r.code != ExitUsage {
			t.Errorf("%s: exit %d, want 4", name, r.code)
		}
		if r.stdout != "" {
			t.Errorf("%s: wrote a report despite an invalid policy", name)
		}
		if !strings.Contains(r.stderr, want[name]) {
			t.Errorf("%s: stderr %q does not contain %q", name, r.stderr, want[name])
		}
	}
}

func TestFlagErrorsAreEscapedAndPrintedOnce(t *testing.T) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), Env{Args: []string{"--\x1b[31mred"}, Stdout: &out, Stderr: &errb,
		Getenv: os.Getenv, Now: time.Now, Order: binary.LittleEndian})
	if code != ExitUsage {
		t.Errorf("exit %d", code)
	}
	if strings.Contains(errb.String(), "\x1b") {
		t.Errorf("raw escape in stderr: %q", errb.String())
	}
	if n := strings.Count(errb.String(), "flag provided but not defined"); n != 1 {
		t.Errorf("error printed %d times: %q", n, errb.String())
	}
	if strings.Contains(errb.String(), "Usage:") {
		t.Error("a parse error must not dump the full usage")
	}
}

func TestExplicitMissingEngineSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "bse") // short: unix socket paths are limited to ~104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	missing := filepath.Join(dir, "typo.sock")
	root := testutil.ProcTree(t, "empty")
	for _, strict := range []bool{false, true} {
		args := []string{"--proc-root", root, "--docker", missing, "--json"}
		if strict {
			args = append(args, "--strict")
		}
		var out, errb bytes.Buffer
		code := Run(context.Background(), Env{Args: args, Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" },
			Now: time.Now, Order: binary.LittleEndian, Hostname: "fixture-host"})
		want := ExitOK
		if strict {
			want = ExitVisibility
		}
		if code != want {
			t.Errorf("strict=%v: exit %d, want %d", strict, code, want)
		}
		if !strings.Contains(out.String(), `"reason": "engine_socket_missing"`) || !strings.Contains(out.String(), `"status": "error"`) {
			t.Errorf("strict=%v: engine status not reported as a missing socket", strict)
		}
	}
}

func TestHeaderNotesAreEscaped(t *testing.T) {
	root := testutil.ProcTree(t, "hidepid")
	ns := filepath.Join(root, "self", "ns", "net")
	if err := os.Remove(ns); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("net:[\x1b[2J1]", ns); err != nil {
		t.Fatal(err)
	}
	mi := "22 1 0:21 / /proc rw - proc proc rw,hidepid=\x1b]0;pwn\x07\n"
	if err := os.WriteFile(filepath.Join(root, "self", "mountinfo"), []byte(mi), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	Run(context.Background(), Env{Args: []string{"--proc-root", root, "--docker", "off"}, Stdout: &out, Stderr: &errb,
		Getenv: func(string) string { return "" }, EUID: 1000, Now: time.Now, Order: binary.LittleEndian, Hostname: "fixture-host"})
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "\x07") {
		t.Errorf("raw control character from procfs reached the terminal:\n%q", out.String())
	}
	if !strings.Contains(out.String(), `hidepid=\x1b]0;pwn\x07`) {
		t.Error("hostile hidepid value was dropped instead of escaped")
	}
}

// TestRepositoryHygiene scans code, docs, CI and fixtures for the forbidden
// reachability claim and for invisible format characters (bidirectional
// overrides, zero-width characters) that can disguise source code.
func TestRepositoryHygiene(t *testing.T) {
	repo := filepath.Join(testutil.Testdata(t), "..")
	err := filepath.WalkDir(repo, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".go", ".md", ".yml", ".yaml", ".json", ".txt", "":
		default:
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToUpper(string(b)), forbiddenPhrase) {
			t.Errorf("%s contains the forbidden reachability claim", path)
		}
		for i, r := range string(b) {
			if unicode.Is(unicode.Cf, r) {
				t.Errorf("%s: invisible format character %U at byte %d", path, r, i)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

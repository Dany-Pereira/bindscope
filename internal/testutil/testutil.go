// Package testutil builds fixture procfs trees and a fake container engine
// for tests. It is imported only by test files.
package testutil

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Testdata returns the absolute path of the repository testdata directory.
func Testdata(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate testutil source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata")
}

// ProcTree copies testdata/procfs/<scenario>/proc into a temporary
// directory and creates the symlinks listed in links.txt. Symlinks are not
// committed because module zips and some checkouts drop them.
func ProcTree(t testing.TB, scenario string) string {
	t.Helper()
	src := filepath.Join(Testdata(t), "procfs", scenario)
	dst := filepath.Join(t.TempDir(), "proc")
	err := filepath.WalkDir(filepath.Join(src, "proc"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(filepath.Join(src, "proc"), path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatalf("copy fixture %s: %v", scenario, err)
	}

	f, err := os.Open(filepath.Join(src, "links.txt"))
	if err != nil {
		t.Fatalf("open links.txt: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rel, target, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("bad links.txt line %q", line)
		}
		p := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatalf("symlink %s: %v", rel, err)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return dst
}

// Engine is a fake container engine listening on a unix socket.
type Engine struct {
	Socket string
	mu     sync.Mutex
	reqs   []string
}

// Requests returns "METHOD PATH" for every request received.
func (e *Engine) Requests() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.reqs...)
}

// FakeEngine serves testdata/engine/<fixture>.json over a unix socket. The
// socket lives in a short temporary path because unix socket paths are
// limited to about 100 bytes.
func FakeEngine(t testing.TB, fixture string) *Engine {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(Testdata(t), "engine", fixture+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Version    json.RawMessage `json:"version"`
		Containers json.RawMessage `json:"containers"`
	}
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatalf("engine fixture %s: %v", fixture, err)
	}
	return ServeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			w.Write(fx.Version)
		case "/containers/json":
			w.Write(fx.Containers)
		default:
			http.NotFound(w, r)
		}
	})
}

// ServeEngine runs handler on a unix socket and records every request.
func ServeEngine(t testing.TB, handler http.HandlerFunc) *Engine {
	t.Helper()
	dir, err := os.MkdirTemp("", "bse")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &Engine{Socket: filepath.Join(dir, "e.sock")}
	ln, err := net.Listen("unix", e.Socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.reqs = append(e.reqs, r.Method+" "+r.URL.RequestURI())
		e.mu.Unlock()
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return e
}

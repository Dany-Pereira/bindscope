package engine

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Dany-Pereira/bindscope/internal/testutil"
)

func TestQueryProxyOn(t *testing.T) {
	e := testutil.FakeEngine(t, "proxy-on")
	snap := Query(context.Background(), e.Socket, DefaultLimits)
	if snap.Status != StatusOK {
		t.Fatalf("status %s (%s)", snap.Status, snap.Reason)
	}
	if snap.Version != "28.1.1" || snap.APIVersion != "1.49" {
		t.Errorf("version = %s api = %s", snap.Version, snap.APIVersion)
	}
	var names []string
	for _, c := range snap.Containers {
		names = append(names, c.Name)
	}
	if !reflect.DeepEqual(names, []string{"billing-db", "cache", "web"}) {
		t.Errorf("containers = %v; want sorted, without the one that publishes nothing", names)
	}
	if n := len(snap.Containers[0].Ports); n != 2 {
		t.Errorf("billing-db ports = %d, want 2 after removing the duplicate entry", n)
	}
	if snap.UDPPublished != 1 {
		t.Errorf("udp published = %d, want 1", snap.UDPPublished)
	}
	want := []string{"GET /version", "GET /containers/json"}
	if got := e.Requests(); !reflect.DeepEqual(got, want) {
		t.Errorf("requests = %v, want exactly %v", got, want)
	}
}

func TestQueryShowcaseIgnoresUnpublished(t *testing.T) {
	e := testutil.FakeEngine(t, "showcase")
	snap := Query(context.Background(), e.Socket, DefaultLimits)
	for _, c := range snap.Containers {
		for _, p := range c.Ports {
			if p.HostPort == 0 {
				t.Errorf("%s: exposed but unpublished port returned", c.Name)
			}
		}
	}
}

func TestQueryDoesNotFollowRedirects(t *testing.T) {
	e := testutil.ServeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://198.51.100.9/version", http.StatusFound)
	})
	snap := Query(context.Background(), e.Socket, DefaultLimits)
	if snap.Status != StatusError || snap.Reason != "engine_http_302" {
		t.Errorf("status %s reason %s, want error engine_http_302", snap.Status, snap.Reason)
	}
	if got := e.Requests(); len(got) != 1 {
		t.Errorf("requests = %v, want a single request and no redirect", got)
	}
}

func TestQueryResponseCap(t *testing.T) {
	e := testutil.ServeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Write([]byte(`{"Version":"28.0.0"}`))
			return
		}
		w.Write([]byte("[" + strings.Repeat(`{"Id":"x","Names":["/n"],"Ports":[]},`, 2000) + `{}]`))
	})
	lim := DefaultLimits
	lim.MaxContainersBody = 4096
	snap := Query(context.Background(), e.Socket, lim)
	if snap.Reason != "engine_response_too_large" {
		t.Errorf("reason = %s, want engine_response_too_large", snap.Reason)
	}
}

func TestQueryInvalidJSON(t *testing.T) {
	e := testutil.ServeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Version":`))
	})
	if snap := Query(context.Background(), e.Socket, DefaultLimits); snap.Reason != "engine_response_invalid" {
		t.Errorf("reason = %s", snap.Reason)
	}
}

func TestQuerySocketDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses socket permissions")
	}
	e := testutil.FakeEngine(t, "proxy-on")
	if err := os.Chmod(e.Socket, 0o000); err != nil {
		t.Fatal(err)
	}
	snap := Query(context.Background(), e.Socket, DefaultLimits)
	if snap.Status != StatusDenied || snap.Reason != "engine_socket_denied" {
		t.Errorf("status %s reason %s, want denied engine_socket_denied", snap.Status, snap.Reason)
	}
}

func TestQueryExplicitSocketMissing(t *testing.T) {
	// Auto mode never queries a missing path, so this is a mistyped
	// --docker path: an error and a visibility gap, not "no engine".
	snap := Query(context.Background(), filepath.Join(shortDir(t), "missing.sock"), DefaultLimits)
	if snap.Status != StatusError || snap.Reason != "engine_socket_missing" {
		t.Errorf("status %s reason %s", snap.Status, snap.Reason)
	}
}

func TestQueryHostileNamesAreKept(t *testing.T) {
	e := testutil.FakeEngine(t, "hostile")
	snap := Query(context.Background(), e.Socket, DefaultLimits)
	if snap.Status != StatusOK || len(snap.Containers) != 2 {
		t.Fatalf("status %s, %d containers", snap.Status, len(snap.Containers))
	}
	// The engine package keeps raw names; escaping is the renderer's job.
	if !strings.Contains(snap.Containers[0].Name+snap.Containers[1].Name, "\x1b[31m") {
		t.Error("raw name lost before rendering")
	}
}

// shortDir keeps unix socket paths under the ~104-byte platform limit.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "bse")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestResolve(t *testing.T) {
	if _, off, _ := Resolve("off"); !off {
		t.Error("off must disable the engine")
	}
	if p, off, absent := Resolve("/srv/engine.sock"); p != "/srv/engine.sock" || off || absent {
		t.Error("an explicit path must be used as given")
	}
}

func TestLoopbackL2Fixed(t *testing.T) {
	tests := []struct {
		v            string
		fixed, known bool
	}{
		{"28.0.0", true, true},
		{"v28.0.0", true, true},
		{"28.0.1", true, true},
		{"28.3.3", true, true},
		{"29.0.0", true, true},
		{"28.1.0-rc.1", true, true},
		{"28.0.0-rc.2", false, true},
		{"27.5.1", false, true},
		{"20.10.24", false, true},
		{"28.0", true, true},
		{"", false, false},
		{"dev", false, false},
		{"28", false, false},
		{"28.x.1", false, false},
		{"1.2.3.4", false, false},
	}
	for _, tc := range tests {
		fixed, known := LoopbackL2Fixed(tc.v)
		if fixed != tc.fixed || known != tc.known {
			t.Errorf("LoopbackL2Fixed(%q) = %v, %v; want %v, %v", tc.v, fixed, known, tc.fixed, tc.known)
		}
	}
}

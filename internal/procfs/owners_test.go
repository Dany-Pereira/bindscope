package procfs

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Dany-Pereira/bindscope/internal/testutil"
)

func want(inodes ...uint64) map[uint64]struct{} {
	m := map[uint64]struct{}{}
	for _, i := range inodes {
		m[i] = struct{}{}
	}
	return m
}

func TestFindOwnersProxy(t *testing.T) {
	root := testutil.ProcTree(t, "proxy-on")
	res := FindOwners(context.Background(), root, want(41001, 41002, 41010, 41020, 99999), DefaultLimits)
	if !res.Complete() {
		t.Fatalf("walk not complete: %+v", res)
	}
	cases := map[uint64]Process{
		41001: {PID: 2101, Name: "docker-proxy"},
		41002: {PID: 2101, Name: "docker-proxy"},
		41010: {PID: 2102, Name: "docker-proxy"},
		41020: {PID: 2120, Name: "docker-proxy"},
	}
	for ino, p := range cases {
		got := res.Owners[ino]
		if len(got) != 1 || got[0] != p {
			t.Errorf("owners[%d] = %+v, want %+v", ino, got, p)
		}
	}
	if _, ok := res.Owners[99999]; ok {
		t.Error("an inode held by no process must stay unresolved")
	}
}

func TestFindOwnersRace(t *testing.T) {
	root := testutil.ProcTree(t, "race")
	res := FindOwners(context.Background(), root, want(51001, 51002, 51003), DefaultLimits)
	if res.RaceEvents == 0 {
		t.Error("a pid without an fd directory must count as a race")
	}
	if got := res.Owners[51002]; len(got) != 1 || got[0].PID != 4001 || got[0].Name != "" || got[0].NameReason != "proc_race" {
		t.Errorf("owners[51002] = %+v, want pid 4001 with name unknown (proc_race)", got)
	}
	if got := res.Owners[51003]; len(got) != 1 || got[0].Name != "caddy" {
		t.Errorf("owners[51003] = %+v, want caddy", got)
	}
	if _, ok := res.Owners[51001]; ok {
		t.Error("inode 51001 has no owner in the fixture")
	}
}

func TestFindOwnersPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions")
	}
	root := testutil.ProcTree(t, "proxy-on")
	fd := filepath.Join(root, "2101", "fd")
	if err := os.Chmod(fd, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(fd, 0o755) })
	res := FindOwners(context.Background(), root, want(41001, 41010), DefaultLimits)
	if res.PIDsDenied != 1 {
		t.Errorf("denied = %d, want 1", res.PIDsDenied)
	}
	if _, ok := res.Owners[41001]; ok {
		t.Error("a socket in an unreadable fd directory must stay unresolved")
	}
	if len(res.Owners[41010]) != 1 {
		t.Error("the walk must continue past a denied process")
	}
}

func TestFindOwnersFDCap(t *testing.T) {
	root := testutil.ProcTree(t, "proxy-on")
	lim := DefaultLimits
	lim.MaxFDLinks = 1
	res := FindOwners(context.Background(), root, want(41001, 41002, 41010, 41020), lim)
	if !res.Truncated {
		t.Error("the fd link cap must mark the walk truncated")
	}
}

func TestFindOwnersTimeBudget(t *testing.T) {
	root := testutil.ProcTree(t, "proxy-on")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := FindOwners(ctx, root, want(41001), DefaultLimits); !res.TimedOut {
		t.Error("a cancelled context must stop the walk")
	}
}

func TestScanPIDHonorsBudget(t *testing.T) {
	root := testutil.ProcTree(t, "proxy-on")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := OwnerResult{Owners: map[uint64][]Process{}}
	scanPID(ctx, root, 2101, want(41001, 41002), DefaultLimits, &res)
	if !res.TimedOut || res.FDLinksRead != 0 || len(res.Owners) != 0 {
		t.Errorf("a spent budget must stop the fd walk inside one process: %+v", res)
	}
}

func TestSocketInode(t *testing.T) {
	good := map[string]uint64{"socket:[1]": 1, "socket:[41001]": 41001}
	for in, w := range good {
		if got, ok := socketInode(in); !ok || got != w {
			t.Errorf("socketInode(%q) = %d, %v", in, got, ok)
		}
	}
	for _, in := range []string{"socket:[]", "socket:[0]", "socket:[x]", "pipe:[5]", "socket:[5", "/dev/null", "socket:[-1]"} {
		if _, ok := socketInode(in); ok {
			t.Errorf("socketInode(%q) accepted", in)
		}
	}
}

func TestSysinfo(t *testing.T) {
	root := testutil.ProcTree(t, "ipv6")
	if b := ReadBindV6Only(root); !b.Known || b.Value != 1 {
		t.Errorf("bindv6only = %+v, want 1", b)
	}
	if b := ReadBindV6Only(t.TempDir()); b.Known || b.Reason != "missing" {
		t.Errorf("missing bindv6only = %+v", b)
	}
	if ns := NetNamespace(root); ns != "net:[4026531840]" {
		t.Errorf("netns = %q", ns)
	}
	if h := DetectHidepid(root, DefaultLimits); !h.Known || h.Active {
		t.Errorf("hidepid = %+v, want known and inactive", h)
	}
	hp := testutil.ProcTree(t, "hidepid")
	if h := DetectHidepid(hp, DefaultLimits); !h.Active || h.Value != "2" {
		t.Errorf("hidepid = %+v, want active 2", h)
	}
}

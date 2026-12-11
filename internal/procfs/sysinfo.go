package procfs

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// BindV6Only is the net.ipv6.bindv6only setting. It is the default for new
// IPv6 sockets only: a socket may override it with IPV6_V6ONLY, and that
// per-socket option is not exposed in procfs.
type BindV6Only struct {
	Value  int  // 0 or 1; meaningful only when Known
	Known  bool // false when the setting could not be read
	Reason string
}

// ReadBindV6Only reads <root>/sys/net/ipv6/bindv6only.
func ReadBindV6Only(root string) BindV6Only {
	b, err := readSmall(filepath.Join(root, "sys", "net", "ipv6", "bindv6only"), 16)
	if err != nil {
		return BindV6Only{Reason: errReason(err)}
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || (v != 0 && v != 1) {
		return BindV6Only{Reason: "unparseable"}
	}
	return BindV6Only{Value: v, Known: true}
}

// Hidepid reports whether the procfs mount hides other users' processes.
type Hidepid struct {
	Active bool
	Known  bool
	Value  string
}

// DetectHidepid inspects <root>/self/mountinfo for a proc mount at the
// default mount point or at root with a hidepid option other than 0/off.
func DetectHidepid(root string, lim Limits) Hidepid {
	b, err := readSmall(filepath.Join(root, "self", "mountinfo"), lim.MaxSmallFile)
	if err != nil {
		return Hidepid{}
	}
	clean := filepath.Clean(root)
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		// mountinfo: id parent major:minor root mountpoint opts ... - fstype source superopts
		left, right, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) < 5 || len(rf) < 3 || rf[0] != "proc" {
			continue
		}
		if mp := lf[4]; mp != "/proc" && mp != clean {
			continue
		}
		for _, opt := range strings.Split(rf[2], ",") {
			if v, ok := strings.CutPrefix(opt, "hidepid="); ok {
				return Hidepid{Active: v != "0" && v != "off", Known: true, Value: v}
			}
		}
		return Hidepid{Known: true, Value: "0"}
	}
	return Hidepid{}
}

// NetNamespace returns the network namespace identifier of the reader, such
// as "net:[4026531840]", or "" when it cannot be read.
func NetNamespace(root string) string {
	t, err := os.Readlink(filepath.Join(root, "self", "ns", "net"))
	if err != nil || !strings.HasPrefix(t, "net:[") || len(t) > 64 {
		return ""
	}
	return t
}

func errReason(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	default:
		return "read_error"
	}
}

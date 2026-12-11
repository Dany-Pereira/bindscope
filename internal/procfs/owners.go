package procfs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Process is a process that holds a socket file descriptor.
type Process struct {
	PID  int
	Name string // empty when the name could not be read; see NameReason
	// NameReason explains an empty Name (for example "proc_race").
	NameReason string
}

// OwnerResult maps socket inodes to the processes holding them.
type OwnerResult struct {
	Owners      map[uint64][]Process
	PIDsSeen    int
	PIDsDenied  int // fd directory not readable (another user, hidepid)
	RaceEvents  int // a process or fd vanished during the walk
	FDLinksRead int
	Truncated   bool // MaxFDLinks reached
	TimedOut    bool
	Err         string // set when the procfs root itself could not be listed
}

// Complete reports whether every visible process was fully inspected.
func (r OwnerResult) Complete() bool {
	return r.Err == "" && r.PIDsDenied == 0 && r.RaceEvents == 0 && !r.Truncated && !r.TimedOut
}

// FindOwners walks <root>/<pid>/fd and resolves "socket:[inode]" links for
// the inodes in want. Per-entry ENOENT, ESRCH and EACCES are tolerated and
// counted; the walk never aborts on a single process.
func FindOwners(ctx context.Context, root string, want map[uint64]struct{}, lim Limits) OwnerResult {
	res := OwnerResult{Owners: map[uint64][]Process{}}
	entries, err := os.ReadDir(root)
	if err != nil {
		res.Err = "proc_root_unreadable"
		return res
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)

	for _, pid := range pids {
		if ctx.Err() != nil {
			res.TimedOut = true
			break
		}
		if res.FDLinksRead >= lim.MaxFDLinks {
			res.Truncated = true
			break
		}
		res.PIDsSeen++
		scanPID(ctx, root, pid, want, lim, &res)
	}
	for ino := range res.Owners {
		ps := res.Owners[ino]
		sort.Slice(ps, func(i, j int) bool { return ps[i].PID < ps[j].PID })
	}
	return res
}

func scanPID(ctx context.Context, root string, pid int, want map[uint64]struct{}, lim Limits, res *OwnerResult) {
	pidDir := filepath.Join(root, strconv.Itoa(pid))
	fdDir := filepath.Join(pidDir, "fd")
	d, err := os.Open(fdDir)
	if err != nil {
		classifyPIDErr(err, res)
		return
	}
	defer d.Close()

	var proc *Process
	seen := map[uint64]bool{}
	for {
		// One process can hold millions of fds: check the budget per batch.
		if ctx.Err() != nil {
			res.TimedOut = true
			return
		}
		batch, err := d.ReadDir(256)
		for _, e := range batch {
			if res.FDLinksRead >= lim.MaxFDLinks {
				res.Truncated = true
				return
			}
			res.FDLinksRead++
			target, lerr := os.Readlink(filepath.Join(fdDir, e.Name()))
			if lerr != nil {
				// A closed fd or an exited process between readdir and
				// readlink is a race; a denied link is a visibility gap.
				if isGone(lerr) {
					res.RaceEvents++
					continue
				}
				if errors.Is(lerr, fs.ErrPermission) {
					res.PIDsDenied++
					return
				}
				continue
			}
			ino, ok := socketInode(target)
			if !ok || seen[ino] {
				continue
			}
			if _, wanted := want[ino]; !wanted {
				continue
			}
			seen[ino] = true
			if proc == nil {
				p := readProcess(pidDir, pid, lim)
				proc = &p
			}
			res.Owners[ino] = append(res.Owners[ino], *proc)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				classifyPIDErr(err, res)
			}
			return
		}
	}
}

func classifyPIDErr(err error, res *OwnerResult) {
	switch {
	case isGone(err):
		res.RaceEvents++
	case errors.Is(err, fs.ErrPermission):
		res.PIDsDenied++
	default:
		res.RaceEvents++
	}
}

func isGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// socketInode parses "socket:[12345]".
func socketInode(target string) (uint64, bool) {
	const prefix, suffix = "socket:[", "]"
	if !strings.HasPrefix(target, prefix) || !strings.HasSuffix(target, suffix) {
		return 0, false
	}
	n, err := strconv.ParseUint(target[len(prefix):len(target)-len(suffix)], 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
}

func readProcess(pidDir string, pid int, lim Limits) Process {
	b, err := readSmall(filepath.Join(pidDir, "comm"), 256)
	if err != nil {
		reason := "proc_race"
		if errors.Is(err, fs.ErrPermission) {
			reason = "permission_denied"
		}
		return Process{PID: pid, NameReason: reason}
	}
	name := strings.TrimSuffix(string(b), "\n")
	if name == "" {
		return Process{PID: pid, NameReason: "empty_comm"}
	}
	return Process{PID: pid, Name: name}
}

// readSmall reads at most max bytes from a regular file.
func readSmall(path string, max int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// errNotRegular rejects FIFOs, devices and directories, whose open or read
// could block past the time budget.
var errNotRegular = errors.New("not a regular file")

// openRegular opens path only if it is a regular file. procfs entries read
// by this package are regular files.
func openRegular(path string) (*os.File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	return os.Open(path)
}

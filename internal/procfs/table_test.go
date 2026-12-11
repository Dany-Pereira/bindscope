package procfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dany-Pereira/bindscope/internal/testutil"
)

var le = binary.LittleEndian

func TestReadTableShowcase(t *testing.T) {
	root := testutil.ProcTree(t, "showcase")
	socks, st := ReadTable(context.Background(), root, ProtoTCP, le, DefaultLimits)
	if st.Status != StatusOK || st.Malformed != 0 || st.PortZero != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if st.Lines != 6 || st.Listening != 5 || len(socks) != 5 {
		t.Fatalf("lines=%d listening=%d sockets=%d; want 6, 5, 5", st.Lines, st.Listening, len(socks))
	}
	want := map[string]uint64{
		"127.0.0.53:53": 31001, "0.0.0.0:22": 31002, "127.0.0.1:3000": 31003,
		"10.0.0.5:3306": 31004, "0.0.0.0:11211": 31005,
	}
	for _, s := range socks {
		k := fmt.Sprintf("%s:%d", s.Addr, s.Port)
		if want[k] != s.Inode {
			t.Errorf("socket %s inode %d, want %d", k, s.Inode, want[k])
		}
		if s.Proto != ProtoTCP {
			t.Errorf("socket %s proto %s", k, s.Proto)
		}
	}
	if socks[3].UID != 27 {
		t.Errorf("uid = %d, want 27", socks[3].UID)
	}
}

func TestReadTableTruncatedAndMalformed(t *testing.T) {
	root := testutil.ProcTree(t, "truncated")
	socks, st := ReadTable(context.Background(), root, ProtoTCP, le, DefaultLimits)
	if st.Listening != 2 || len(socks) != 2 {
		t.Fatalf("listening = %d, want 2 (%+v)", st.Listening, st)
	}
	if st.PortZero != 1 {
		t.Errorf("port zero = %d, want 1", st.PortZero)
	}
	if st.Malformed != 3 {
		t.Errorf("malformed = %d, want 3", st.Malformed)
	}
	if st.Status != StatusOK {
		t.Errorf("status = %s, want ok: malformed rows are counted, not fatal", st.Status)
	}
}

func TestReadTableMissing(t *testing.T) {
	root := t.TempDir()
	if _, st := ReadTable(context.Background(), root, ProtoTCP6, le, DefaultLimits); st.Status != StatusAbsent {
		t.Errorf("missing tcp6 status = %s, want absent", st.Status)
	}
	if _, st := ReadTable(context.Background(), root, ProtoTCP, le, DefaultLimits); st.Status != StatusError {
		t.Errorf("missing tcp status = %s, want error", st.Status)
	}
}

func TestReadTablePermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "net", "tcp")
	if err := os.WriteFile(p, []byte("x\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, st := ReadTable(context.Background(), root, ProtoTCP, le, DefaultLimits); st.Status != StatusDenied {
		t.Errorf("status = %s, want denied", st.Status)
	}
}

const sampleRow = "   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 31003 1 0000000000000000 100 0 0 10 0\n"

func TestParseTableSizeCap(t *testing.T) {
	data := strings.Repeat(sampleRow, 10)
	lim := DefaultLimits
	lim.MaxTableBytes = int64(len(sampleRow)*3 + 10) // three full rows and a cut fourth
	socks, st := ParseTable(context.Background(), strings.NewReader(data), ProtoTCP, le, lim)
	if !st.Truncated || st.Status != StatusPartial || st.Reason != "size_cap" {
		t.Fatalf("stats = %+v, want truncated by size cap", st)
	}
	if len(socks) != 3 || st.Malformed != 0 {
		t.Errorf("sockets = %d malformed = %d; want 3 complete rows and the cut row dropped", len(socks), st.Malformed)
	}
}

func TestParseTableLongLine(t *testing.T) {
	data := sampleRow + "   1: " + strings.Repeat("A", 4096) + "\n" + sampleRow
	socks, st := ParseTable(context.Background(), strings.NewReader(data), ProtoTCP, le, DefaultLimits)
	if len(socks) != 2 || st.Malformed != 1 {
		t.Errorf("sockets = %d malformed = %d; want 2 and 1", len(socks), st.Malformed)
	}
}

func TestParseTableProtoMismatch(t *testing.T) {
	v6row := "   0: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
	socks, st := ParseTable(context.Background(), strings.NewReader(v6row), ProtoTCP, le, DefaultLimits)
	if len(socks) != 0 || st.Malformed != 1 {
		t.Errorf("a tcp6 row in the tcp table must be malformed; got %d sockets, %+v", len(socks), st)
	}
}

func TestParseTableTimeBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, st := ParseTable(ctx, strings.NewReader(sampleRow), ProtoTCP, le, DefaultLimits)
	if !st.TimedOut || st.Reason != "time_budget" {
		t.Errorf("stats = %+v, want time_budget", st)
	}
}

// cancelAfterFirstRead cancels the context once the parser has started.
type cancelAfterFirstRead struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (c *cancelAfterFirstRead) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.cancel()
	return n, err
}

func TestParseTableBudgetOnBlankLines(t *testing.T) {
	// One counted row, then only blank lines: st.Lines stays at 1, so the
	// budget check must not depend on it.
	ctx, cancel := context.WithCancel(context.Background())
	data := sampleRow + strings.Repeat("\n", 200000)
	_, st := ParseTable(ctx, &cancelAfterFirstRead{r: strings.NewReader(data), cancel: cancel}, ProtoTCP, le, DefaultLimits)
	if !st.TimedOut || st.Reason != "time_budget" {
		t.Errorf("stats = %+v, want time_budget", st)
	}
}

func TestParseTableTensOfThousands(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	const n = 60000
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%4d: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 %d 1 0000000000000000 100 0 0 10 0\n", i, i%65535+1, 100000+i)
	}
	start := time.Now()
	socks, st := ParseTable(context.Background(), &b, ProtoTCP, le, DefaultLimits)
	if len(socks) != n || st.Malformed != 0 {
		t.Fatalf("parsed %d sockets, %d malformed; want %d and 0", len(socks), st.Malformed, n)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("parsing %d rows took %s", n, d)
	}
}

func FuzzParseTable(f *testing.F) {
	f.Add([]byte(sampleRow), false)
	f.Add([]byte("  sl  local_address rem_address st\n"+sampleRow+"   1: 00000000:0000 00000000:0000 0A 0 0 0 0 0 0\n"), false)
	f.Add([]byte("   0: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"), true)
	f.Add([]byte("\x00\xff\n\n:::::\n"), true)
	f.Fuzz(func(t *testing.T, data []byte, v6 bool) {
		proto := ProtoTCP
		if v6 {
			proto = ProtoTCP6
		}
		lim := DefaultLimits
		lim.MaxTableBytes = 1 << 16
		socks, st := ParseTable(context.Background(), bytes.NewReader(data), proto, le, lim)
		if st.Listening != len(socks) {
			t.Fatalf("Listening %d != len(sockets) %d", st.Listening, len(socks))
		}
		for _, s := range socks {
			if s.Port == 0 {
				t.Fatal("port 0 socket returned")
			}
			if s.Proto != proto || s.Addr.Is4() != (proto == ProtoTCP) {
				t.Fatalf("socket %v does not match table %s", s, proto)
			}
		}
		if st.Malformed < 0 || st.PortZero < 0 || st.Lines < st.Listening {
			t.Fatalf("inconsistent stats %+v", st)
		}
	})
}

func TestReadTableRejectsFIFO(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(filepath.Join(root, "net", "tcp")); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan TableStats, 1)
	go func() {
		_, st := ReadTable(context.Background(), root, ProtoTCP, le, DefaultLimits)
		done <- st
	}()
	select {
	case st := <-done:
		if st.Status != StatusError {
			t.Errorf("status = %s, want error for a FIFO", st.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadTable blocked on a FIFO")
	}
}

package procfs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strconv"
)

// Proto is the kernel table a socket was read from.
type Proto string

const (
	ProtoTCP  Proto = "tcp"
	ProtoTCP6 Proto = "tcp6"
)

// stateListen is TCP_LISTEN as printed in the "st" column.
const stateListen = "0A"

// Socket is one LISTEN row of a kernel TCP table.
type Socket struct {
	Proto Proto
	Addr  netip.Addr
	Port  uint16
	UID   uint32
	Inode uint64
}

// Source status values shared by every reader in this module.
const (
	StatusOK      = "ok"
	StatusPartial = "partial"
	StatusAbsent  = "absent"
	StatusDenied  = "denied"
	StatusError   = "error"
)

// TableStats describes how a table read went.
type TableStats struct {
	Proto     Proto
	Status    string
	Reason    string
	Lines     int
	Listening int
	Malformed int
	PortZero  int
	Truncated bool
	TimedOut  bool
}

// Limits bounds every read performed by this package.
type Limits struct {
	MaxTableBytes int64 // per socket table
	MaxLineBytes  int   // per table line
	MaxFDLinks    int   // total fd links inspected across all processes
	MaxSmallFile  int64 // comm, sysctl, mountinfo
}

// DefaultLimits keeps the tool responsive with tens of thousands of sockets.
var DefaultLimits = Limits{
	MaxTableBytes: 64 << 20,
	MaxLineBytes:  512,
	MaxFDLinks:    4 << 20,
	MaxSmallFile:  1 << 20,
}

// ReadTable opens <root>/net/<proto> and parses its LISTEN rows.
func ReadTable(ctx context.Context, root string, proto Proto, order binary.ByteOrder, lim Limits) ([]Socket, TableStats) {
	f, err := openRegular(filepath.Join(root, "net", string(proto)))
	if err != nil {
		st := TableStats{Proto: proto}
		switch {
		case errors.Is(err, fs.ErrNotExist) && proto == ProtoTCP6:
			st.Status, st.Reason = StatusAbsent, "ipv6_table_missing"
		case errors.Is(err, fs.ErrNotExist):
			st.Status, st.Reason = StatusError, "table_missing"
		case errors.Is(err, fs.ErrPermission):
			st.Status, st.Reason = StatusDenied, "permission_denied"
		default:
			st.Status, st.Reason = StatusError, "read_error"
		}
		return nil, st
	}
	defer f.Close()
	return ParseTable(ctx, f, proto, order, lim)
}

// ParseTable parses a kernel TCP table. Only LISTEN rows are returned. Rows
// with port 0 and malformed rows are counted, never silently dropped.
func ParseTable(ctx context.Context, r io.Reader, proto Proto, order binary.ByteOrder, lim Limits) ([]Socket, TableStats) {
	st := TableStats{Proto: proto, Status: StatusOK}
	lr := &io.LimitedReader{R: r, N: lim.MaxTableBytes}
	br := bufio.NewReaderSize(lr, lim.MaxLineBytes)
	var out []Socket
	first := true

	// reads counts every line, including blank ones, so the budget is
	// checked even when no row is counted in st.Lines.
	for reads := 0; ; reads++ {
		if reads%4096 == 0 && ctx.Err() != nil {
			st.TimedOut = true
			st.Status, st.Reason = StatusPartial, "time_budget"
			return out, st
		}
		line, tooLong, err := readLine(br)
		if errors.Is(err, io.EOF) && lr.N == 0 {
			// The size cap ended the read. A final line without its newline
			// was cut by the cap and is not parsed.
			st.Truncated = true
			st.Status, st.Reason = StatusPartial, "size_cap"
			return out, st
		}
		if len(line) == 0 && !tooLong && err != nil {
			if !errors.Is(err, io.EOF) {
				st.Status, st.Reason = StatusPartial, "read_error"
			}
			return out, st
		}
		if len(bytes.TrimSpace(line)) == 0 && !tooLong {
			if err != nil {
				return out, st
			}
			continue
		}
		st.Lines++
		isHeader := first && bytes.HasPrefix(bytes.TrimSpace(line), []byte("sl"))
		first = false
		switch {
		case isHeader:
			st.Lines--
		case tooLong:
			st.Malformed++
		default:
			s, listening, ok := parseRow(line, proto, order)
			switch {
			case !ok:
				st.Malformed++
			case !listening:
			case s.Port == 0:
				st.PortZero++
			default:
				st.Listening++
				out = append(out, s)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				st.Status, st.Reason = StatusPartial, "read_error"
			}
			return out, st
		}
	}
}

// readLine returns one line without its terminator. Lines longer than the
// reader buffer are consumed to their end and reported as tooLong.
func readLine(br *bufio.Reader) ([]byte, bool, error) {
	line, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		return nil, true, err
	}
	return bytes.TrimRight(line, "\r\n"), false, err
}

// parseRow parses one data row. listening reports whether the row is in the
// LISTEN state; ok is false when the row is malformed.
func parseRow(line []byte, proto Proto, order binary.ByteOrder) (s Socket, listening, ok bool) {
	f := bytes.Fields(line)
	if len(f) < 10 || len(f[0]) < 2 || f[0][len(f[0])-1] != ':' {
		return s, false, false
	}
	if len(f[3]) != 2 {
		return s, false, false
	}
	if _, err := strconv.ParseUint(string(f[3]), 16, 8); err != nil {
		return s, false, false
	}
	addr, port, err := DecodeAddr(string(f[1]), order)
	if err != nil {
		return s, false, false
	}
	if (proto == ProtoTCP) != addr.Is4() {
		return s, false, false
	}
	if string(f[3]) != stateListen {
		return s, false, true
	}
	uid, err := strconv.ParseUint(string(f[7]), 10, 32)
	if err != nil {
		return s, false, false
	}
	inode, err := strconv.ParseUint(string(f[9]), 10, 64)
	if err != nil {
		return s, false, false
	}
	return Socket{Proto: proto, Addr: addr, Port: port, UID: uint32(uid), Inode: inode}, true, true
}

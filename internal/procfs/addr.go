// Package procfs reads Linux kernel socket tables and process metadata from a
// procfs tree. Every read is bounded and every path is relative to a
// configurable root, so tests run against fictional fixture trees.
package procfs

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
)

// Scope classifies a bound address.
type Scope string

const (
	ScopeLoopback  Scope = "loopback"
	ScopeWildcard  Scope = "wildcard"
	ScopeLinkLocal Scope = "link-local"
	ScopePrivate   Scope = "private"
	ScopeCGNAT     Scope = "cgnat"
	ScopePublic    Scope = "public"
)

var errBadAddr = errors.New("malformed address")

// DecodeAddr decodes the hexadecimal "ADDR:PORT" pair printed by the kernel in
// /proc/net/tcp and /proc/net/tcp6.
//
// The kernel prints IPv4 addresses as one 32-bit word (%08X) and IPv6
// addresses as four 32-bit words, each word taken from memory in host byte
// order. order must be the byte order of the host that produced the table.
// The port is printed after ntohs and is therefore already big-endian text.
func DecodeAddr(field string, order binary.ByteOrder) (netip.Addr, uint16, error) {
	colon := -1
	for i := 0; i < len(field); i++ {
		if field[i] == ':' {
			if colon != -1 {
				return netip.Addr{}, 0, errBadAddr
			}
			colon = i
		}
	}
	if colon == -1 || len(field)-colon-1 != 4 {
		return netip.Addr{}, 0, errBadAddr
	}
	hexAddr, hexPort := field[:colon], field[colon+1:]

	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, errBadAddr
	}

	switch len(hexAddr) {
	case 8:
		w, err := parseWord(hexAddr)
		if err != nil {
			return netip.Addr{}, 0, err
		}
		var b [4]byte
		order.PutUint32(b[:], w)
		return netip.AddrFrom4(b), uint16(port), nil
	case 32:
		var b [16]byte
		for i := 0; i < 4; i++ {
			w, err := parseWord(hexAddr[i*8 : i*8+8])
			if err != nil {
				return netip.Addr{}, 0, err
			}
			order.PutUint32(b[i*4:i*4+4], w)
		}
		return netip.AddrFrom16(b), uint16(port), nil
	default:
		return netip.Addr{}, 0, errBadAddr
	}
}

func parseWord(s string) (uint32, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return 0, errBadAddr
		}
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, errBadAddr
	}
	return uint32(v), nil
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Classify returns the scope of addr and whether addr is an IPv4-mapped IPv6
// address. Mapped addresses are classified by their embedded IPv4 address.
func Classify(addr netip.Addr) (Scope, bool) {
	mapped := addr.Is4In6()
	a := addr
	if mapped {
		a = addr.Unmap()
	}
	switch {
	case a.IsUnspecified():
		return ScopeWildcard, mapped
	case a.IsLoopback():
		return ScopeLoopback, mapped
	case a.IsLinkLocalUnicast():
		return ScopeLinkLocal, mapped
	case a.IsPrivate():
		return ScopePrivate, mapped
	case a.Is4() && cgnatPrefix.Contains(a):
		return ScopeCGNAT, mapped
	default:
		return ScopePublic, mapped
	}
}

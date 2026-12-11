package procfs

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDecodeAddr(t *testing.T) {
	le := binary.LittleEndian
	tests := []struct {
		name  string
		field string
		order binary.ByteOrder
		addr  string
		port  uint16
	}{
		{"v4 loopback", "0100007F:0BB8", le, "127.0.0.1", 3000},
		{"v4 wildcard", "00000000:0016", le, "0.0.0.0", 22},
		{"v4 private", "0500000A:0CEA", le, "10.0.0.5", 3306},
		{"v4 resolver stub", "3500007F:0035", le, "127.0.0.53", 53},
		{"v4 lowercase hex", "0500000a:0cea", le, "10.0.0.5", 3306},
		{"v4 big-endian host", "7F000001:0BB8", binary.BigEndian, "127.0.0.1", 3000},
		{"v6 loopback", "00000000000000000000000001000000:20FB", le, "::1", 8443},
		{"v6 wildcard", "00000000000000000000000000000000:01BB", le, "::", 443},
		{"v6 link-local", "000080FE000000000000000001000000:238C", le, "fe80::1", 9100},
		{"v6 unique local", "000000FD000000000000000010000000:1538", le, "fd00::10", 5432},
		{"v6 documentation", "B80D0120000000000000000010000000:01BB", le, "2001:db8::10", 443},
		{"v4-mapped loopback", "0000000000000000FFFF00000100007F:1B58", le, "::ffff:127.0.0.1", 7000},
		{"v4-mapped public", "0000000000000000FFFF00000A7100CB:1F90", le, "::ffff:203.0.113.10", 8080},
		{"v6 big-endian host", "20010DB8000000000000000000000010:01BB", binary.BigEndian, "2001:db8::10", 443},
		{"max port", "0100007F:FFFF", le, "127.0.0.1", 65535},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, port, err := DecodeAddr(tc.field, tc.order)
			if err != nil {
				t.Fatalf("DecodeAddr(%q) error: %v", tc.field, err)
			}
			if want := netip.MustParseAddr(tc.addr); addr != want {
				t.Errorf("addr = %s, want %s", addr, want)
			}
			if port != tc.port {
				t.Errorf("port = %d, want %d", port, tc.port)
			}
		})
	}
}

func TestDecodeAddrRejectsMalformed(t *testing.T) {
	bad := []string{
		"", ":", "0100007F", "0100007F:", "0100007F:BB8", "0100007F:0BB8A",
		"0100007G:0BB8", "0100007F:0BBG", "0100007F:0BB8:00", "+100007F:0BB8",
		"0100007F:+BB8", "100007F:0BB8", "0000000000000000000000000100000:0016",
		"0x00007F:0BB8", " 100007F:0BB8", "0100007F:-001",
	}
	for _, f := range bad {
		if _, _, err := DecodeAddr(f, binary.LittleEndian); err == nil {
			t.Errorf("DecodeAddr(%q) accepted malformed input", f)
		}
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		addr   string
		scope  Scope
		mapped bool
	}{
		{"127.0.0.1", ScopeLoopback, false},
		{"127.10.20.30", ScopeLoopback, false},
		{"::1", ScopeLoopback, false},
		{"::ffff:127.0.0.1", ScopeLoopback, true},
		{"0.0.0.0", ScopeWildcard, false},
		{"::", ScopeWildcard, false},
		{"::ffff:0.0.0.0", ScopeWildcard, true},
		{"169.254.10.1", ScopeLinkLocal, false},
		{"fe80::1", ScopeLinkLocal, false},
		{"10.0.0.5", ScopePrivate, false},
		{"172.16.4.4", ScopePrivate, false},
		{"172.31.255.1", ScopePrivate, false},
		{"192.168.1.10", ScopePrivate, false},
		{"fd00::10", ScopePrivate, false},
		{"::ffff:10.1.2.3", ScopePrivate, true},
		{"100.64.1.2", ScopeCGNAT, false},
		{"100.127.255.254", ScopeCGNAT, false},
		{"::ffff:100.64.1.2", ScopeCGNAT, true},
		{"203.0.113.10", ScopePublic, false},
		{"198.51.100.7", ScopePublic, false},
		{"2001:db8::10", ScopePublic, false},
		{"::ffff:203.0.113.10", ScopePublic, true},
	}
	for _, tc := range tests {
		scope, mapped := Classify(netip.MustParseAddr(tc.addr))
		if scope != tc.scope || mapped != tc.mapped {
			t.Errorf("Classify(%s) = %s, %v; want %s, %v", tc.addr, scope, mapped, tc.scope, tc.mapped)
		}
	}
}

package scan

import (
	"net/netip"
	"testing"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/policy"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
)

func sock(proto procfs.Proto, addr string, port uint16, inode uint64) procfs.Socket {
	return procfs.Socket{Proto: proto, Addr: netip.MustParseAddr(addr), Port: port, Inode: inode}
}

func find(t *testing.T, r *Report, proto procfs.Proto, addr string, port uint16) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Proto == proto && f.AddrText == addr && f.Port == port {
			return f
		}
	}
	t.Fatalf("no finding %s %s:%d", proto, addr, port)
	return Finding{}
}

func TestSeverityMatrix(t *testing.T) {
	in := Input{
		EUID: 0,
		Sockets: []procfs.Socket{
			sock(procfs.ProtoTCP, "0.0.0.0", 6379, 1),    // critical wildcard
			sock(procfs.ProtoTCP, "0.0.0.0", 8000, 2),    // wildcard
			sock(procfs.ProtoTCP, "10.0.0.5", 5432, 3),   // critical specific
			sock(procfs.ProtoTCP, "10.0.0.5", 8001, 4),   // specific
			sock(procfs.ProtoTCP, "127.0.0.1", 27017, 5), // critical loopback
			sock(procfs.ProtoTCP6, "::ffff:127.0.0.1", 9, 6),
			sock(procfs.ProtoTCP, "203.0.113.10", 6379, 7),  // critical public
			sock(procfs.ProtoTCP, "203.0.113.10", 8002, 8),  // public
			sock(procfs.ProtoTCP6, "2001:db8::10", 9200, 9), // critical public v6
			sock(procfs.ProtoTCP, "100.64.1.2", 5432, 10),   // critical cgnat
			sock(procfs.ProtoTCP, "169.254.10.1", 8003, 11), // link-local
		},
		Owners:     procfs.OwnerResult{Owners: map[uint64][]procfs.Process{}},
		BindV6Only: procfs.BindV6Only{Known: true},
		Engine:     engine.Snapshot{Status: engine.StatusAbsent},
	}
	r := Build(in)
	cases := []struct {
		proto   procfs.Proto
		addr    string
		port    uint16
		verdict string
		sev     Severity
	}{
		{procfs.ProtoTCP, "0.0.0.0", 6379, VerdictWildcard, SeverityCritical},
		{procfs.ProtoTCP, "0.0.0.0", 8000, VerdictWildcard, SeverityMedium},
		{procfs.ProtoTCP, "10.0.0.5", 5432, VerdictSpecificAddress, SeverityHigh},
		{procfs.ProtoTCP, "10.0.0.5", 8001, VerdictSpecificAddress, SeverityLow},
		{procfs.ProtoTCP, "127.0.0.1", 27017, VerdictLoopbackOnly, SeverityInfo},
		{procfs.ProtoTCP6, "::ffff:127.0.0.1", 9, VerdictLoopbackOnly, SeverityInfo},
		{procfs.ProtoTCP, "203.0.113.10", 6379, VerdictSpecificAddress, SeverityCritical},
		{procfs.ProtoTCP, "203.0.113.10", 8002, VerdictSpecificAddress, SeverityMedium},
		{procfs.ProtoTCP6, "2001:db8::10", 9200, VerdictSpecificAddress, SeverityCritical},
		{procfs.ProtoTCP, "100.64.1.2", 5432, VerdictSpecificAddress, SeverityHigh},
		{procfs.ProtoTCP, "169.254.10.1", 8003, VerdictSpecificAddress, SeverityLow},
	}
	for _, c := range cases {
		f := find(t, r, c.proto, c.addr, c.port)
		if f.VerdictCode != c.verdict || f.Severity != c.sev {
			t.Errorf("%s:%d = %s %s, want %s %s", c.addr, c.port, f.VerdictCode, f.Severity, c.verdict, c.sev)
		}
	}
	if f := find(t, r, procfs.ProtoTCP, "0.0.0.0", 6379); f.Action != ActionWildcardCritical {
		t.Errorf("critical wildcard action = %q", f.Action)
	}
	if f := find(t, r, procfs.ProtoTCP, "203.0.113.10", 6379); f.Action != ActionWildcardCritical {
		t.Errorf("critical public action = %q", f.Action)
	}
	if f := find(t, r, procfs.ProtoTCP, "100.64.1.2", 5432); f.Action != "" {
		t.Errorf("non-public specific bind must not carry an action, got %q", f.Action)
	}
}

func TestUnparseableHostIPIsWorstCase(t *testing.T) {
	in := Input{
		Owners: procfs.OwnerResult{Owners: map[uint64][]procfs.Process{}},
		Engine: engine.Snapshot{Status: engine.StatusOK, Version: "28.0.0", Containers: []engine.Container{{
			Name: "c", ID: "x",
			Ports: []engine.Port{
				{HostIP: "not-an-ip", HostPort: 6379},
				{HostIP: "also-bad", HostPort: 8080},
			},
		}}},
	}
	r := Build(in)
	sev := map[uint16]Severity{}
	for _, f := range r.Findings {
		if f.VerdictCode != VerdictUnknown || f.Confidence != ConfidenceLow {
			t.Errorf("port %d: verdict %s confidence %s", f.Port, f.VerdictCode, f.Confidence)
		}
		sev[f.Port] = f.Severity
	}
	if sev[6379] != SeverityCritical || sev[8080] != SeverityHigh {
		t.Errorf("severities = %v, want 6379 critical and 8080 high", sev)
	}
}

func TestPublishedWithoutSocket(t *testing.T) {
	in := Input{
		EUID:   0,
		Owners: procfs.OwnerResult{Owners: map[uint64][]procfs.Process{}},
		Engine: engine.Snapshot{Status: engine.StatusOK, Version: "28.0.0", Containers: []engine.Container{{
			Name: "db", ID: "x",
			Ports: []engine.Port{{HostIP: "198.51.100.4", HostPort: 5432, ContainerPort: 5432}},
		}}},
	}
	f := find(t, Build(in), procfs.ProtoTCP, "198.51.100.4", 5432)
	if f.Verdict != "HOST_FIREWALL_BYPASS (Docker NAT on 198.51.100.4)" {
		t.Errorf("verdict = %q", f.Verdict)
	}
	if f.SocketObserved || f.Severity != SeverityCritical || f.Confidence != ConfidenceHigh || len(f.Unknowns) != 0 {
		t.Errorf("finding = %+v", f)
	}
}

func TestProxyInference(t *testing.T) {
	in := Input{
		EUID:    0,
		Sockets: []procfs.Socket{sock(procfs.ProtoTCP, "0.0.0.0", 8080, 7)},
		Owners: procfs.OwnerResult{Owners: map[uint64][]procfs.Process{
			7: {{PID: 10, Name: "docker-proxy"}},
		}},
		Engine: engine.Snapshot{Status: engine.StatusDenied, Reason: "engine_socket_denied"},
	}
	f := find(t, Build(in), procfs.ProtoTCP, "0.0.0.0", 8080)
	if f.VerdictCode != VerdictBypass || f.Confidence != ConfidenceMedium || f.SourceUnknown() != "engine_socket_denied" {
		t.Errorf("finding = %+v", f)
	}
}

func TestCriticalFor(t *testing.T) {
	set := CriticalFor(&policy.Policy{
		CriticalAdd:    []policy.CriticalPort{{Port: 8081, Label: "internal-admin"}},
		CriticalRemove: []uint16{9000},
	})
	if set[8081] != "internal-admin" || set[9000] != "" || set[5432] != "postgresql" {
		t.Errorf("overrides not applied: 8081=%q 9000=%q 5432=%q", set[8081], set[9000], set[5432])
	}
	if BuiltinCritical()[9000] == "" {
		t.Error("CriticalFor must not modify the built-in list")
	}
}

func TestParseSeverity(t *testing.T) {
	for _, s := range []string{"none", "info", "low", "medium", "high", "critical", "CRITICAL"} {
		if _, err := ParseSeverity(s); err != nil {
			t.Errorf("ParseSeverity(%q): %v", s, err)
		}
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Error("accepted an invalid severity")
	}
}

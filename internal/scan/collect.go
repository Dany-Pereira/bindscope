package scan

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/policy"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
)

// Config controls one collection run. Function fields are injection points
// for tests; nil selects the real implementation.
type Config struct {
	ProcRoot     string
	Order        binary.ByteOrder
	EUID         int
	DockerMode   string // auto | off | <socket path>
	Policy       *policy.Policy
	PolicyFile   string
	Limits       procfs.Limits
	EngineLimits engine.Limits
	TimeBudget   time.Duration

	ResolveEngine func(mode string) (path string, off, absent bool)
	QueryEngine   func(ctx context.Context, socketPath string) engine.Snapshot
}

// Collect reads every source within the time budget and builds the report.
// It never aborts on a single unreadable source.
func Collect(ctx context.Context, cfg Config) *Report {
	ctx, cancel := context.WithTimeout(ctx, cfg.TimeBudget)
	defer cancel()

	in := Input{
		ProcRoot:   cfg.ProcRoot,
		EUID:       cfg.EUID,
		Critical:   CriticalFor(cfg.Policy),
		Policy:     cfg.Policy,
		PolicyFile: cfg.PolicyFile,
		TimeBudget: cfg.TimeBudget.String(),
	}

	for _, proto := range []procfs.Proto{procfs.ProtoTCP, procfs.ProtoTCP6} {
		socks, st := procfs.ReadTable(ctx, cfg.ProcRoot, proto, cfg.Order, cfg.Limits)
		in.Sockets = append(in.Sockets, socks...)
		in.Tables = append(in.Tables, st)
	}

	want := make(map[uint64]struct{}, len(in.Sockets))
	for _, s := range in.Sockets {
		if s.Inode != 0 {
			want[s.Inode] = struct{}{}
		}
	}
	if len(want) > 0 {
		in.Owners = procfs.FindOwners(ctx, cfg.ProcRoot, want, cfg.Limits)
	} else {
		in.Owners = procfs.OwnerResult{Owners: map[uint64][]procfs.Process{}}
	}
	in.BindV6Only = procfs.ReadBindV6Only(cfg.ProcRoot)
	in.Hidepid = procfs.DetectHidepid(cfg.ProcRoot, cfg.Limits)
	in.NetNS = procfs.NetNamespace(cfg.ProcRoot)
	in.Engine = readEngine(ctx, cfg)
	in.TimedOut = ctx.Err() != nil

	return Build(in)
}

func readEngine(ctx context.Context, cfg Config) engine.Snapshot {
	resolve := cfg.ResolveEngine
	if resolve == nil {
		resolve = engine.Resolve
	}
	path, off, absent := resolve(cfg.DockerMode)
	switch {
	case off:
		return engine.Snapshot{Status: engine.StatusDisabled}
	case absent:
		return engine.Snapshot{Status: engine.StatusAbsent, Reason: "engine_socket_absent"}
	}
	query := cfg.QueryEngine
	if query == nil {
		query = func(ctx context.Context, p string) engine.Snapshot {
			return engine.Query(ctx, p, cfg.EngineLimits)
		}
	}
	return query(ctx, path)
}

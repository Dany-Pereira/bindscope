package scan

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/policy"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
)

// proxyComm is the process name of the Docker userland proxy.
const proxyComm = "docker-proxy"

// Input is everything one run observed. Build is pure: it performs no I/O.
type Input struct {
	ProcRoot   string
	EUID       int
	NetNS      string
	Tables     []procfs.TableStats
	Sockets    []procfs.Socket
	Owners     procfs.OwnerResult
	BindV6Only procfs.BindV6Only
	Hidepid    procfs.Hidepid
	Engine     engine.Snapshot
	Critical   CriticalSet
	Policy     *policy.Policy
	PolicyFile string
	TimeBudget string
	TimedOut   bool
}

type key struct {
	proto procfs.Proto
	addr  netip.Addr
	port  uint16
}

// Build turns observations into a report.
func Build(in Input) *Report {
	r := &Report{
		EUID:       in.EUID,
		Root:       in.EUID == 0,
		NetNS:      in.NetNS,
		ProcRoot:   in.ProcRoot,
		BindV6Only: in.BindV6Only,
		Hidepid:    in.Hidepid,
		PolicyUsed: in.Policy != nil,
		PolicyFile: in.PolicyFile,
		TimeBudget: in.TimeBudget,
		TimedOut:   in.TimedOut,
	}
	if in.Critical == nil {
		in.Critical = BuiltinCritical()
	}

	byKey := map[key]*Finding{}
	var order []key
	for _, s := range in.Sockets {
		k := key{s.Proto, s.Addr, s.Port}
		f, ok := byKey[k]
		if !ok {
			uid := s.UID
			f = &Finding{Port: s.Port, Proto: s.Proto, Addr: s.Addr, AddrText: s.Addr.String(), SocketObserved: true, UID: &uid}
			byKey[k] = f
			order = append(order, k)
		} else {
			r.Duplicates++
		}
		if !slices.Contains(f.Inodes, s.Inode) {
			f.Inodes = append(f.Inodes, s.Inode)
		}
	}

	for _, k := range order {
		attachOwners(byKey[k], in)
	}

	engineOK := in.Engine.Status == engine.StatusOK
	var unparsed []*Finding
	if engineOK {
		for _, c := range in.Engine.Containers {
			for _, p := range c.Ports {
				ref := ContainerRef{Name: c.Name, ID: c.ID, ContainerPort: p.ContainerPort}
				addr, err := netip.ParseAddr(p.HostIP)
				if err != nil {
					unparsed = append(unparsed, &Finding{Port: p.HostPort, Proto: procfs.ProtoTCP, AddrText: p.HostIP,
						Published: true, Containers: []ContainerRef{ref}})
					continue
				}
				proto := procfs.ProtoTCP6
				if addr.Is4() {
					proto = procfs.ProtoTCP
				}
				k := key{proto, addr, p.HostPort}
				f, ok := byKey[k]
				if !ok {
					f = &Finding{Port: p.HostPort, Proto: proto, Addr: addr, AddrText: addr.String()}
					byKey[k] = f
					order = append(order, k)
				}
				f.Published = true
				f.Containers = append(f.Containers, ref)
			}
		}
	}

	for _, k := range order {
		f := byKey[k]
		inferProxy(f, in.Engine)
		classify(f, in)
		r.Findings = append(r.Findings, *f)
	}
	for _, f := range unparsed {
		classify(f, in)
		r.Findings = append(r.Findings, *f)
	}
	sortFindings(r.Findings)

	r.Tables = tableDiags(in.Tables)
	r.Engine = engineInfo(in.Engine)
	r.Sources = sources(in, r)
	r.Unknown = unknownColumns(r.Findings)
	r.Notes = notes(in, r)
	return r
}

// attachOwners resolves the owning processes of a socket finding, or
// records why they are unknown.
func attachOwners(f *Finding, in Input) {
	seen := map[int]bool{}
	for _, ino := range f.Inodes {
		for _, p := range in.Owners.Owners[ino] {
			if !seen[p.PID] {
				seen[p.PID] = true
				f.Processes = append(f.Processes, p)
			}
		}
	}
	sort.Slice(f.Processes, func(i, j int) bool { return f.Processes[i].PID < f.Processes[j].PID })
	slices.Sort(f.Inodes)

	if len(f.Processes) == 0 {
		f.addUnknown("process", unresolvedReason(f, in))
		return
	}
	for _, p := range f.Processes {
		if p.Name == "" {
			f.addUnknown("process_name", p.NameReason)
		}
	}
}

// unresolvedReason explains why no process holds a socket's inode.
func unresolvedReason(f *Finding, in Input) string {
	o := in.Owners
	switch {
	case o.Err != "":
		return o.Err
	case in.EUID != 0 && f.UID != nil && int(*f.UID) != in.EUID:
		if in.Hidepid.Active {
			return "hidepid"
		}
		return "no_root"
	case o.TimedOut:
		return "time_budget"
	case o.Truncated:
		return "fd_cap"
	case o.RaceEvents > 0:
		return "proc_race"
	case o.PIDsDenied > 0:
		return "permission_denied"
	default:
		return "owner_not_found"
	}
}

// inferProxy marks a socket owned by the userland proxy as published when
// engine metadata did not, because the engine was unreadable or did not
// list it. The inference rests on a process name, so it lowers confidence.
func inferProxy(f *Finding, snap engine.Snapshot) {
	if f.Published || !f.SocketObserved {
		return
	}
	for _, p := range f.Processes {
		if p.Name == proxyComm {
			f.Published, f.PublishedByTag = true, true
			reason := "engine_no_match"
			if snap.Status != engine.StatusOK {
				reason = engineReason(snap)
			}
			f.addUnknown("source", reason)
			return
		}
	}
}

func engineReason(s engine.Snapshot) string {
	switch {
	case s.Status == engine.StatusDisabled:
		return "engine_disabled"
	case s.Reason != "":
		return s.Reason
	default:
		return "engine_" + s.Status
	}
}

// classify sets scope, verdict, severity, reason, action and confidence.
func classify(f *Finding, in Input) {
	f.Critical = in.Critical[f.Port]
	critical := f.Critical != ""
	f.Confidence = ConfidenceHigh

	if !f.Addr.IsValid() {
		f.VerdictCode = VerdictUnknown
		f.Verdict = "UNKNOWN (engine_host_ip_unparseable)"
		f.addUnknown("address", "engine_host_ip_unparseable")
		f.addUnknown("verdict", "engine_host_ip_unparseable")
		// The bind address is unknown, so assume the worst case.
		f.Severity = pick(critical, SeverityCritical, SeverityHigh)
		f.Reason = "The engine reported a published port with a host address that could not be parsed."
		f.Confidence = ConfidenceLow
		f.Policy = in.Policy.Evaluate(facts(f, in))
		return
	}

	f.Scope, f.V4Mapped = procfs.Classify(f.Addr)
	bind := f.Addr.String()
	names := containerNames(f)

	if !f.SocketObserved {
		f.Processes = nil
	}
	if f.Proto == procfs.ProtoTCP6 && f.Scope == procfs.ScopeWildcard && f.SocketObserved {
		switch {
		case !in.BindV6Only.Known:
			f.DualStack = DualStackUnknown
			f.addUnknown("dual_stack", "bindv6only_"+in.BindV6Only.Reason)
		case in.BindV6Only.Value == 0:
			f.DualStack = DualStackDefault
		default:
			f.DualStack = DualStackV6Only
		}
	}

	switch {
	case f.Published && f.Scope == procfs.ScopeLoopback:
		f.VerdictCode, f.Verdict = VerdictLoopbackPublished, VerdictLoopbackPublished
		f.Reason = fmt.Sprintf("Published by %s on host loopback only.", names)
		fixed, known := engine.LoopbackL2Fixed(in.Engine.Version)
		if !known || !fixed {
			f.Caveat = "engine older than 28.0.0 or version unknown: older releases could allow hosts on the same L2 segment to reach loopback-published ports."
			if !known {
				f.addUnknown("engine_version", engineVersionReason(in.Engine))
			}
			f.Severity = SeverityLow
		} else {
			f.Severity = SeverityInfo
		}

	case f.Published:
		f.VerdictCode = VerdictBypass
		f.Verdict = fmt.Sprintf("HOST_FIREWALL_BYPASS (Docker NAT on %s)", bind)
		f.Reason = fmt.Sprintf("Published by %s on %s. The engine diverts this traffic in the nat table before the host INPUT chain, so default host INPUT rules do not filter it.", names, bind)
		if !f.SocketObserved {
			f.Reason += " No listening socket exists for it (userland proxy disabled); it was found in engine metadata."
		}
		f.Action = ActionBypass
		f.Severity = pick(critical, SeverityCritical, SeverityMedium)

	case f.Scope == procfs.ScopeLoopback:
		f.VerdictCode, f.Verdict = VerdictLoopbackOnly, VerdictLoopbackOnly
		f.Reason = "Bound to loopback; other hosts cannot connect to it."
		f.Severity = SeverityInfo

	case f.Scope == procfs.ScopeWildcard:
		f.VerdictCode, f.Verdict = VerdictWildcard, VerdictWildcard
		f.Reason = "Accepts connections on every interface; host INPUT rules govern it."
		switch f.DualStack {
		case DualStackDefault:
			f.Reason += " bindv6only=0, so it also accepts IPv4 unless the socket set IPV6_V6ONLY (not visible in procfs)."
		case DualStackV6Only:
			f.Reason += " bindv6only=1, so it accepts IPv6 only unless the socket cleared IPV6_V6ONLY (not visible in procfs)."
		}
		if critical {
			f.Action = ActionWildcardCritical
		}
		f.Severity = pick(critical, SeverityCritical, SeverityMedium)

	default:
		f.VerdictCode, f.Verdict = VerdictSpecificAddress, VerdictSpecificAddress
		f.Reason = fmt.Sprintf("Bound to one %s address; reachability depends on which networks reach that interface.", f.Scope)
		if f.Scope == procfs.ScopePublic {
			// A public address is as exposed to outside traffic as a
			// wildcard bind, so it gets the same severity.
			f.Reason = "Bound to one public address; host INPUT rules govern it, and any network that routes to this address can reach it unless those rules or an upstream firewall block it."
			f.Severity = pick(critical, SeverityCritical, SeverityMedium)
			if critical {
				f.Action = ActionWildcardCritical
			}
		} else {
			f.Severity = pick(critical, SeverityHigh, SeverityLow)
		}
	}

	if f.PublishedByTag {
		f.Reason += " Marked as published because the socket is owned by docker-proxy; engine metadata did not confirm it."
		f.Confidence = ConfidenceMedium
	}
	// Without engine metadata a host socket with no known owner could be a
	// published container port, which would change the verdict.
	if !f.Published && f.ProcessUnknown() != "" && engineBlind(in.Engine) {
		f.addUnknown("source", engineReason(in.Engine))
		f.Confidence = ConfidenceMedium
		if f.Action != "" {
			f.Action = ActionSourceUnknown
		}
	}
	f.Policy = in.Policy.Evaluate(facts(f, in))
}

// engineBlind reports an engine that exists or may exist but was not read.
func engineBlind(s engine.Snapshot) bool {
	return s.Status == engine.StatusDenied || s.Status == engine.StatusError || s.Status == engine.StatusDisabled
}

func engineVersionReason(s engine.Snapshot) string {
	if s.Status != engine.StatusOK {
		return engineReason(s)
	}
	return "engine_version_unparseable"
}

func pick(c bool, a, b Severity) Severity {
	if c {
		return a
	}
	return b
}

func containerNames(f *Finding) string {
	switch len(f.Containers) {
	case 0:
		return "a container (name unknown)"
	case 1:
		return "container " + f.Containers[0].Name
	default:
		return fmt.Sprintf("containers %s and %d more", f.Containers[0].Name, len(f.Containers)-1)
	}
}

func facts(f *Finding, in Input) policy.Facts {
	fa := policy.Facts{Port: f.Port, Protocol: string(f.Proto), Scope: string(f.Scope)}
	if r := f.ProcessUnknown(); r != "" {
		fa.ProcessReason = r
	} else if r := f.unknown("process_name"); r != "" {
		fa.ProcessReason = r
	} else {
		fa.ProcessKnown = true
		for _, p := range f.Processes {
			fa.Processes = append(fa.Processes, p.Name)
		}
	}
	if r := f.SourceUnknown(); r != "" {
		fa.ContainerReason = r
	} else if f.Published || in.Engine.Status == engine.StatusOK || in.Engine.Status == engine.StatusAbsent {
		fa.ContainerKnown = true
		for _, c := range f.Containers {
			fa.Containers = append(fa.Containers, c.Name)
		}
	} else {
		fa.ContainerReason = engineReason(in.Engine)
	}
	return fa
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c < 0
		}
		if c := cmp.Compare(a.Proto, b.Proto); c != 0 {
			return c < 0
		}
		if c := a.Addr.Compare(b.Addr); c != 0 {
			return c < 0
		}
		if c := cmp.Compare(a.AddrText, b.AddrText); c != 0 {
			return c < 0
		}
		return firstContainer(a) < firstContainer(b)
	})
}

func firstContainer(f Finding) string {
	if len(f.Containers) == 0 {
		return ""
	}
	return f.Containers[0].Name
}

// Package cli parses flags, runs one scan and maps the result to an exit
// code. All process-level dependencies are injected through Env.
package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dany-Pereira/bindscope/internal/engine"
	"github.com/Dany-Pereira/bindscope/internal/policy"
	"github.com/Dany-Pereira/bindscope/internal/procfs"
	"github.com/Dany-Pereira/bindscope/internal/report"
	"github.com/Dany-Pereira/bindscope/internal/scan"
)

// Exit codes.
const (
	ExitOK         = 0 // no findings at or above --fail-on
	ExitFindings   = 1 // findings at or above --fail-on
	ExitPolicy     = 2 // policy violation
	ExitVisibility = 3 // --strict and something could not be observed
	ExitUsage      = 4 // usage error, invalid policy file, or internal error
)

// MaxTimeBudget caps --timeout.
const MaxTimeBudget = 10 * time.Minute

// Env is the process environment of one run.
type Env struct {
	Args     []string
	Stdout   io.Writer
	Stderr   io.Writer
	Getenv   func(string) string
	IsTTY    func() bool
	EUID     int
	Hostname string
	Now      func() time.Time
	Order    binary.ByteOrder
	Version  string

	// Test injection points; nil selects the real engine client.
	ResolveEngine func(mode string) (string, bool, bool)
	QueryEngine   func(ctx context.Context, socketPath string) engine.Snapshot
}

type options struct {
	json     bool
	procRoot string
	docker   string
	policy   string
	failOn   scan.Severity
	strict   bool
	timeout  time.Duration
	color    string
	version  bool
}

const usageText = `Usage: bindscope [flags]

Lists TCP listening sockets and container-published ports on this Linux host
and states, for each one, what the host firewall can and cannot see.

Flags:
`

func parse(env Env) (options, error) {
	var o options
	fs := flag.NewFlagSet("bindscope", flag.ContinueOnError)
	// The flag package echoes raw arguments in its errors; silence it and
	// report errors once, escaped, from Run.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	failOn := "critical"
	fs.BoolVar(&o.json, "json", false, "write a JSON document instead of the table")
	fs.StringVar(&o.procRoot, "proc-root", "/proc", "procfs root to read")
	fs.StringVar(&o.docker, "docker", "auto", "container engine: auto, off, or an absolute unix socket path")
	fs.StringVar(&o.policy, "policy", "", "JSON policy file")
	fs.StringVar(&failOn, "fail-on", failOn, "exit 1 when a finding is at or above: none, info, low, medium, high, critical")
	fs.BoolVar(&o.strict, "strict", false, "exit 3 when any column or source could not be observed")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "overall time budget")
	fs.StringVar(&o.color, "color", "auto", "color output: auto, always, never (auto honors NO_COLOR)")
	fs.BoolVar(&o.version, "version", false, "print the version and exit")

	if err := fs.Parse(env.Args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(env.Stderr, fs)
		}
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	sev, err := scan.ParseSeverity(failOn)
	if err != nil {
		return o, err
	}
	o.failOn = sev
	switch {
	case o.docker == "auto" || o.docker == "off":
	case !filepath.IsAbs(o.docker) || strings.ContainsRune(o.docker, 0):
		return o, fmt.Errorf("--docker must be auto, off, or an absolute socket path")
	default:
		o.docker = filepath.Clean(o.docker)
	}
	switch o.color {
	case "auto", "always", "never":
	default:
		return o, fmt.Errorf("--color must be auto, always or never")
	}
	if o.timeout <= 0 || o.timeout > MaxTimeBudget {
		return o, fmt.Errorf("--timeout must be between 1ns and %s", MaxTimeBudget)
	}
	if o.procRoot == "" || strings.ContainsRune(o.procRoot, 0) {
		return o, fmt.Errorf("--proc-root must be a directory path")
	}
	o.procRoot = filepath.Clean(o.procRoot)
	return o, nil
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, usageText)
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
	fmt.Fprint(w, "\nExit codes: 0 ok, 1 findings at or above --fail-on, 2 policy violation,\n3 visibility gap under --strict, 4 usage or internal error.\n")
}

// Run executes one scan and returns the exit code.
func Run(ctx context.Context, env Env) int {
	o, err := parse(env)
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "bindscope: %s (see bindscope -h)\n", report.Terminal(err.Error(), 512))
		return ExitUsage
	}
	if o.version {
		fmt.Fprintf(env.Stdout, "bindscope %s\n", env.Version)
		return ExitOK
	}

	var pol *policy.Policy
	if o.policy != "" {
		pol, err = policy.Load(o.policy)
		if err != nil {
			fmt.Fprintf(env.Stderr, "bindscope: invalid policy: %s\n", report.Terminal(err.Error(), 512))
			return ExitUsage
		}
	}

	rep := scan.Collect(ctx, scan.Config{
		ProcRoot:      o.procRoot,
		Order:         env.Order,
		EUID:          env.EUID,
		DockerMode:    o.docker,
		Policy:        pol,
		PolicyFile:    o.policy,
		Limits:        procfs.DefaultLimits,
		EngineLimits:  engine.DefaultLimits,
		TimeBudget:    o.timeout,
		ResolveEngine: env.ResolveEngine,
		QueryEngine:   env.QueryEngine,
	})

	code := ExitCode(rep, o.failOn, o.strict)
	meta := report.Meta{
		Version: env.Version, Host: env.Hostname, Time: env.Now(),
		FailOn: o.failOn, Strict: o.strict, ExitCode: code,
	}
	if o.json {
		err = report.JSON(env.Stdout, rep, meta)
	} else {
		err = report.Table(env.Stdout, rep, meta, useColor(o.color, env))
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "bindscope: cannot write output: %v\n", err)
		return ExitUsage
	}
	return code
}

// ExitCode maps a report to an exit code. Precedence: a visibility gap
// under --strict (3), then policy violations (2), then findings at or above
// the threshold (1).
func ExitCode(r *scan.Report, failOn scan.Severity, strict bool) int {
	switch {
	case strict && r.VisibilityGaps():
		return ExitVisibility
	case r.Violations() > 0:
		return ExitPolicy
	case failOn != scan.SeverityNone && r.Count(failOn) > 0:
		return ExitFindings
	default:
		return ExitOK
	}
}

func useColor(mode string, env Env) bool {
	switch mode {
	case "always":
		return true
	case "never":
		return false
	}
	if env.Getenv("NO_COLOR") != "" || env.Getenv("TERM") == "dumb" {
		return false
	}
	return env.IsTTY != nil && env.IsTTY()
}

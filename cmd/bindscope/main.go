// Command bindscope lists TCP listening sockets and container-published
// ports on a Linux host and states what the host firewall can and cannot
// see for each one.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/Dany-Pereira/bindscope/internal/cli"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	if runtime.GOOS != "linux" {
		fmt.Fprintf(os.Stderr, "bindscope: Linux only. It reads the Linux kernel socket tables in procfs; this system is %s.\n", runtime.GOOS)
		os.Exit(cli.ExitUsage)
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	os.Exit(cli.Run(context.Background(), cli.Env{
		Args:     os.Args[1:],
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
		Getenv:   os.Getenv,
		IsTTY:    stdoutIsTTY,
		EUID:     os.Geteuid(),
		Hostname: host,
		Now:      time.Now,
		Order:    binary.NativeEndian,
		Version:  version,
	}))
}

func stdoutIsTTY() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

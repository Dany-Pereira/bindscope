# Contributing

Thanks for helping. `bindscope` stays small on purpose: a deterministic, read-only, local snapshot. Changes that keep it that way are the easiest to merge.

## Ground rules

- **Standard library only.** No `require` directive in `go.mod`. CI enforces it.
- **No shell-outs, no network, no writes to the host.**
- **Precision over coverage.** A verdict states only what the inputs prove. Anything not observed is `UNKNOWN (<reason>)`, never blank, `none` or `0`.
- **Fictional data only** in tests and fixtures: documentation ranges (RFC 5737, `2001:db8::/32`), private ranges and `example.com`. No real hostnames, IPs, IDs or secrets.
- **Source files stay ASCII.** Write non-ASCII test input as `\u` escapes. A test fails on invisible format characters anywhere in the repository.

## Development

Requires Go 1.25.6 or newer. CI uses the latest stable Go release.

```sh
go vet ./...
go test -race ./...

# Fuzz targets
go test -run='^$' -fuzz='^FuzzParseTable$' -fuzztime=30s ./internal/procfs
go test -run='^$' -fuzz='^FuzzParse$'      -fuzztime=30s ./internal/policy
go test -run='^$' -fuzz='^FuzzTerminal$'   -fuzztime=30s ./internal/report

# Cross-compile the static Linux binaries
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath ./cmd/bindscope
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath ./cmd/bindscope
```

The tests run on any OS: every procfs read goes through `--proc-root`, and fixture trees live under `testdata/procfs/<scenario>/`. Symlinks (`/proc/<pid>/fd/*`, `/proc/self/ns/net`) are not committed; each scenario lists them in `links.txt` and the test helper creates them in a temporary directory.

## Golden files

Table and JSON output are compared with `testdata/golden/`. After an intended output change:

```sh
go test ./internal/cli -update
git diff testdata/golden
```

Review the diff line by line before committing it. A golden update is a change to the product's output.

## Layout

| Path | Purpose |
|---|---|
| `cmd/bindscope` | Entry point and the Linux-only guard. |
| `internal/procfs` | Socket tables, address decoding, fd walk, sysctl and mountinfo reads. |
| `internal/engine` | The two fixed engine API requests. |
| `internal/policy` | Strict policy loader and evaluation. |
| `internal/scan` | Merging, verdicts, severity, visibility. |
| `internal/report` | Table and JSON rendering, output escaping. |
| `internal/cli` | Flags and exit codes. |

## Pull requests

One topic per pull request, with tests. Describe what the change proves and what it does not.

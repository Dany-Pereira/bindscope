# Security Policy

## Reporting a vulnerability

Email **contato@fractalsec.com.br** with a description, the affected version (`bindscope --version`), and steps to reproduce. Please do not open a public issue for a vulnerability.

You can expect an acknowledgment within 5 business days and a status update within 15 business days. Fixes ship in a new release with a note in the release changelog; reporters are credited unless they ask not to be.

Supported versions: the latest release.

## Threat model

`bindscope` runs on the host it inspects, often as root. It must stay safe when the things it reads are hostile.

| Input | Who controls it | Handling |
|---|---|---|
| Process names (`/proc/<pid>/comm`) | Any local user, via `prctl(PR_SET_NAME)` | Read with a 256-byte cap. Control characters, ANSI sequences, bidirectional overrides, zero-width characters and invalid UTF-8 are escaped in table output and `\u`-escaped in JSON. |
| Container names, engine version string | Anyone who can create containers | Same escaping. Names are clipped. |
| Engine API responses | The engine, or whatever listens on the socket path | Two fixed `GET` requests only. Body caps (64 KiB for `/version`, 16 MiB for `/containers/json`), header cap, no redirects followed, no HTTP proxy, strict status check. Malformed responses degrade to `UNKNOWN (engine_response_invalid)`. |
| Kernel socket tables | The kernel; contents change during the read | Streaming parse with a 64 MiB cap per table and a 512-byte line cap. Malformed and racing rows are counted, never trusted. Fuzzed. |
| `/proc/<pid>/fd` links | The kernel; processes appear and vanish | `ENOENT`, `ESRCH` and `EACCES` are tolerated per entry. A cap on total fd links bounds the walk. |
| Policy file | The operator, or a repository the pipeline checks out | 1 MiB cap, regular files only, strict JSON: unknown keys, duplicate keys, trailing data and wrong types are rejected with line:column. Names with non-printable characters are rejected. Fuzzed. |

The whole run has a time budget (`--timeout`, default 10s, maximum 10m). When it expires the report is marked partial.

## What bindscope never does

- Write to the host, its firewall, its containers or the engine.
- Open a TCP or UDP connection, resolve names, or contact any remote service. There is no telemetry and no update check.
- Execute another program.
- Send any request to the engine other than `GET /version` and `GET /containers/json`.

## Privilege notes

- **Root is optional.** Without it, sockets owned by other users show `UNKNOWN (no_root)` for the process column; verdicts and container attribution still work when the engine socket is readable.
- **The engine socket is root-equivalent.** Anyone who can write to it can start a privileged container. `bindscope` only reads through it, but granting a user or a pipeline access to the socket grants that capability. If that is not acceptable, run with `--docker off`; the header then states that published ports without a userland proxy are not visible.
- **`--docker <path>` trusts the path you give.** Point it only at a socket owned by the engine you intend to read.
- **`--proc-root`** reads any directory tree you point it at. It exists for fixtures and containerized runs with the host procfs mounted read-only. It follows symlinks, because the real procfs needs that (`/proc/net` is itself a symlink). Pointed at a tree that someone else controls while you run as root, a planted symlink such as `<pid>/comm` can make `bindscope` read up to 256 bytes of a regular file it targets and print them, escaped, in the process column. Point it only at trees you control.
- **Process names are not identities.** The process column and policy `process` constraints use the kernel's `comm` value, which is limited to 15 bytes and which any process can change for itself with `prctl(PR_SET_NAME)`. A process running as the same user can call itself `sshd` or `docker-proxy`. `bindscope` lowers confidence when a verdict rests on a process name, and a policy `process` entry should be read as a check on intent, not as proof of identity.

## Supply chain

- Go standard library only. `go.mod` has no `require` directive and CI fails if one appears.
- CI runs `go vet`, `go test -race`, fuzz smoke tests, a static cross-compile check and `govulncheck`. CI-only tools never become runtime dependencies.
- Release binaries are built by the release workflow with `CGO_ENABLED=0 -trimpath` and published with a `SHA256SUMS` file. Verify it before running a downloaded binary.
- GitHub Actions are pinned to commit SHAs.

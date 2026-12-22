# bindscope

Find every listening port, and catch the critical ones quietly bypassing your host firewall.

```text
$ sudo bindscope
bindscope 0.1.0  snapshot of fixture-host at 2026-01-15T09:30:00Z

VISIBILITY
  user           uid 0 (root)
  namespace      net:[4026531840]; only this network namespace is covered
  kernel tables  tcp ok (5 listening), tcp6 ok (1 listening), skipped lines 0
  processes      ok
  engine         ok: version 28.3.3, API 1.51, 4 published TCP port(s), loopback L2 fix present, /var/run/docker.sock
  bindv6only     0 (IPv6 wildcard sockets accept IPv4 unless they set IPV6_V6ONLY)
  unknown        none: every column was observed
  note Only sockets in network namespace net:[4026531840] are listed; listeners inside other namespaces, such as ports a container does not publish, are not covered.
  note Verdicts state what the host firewall can and cannot see. They do not prove reachability from other networks.

PORT   PROTO  BIND        SCOPE             PROCESS                SOURCE                SEVERITY  VERDICT
5432   tcp    0.0.0.0     wildcard          no socket (NAT)        container:billing-db  CRITICAL  HOST_FIREWALL_BYPASS (Docker NAT on 0.0.0.0)
       -> action: validate cloud/security-group rules or add a DOCKER-USER rule; host INPUT rules do not protect this port.
5432   tcp6   ::          wildcard          no socket (NAT)        container:billing-db  CRITICAL  HOST_FIREWALL_BYPASS (Docker NAT on ::)
       -> action: validate cloud/security-group rules or add a DOCKER-USER rule; host INPUT rules do not protect this port.
11211  tcp    0.0.0.0     wildcard          memcached (1402)       host                  CRITICAL  WILDCARD_BIND
       -> action: validate cloud/security-group and host INPUT rules, or bind this service to loopback or a private address.
3306   tcp    10.0.0.5    private           mysqld (1310)          host                  HIGH      SPECIFIC_ADDRESS_BIND
22     tcp    0.0.0.0     wildcard          sshd (811)             host                  MEDIUM    WILDCARD_BIND
22     tcp6   ::          wildcard (v4+v6)  sshd (811)             host                  MEDIUM    WILDCARD_BIND
8080   tcp    0.0.0.0     wildcard          no socket (NAT)        container:web         MEDIUM    HOST_FIREWALL_BYPASS (Docker NAT on 0.0.0.0)
       -> action: validate cloud/security-group rules or add a DOCKER-USER rule; host INPUT rules do not protect this port.
53     tcp    127.0.0.53  loopback          systemd-resolve (544)  host                  INFO      LOOPBACK_ONLY
3000   tcp    127.0.0.1   loopback          node (1207)            host                  INFO      LOOPBACK_ONLY
6379   tcp    127.0.0.1   loopback          no socket (NAT)        container:cache       INFO      LOOPBACK_PUBLISHED

SUMMARY 3 critical, 1 high, 3 medium, 0 low, 3 info; fail-on critical; exit 1
```

<sub>Output of the `showcase` fixture in `testdata/`: a fictional host running with `"userland-proxy": false`. PostgreSQL has no listening socket at all, so `ss -ltn` shows nothing on port 5432, and the host firewall never evaluates that traffic.</sub>

## The Problem

> A critical port bypassing your host firewall is the most common silent exposure on a container host. You enable the firewall, you publish a database port in a compose file, and the firewall never sees that traffic. `bindscope` reads the kernel's own socket tables and tells you which ports do this, in about ten seconds, with no root required.

Three lines are enough:

```yaml
services:
  db:
    image: postgres:17
    ports: ["5432:5432"]
```

`"5432:5432"` publishes on `0.0.0.0` and `::`. Your INPUT policy allows 22 and 443. A packet to 5432 is rewritten by DNAT in the `nat` table before the routing decision, so it takes the FORWARD path to the container and is never evaluated by the INPUT rules you configured. With the userland proxy disabled there is not even a listening socket to notice.

That is documented Docker Engine behavior for the default `iptables` firewall backend: published ports are handled in the `nat` table, and filtering for them belongs in the `DOCKER-USER` chain on the FORWARD path. With the `nftables` backend there is no `DOCKER-USER` chain; the equivalent is a forward-hook base chain in a table you own. Behavior depends on engine version, firewall backend and daemon settings, so `bindscope` reports it as a host-level fact to validate, never as a reachability claim.

Tested engine range: fixture responses from Docker Engine 27.5 to 29.0 (API 1.47 to 1.52), plus a CI job that publishes a throwaway port on the Docker Engine preinstalled on GitHub's `ubuntu-24.04` runner and asserts the bypass verdict.

## Quickstart

Linux, amd64 or arm64. One static binary, no runtime dependencies.

```sh
curl -fsSLO https://github.com/Dany-Pereira/bindscope/releases/latest/download/bindscope_linux_amd64
curl -fsSLO https://github.com/Dany-Pereira/bindscope/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x bindscope_linux_amd64

./bindscope_linux_amd64          # no root: every port, verdicts, container names
sudo ./bindscope_linux_amd64     # root: adds the owning process of every socket
```

With a Go toolchain: `go install github.com/Dany-Pereira/bindscope/cmd/bindscope@latest`.

Reading container metadata needs access to the engine socket (root or the `docker` group). Without it, the run still completes and the header says what it could not see.

## How It Works

Every step is deterministic and local. Nothing is sent over the network.

1. **Kernel socket tables.** Reads `/proc/net/tcp` and `/proc/net/tcp6` and keeps rows in state `0A` (LISTEN). Addresses are decoded explicitly in host byte order: IPv4 as one 32-bit word, IPv6 as four 32-bit words. Port 0 rows and malformed rows are counted in `skipped_lines`, never dropped silently.
2. **Process attribution.** Maps socket inodes to processes through `/proc/<pid>/fd` links. Processes that exit mid-read, hidden processes (`hidepid`) and other users' processes are tolerated per entry and reported as `UNKNOWN (<reason>)`.
3. **Container metadata.** Two fixed `GET` requests to the local engine socket: `/version` and `/containers/json`. Responses are size-capped, redirects are not followed, and no HTTP proxy is used.
4. **Cross-reference.** A published port that matches a socket is attributed to its container, even when the socket belongs to `docker-proxy`. A published port with no socket (userland proxy disabled) is still reported, from engine metadata.
5. **Classification.** Each row gets a scope (`loopback`, `wildcard`, `private`, `cgnat`, `link-local`, `public`), a verdict, a severity, a confidence level and an explicit list of fields it could not observe.
6. **Visibility first.** The header states who ran the tool, which sources were readable, and which columns are unknown, before any finding.

The binary uses the Go standard library only. `go.mod` has no `require` directive and CI fails if one appears. There are no shell-outs.

## What It Checks

- TCP and TCP6 listening sockets in the reader's network namespace.
- TCP ports published by running containers, with or without a listening socket.
- The owning process of each socket, when visible.
- The address class of every bind, including v4-mapped IPv6 (`::ffff:a.b.c.d`).
- `net.ipv6.bindv6only`, which decides whether a `[::]` socket also accepts IPv4 by default.
- Whether the engine version predates 28.0.0, the release that stopped hosts on the same L2 segment from reaching ports published on loopback.
- Ports on a public, built-in list of data stores and admin services: PostgreSQL, MySQL, MSSQL, Oracle, MongoDB, Redis, Redis Sentinel, Memcached, Elasticsearch, Kibana, CouchDB, Cassandra, InfluxDB, ClickHouse, Neo4j, etcd, Consul, ZooKeeper, Kafka, NATS, AMQP, RabbitMQ management, the unauthenticated Docker API (2375), Portainer, Webmin, RDP and VNC. The full mapping is in [`internal/scan/critical.go`](internal/scan/critical.go); a policy file can add or remove entries.

## Verdicts

| Verdict | What it proves | What it does not prove |
|---|---|---|
| `LOOPBACK_ONLY` | Bound to loopback (`127.0.0.0/8`, `::1`, v4-mapped loopback). | n/a |
| `SPECIFIC_ADDRESS_BIND` | Bound to one non-loopback address; the class is in the SCOPE column. | That the interface is reachable from outside. |
| `WILDCARD_BIND` | Bound to `0.0.0.0` or `::`; accepts traffic on every interface; host INPUT rules govern it. | That an upstream cloud rule does not block it. |
| `HOST_FIREWALL_BYPASS (Docker NAT on <bind>)` | A container publishes the port on a non-loopback host address; default host INPUT rules do not filter this traffic. | That it is reachable from the internet. Validate security groups, upstream firewalls or `DOCKER-USER` rules. |
| `LOOPBACK_PUBLISHED` | A container publishes the port on host loopback only. Carries a caveat when the engine is older than 28.0.0 or its version is unknown. | Safety on engines older than 28.0.0. |
| `UNKNOWN (<reason>)` | A field could not be determined, for example `no_root`, `hidepid`, `engine_socket_denied`, `proc_race`. | Never rendered as `none`, `0` or blank. |

| Severity | Rule |
|---|---|
| `CRITICAL` | Critical port with `HOST_FIREWALL_BYPASS` or `WILDCARD_BIND`, or bound to a public address. A critical port published on a host address the engine reported in a form that cannot be parsed is treated the same way. |
| `HIGH` | Critical port on a private, CGNAT or link-local address. Any other published port whose host address cannot be parsed. |
| `MEDIUM` | Any other port on a wildcard or public address, or published through Docker NAT. |
| `LOW` | Other private, CGNAT and link-local binds; loopback-published ports on an engine older than 28.0.0 or of unknown version. |
| `INFO` | Loopback. |

Every `HOST_FIREWALL_BYPASS` prints the operator action `validate cloud/security-group rules or add a DOCKER-USER rule; host INPUT rules do not protect this port.` A critical `WILDCARD_BIND`, or a critical port bound to a public address, prints an action that names host INPUT rules, because for a host socket they do apply.

## Example Output

`bindscope --json` writes one document with a `schema_version`, the visibility report, parse diagnostics, a summary with the exit code, and the findings in a stable order. One finding from the fixture above:

```json
{
  "port": 5432,
  "protocol": "tcp",
  "address": "0.0.0.0",
  "scope": "wildcard",
  "v4_mapped": false,
  "dual_stack": null,
  "socket_observed": false,
  "uid": null,
  "inodes": [],
  "processes": [],
  "source": {
    "kind": "container",
    "containers": [
      {
        "name": "billing-db",
        "id": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "container_port": 5432
      }
    ]
  },
  "critical_service": "postgresql",
  "verdict": "HOST_FIREWALL_BYPASS (Docker NAT on 0.0.0.0)",
  "verdict_code": "HOST_FIREWALL_BYPASS",
  "severity": "critical",
  "reason": "Published by container billing-db on 0.0.0.0. The engine diverts this traffic in the nat table before the host INPUT chain, so default host INPUT rules do not filter it. No listening socket exists for it (userland proxy disabled); it was found in engine metadata.",
  "action": "validate cloud/security-group rules or add a DOCKER-USER rule; host INPUT rules do not protect this port.",
  "caveat": null,
  "confidence": "high",
  "unknown_fields": [],
  "policy": {
    "status": "not_evaluated",
    "rule": null,
    "detail": null
  }
}
```

`unknown_fields` is always present. When a run cannot see something, it says what and why:

```json
"unknown_fields": [
  { "field": "process", "reason": "no_root" },
  { "field": "source", "reason": "engine_socket_denied" }
]
```

## Policy and CI

An optional JSON policy turns the snapshot into a gate. JSON has no comments, so an annotated excerpt lives here; the complete file is [`examples/policy.json`](examples/policy.json).

```jsonc
{
  "schema_version": 1,
  "default": "deny",              // "deny": anything not allowlisted is a violation
  "allow": [
    // port, protocol (tcp | tcp6) and the expected scope are required
    {"port": 22, "protocol": "tcp", "scope": "wildcard", "process": "sshd"},
    {"port": 6379, "protocol": "tcp", "scope": "loopback", "container": "cache"},
    // a published database is expected on loopback; finding it on 0.0.0.0 is drift
    {"port": 5432, "protocol": "tcp", "scope": "loopback", "container": "billing-db"}
  ],
  "critical_ports": {
    "add": [{"port": 8081, "label": "internal-admin"}],
    "remove": [9000]
  }
}
```

- Scopes: `loopback`, `wildcard`, `private`, `public`, `link-local`, `cgnat`, `any`.
- An entry that matches port and protocol but not scope is a `scope_mismatch` violation in both modes. This is the drift check.
- An entry that names a `process` or `container` matches only when that identity was observed. Without root, a process constraint cannot be verified and, under `default: deny`, is a violation that says so.
- A `process` constraint compares the kernel's `comm` value, which is limited to 15 bytes and which any process can set for itself with `prctl(PR_SET_NAME)`. Treat it as a check on intent, not as proof of identity: a process running as the same user can take the name `sshd`. Pair it with `scope`, and with `container` for published ports.
- Loading is strict: unknown keys, duplicate keys, trailing data, wrong types and files over 1 MiB are rejected with `file:line:column` and exit code 4.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | No finding at or above `--fail-on` (default `critical`). |
| `1` | At least one finding at or above `--fail-on` that the policy does not allow. |
| `2` | Policy violation. |
| `3` | `--strict` and something could not be observed. |
| `4` | Usage error, invalid policy file, or internal error. |

Precedence when several apply: 3, then 2, then 1.

In a pipeline step, an image smoke test or a node bootstrap script:

```yaml
- name: Listening ports gate
  run: sudo ./bindscope --policy policy.json --fail-on critical --strict
```

Flags: `--json`, `--policy FILE`, `--fail-on none|info|low|medium|high|critical`, `--strict`, `--docker auto|off|/path/to/socket`, `--proc-root DIR`, `--timeout 10s`, `--color auto|always|never` (`auto` honors `NO_COLOR` and prints plain text when piped).

## Scope & Limitations

- **A snapshot.** One read, then exit. A port opened a minute later is not seen, and nothing is compared with a previous run.
- **No reachability claim.** Cloud security groups, upstream NAT and `DOCKER-USER` rules are not read. A bypass verdict says the host firewall cannot see the port, not that the internet can.
- **One network namespace.** procfs shows the reader's namespace only. Ports a container listens on internally without publishing them are out of view.
- **TCP only** in v0.1. Published UDP ports are counted in the header and not evaluated.
- **Engine assumptions.** The bypass verdict assumes a rootful engine that manages the host firewall, which is the default. With `"iptables": false` the userland proxy serves published ports through host INPUT. Rootless engines publish through a userspace port driver in the host namespace, so their traffic also reaches INPUT; `--docker auto` reads only the rootful socket paths. Other engines that implement the same API are untested.
- **Inference has limits.** Without engine metadata, a socket owned by a process named `docker-proxy` is reported as published with `confidence: medium`, because a process name is not proof.
- **Not visible in procfs:** the per-socket `IPV6_V6ONLY` option (only the system default is read) and the interface of a link-local bind.

## Security Model

`bindscope` is read-only. It opens files under the procfs root, reads one unix socket when enabled, and writes only to stdout and stderr. It never modifies the host, its firewall or its containers, opens no TCP or UDP connection, and never executes another program.

Process names and container names are controlled by whoever runs those processes and containers. Table output escapes control characters, ANSI sequences, bidirectional overrides and invalid UTF-8; JSON output escapes them as `\u` sequences. Every read has a size cap, the engine response has a size cap, and the whole run has a time budget.

The engine socket is a root-equivalent capability. `bindscope` sends two fixed `GET` requests and nothing else; `--docker off` disables the engine read entirely. See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## Roadmap

- **v0.2:** UDP and UDP6 bound sockets (state `07` with a zero remote address), behind a flag.

## Beyond a snapshot

`bindscope` answers one question well: what does this host accept right now, and which of those ports can its firewall actually see.

The questions that follow are harder. What changed since yesterday's deploy? Is the bypassed port reachable from outside, or does a security group stop it? Did anyone try it? Answering them takes three things a one-shot local utility deliberately does not have: history to compare against, a vantage point outside the host, and correlation with what else happened on it.

The `--json` schema is stable on purpose. Store one snapshot per deploy and the drift problem becomes visible the first time two of them disagree.

## License

[Apache License 2.0](LICENSE).

---

### Continuous Monitoring & Production Defense
This tool is designed for point-in-time local checks. If you need continuous 24/7 monitoring for VPS infrastructure, web attack surfaces, credential leaks, and automated AI/MCP workflow auditing, check out **[FractalSec](https://fractalsec.com.br/)**.
---

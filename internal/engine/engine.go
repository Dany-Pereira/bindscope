// Package engine reads published container ports from a local container
// engine that implements the Docker Engine API over a unix socket.
//
// It issues exactly two fixed GET requests (/version and /containers/json),
// never writes, never follows redirects, never uses an HTTP proxy, and caps
// every response body.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Status values for a Snapshot.
const (
	StatusOK       = "ok"
	StatusDisabled = "disabled"
	StatusAbsent   = "absent"
	StatusDenied   = "denied"
	StatusError    = "error"
)

// DefaultSocketPaths are tried in order by auto mode. They are the rootful
// engine defaults; rootless engines are out of scope for auto mode.
var DefaultSocketPaths = []string{"/var/run/docker.sock", "/run/docker.sock"}

// Limits bounds engine responses.
type Limits struct {
	MaxVersionBody    int64
	MaxContainersBody int64
	MaxHeaderBytes    int64
}

// DefaultLimits are generous for hosts with thousands of containers.
var DefaultLimits = Limits{
	MaxVersionBody:    64 << 10,
	MaxContainersBody: 16 << 20,
	MaxHeaderBytes:    64 << 10,
}

// Port is one published TCP port of a container.
type Port struct {
	HostIP        string // as reported by the engine; "" is normalized to 0.0.0.0
	HostPort      uint16
	ContainerPort uint16
}

// Container is a running container with at least one published TCP port.
type Container struct {
	ID    string
	Name  string
	Ports []Port
}

// Snapshot is the result of querying the engine.
type Snapshot struct {
	Status     string
	Reason     string
	SocketPath string
	Version    string
	APIVersion string
	Containers []Container
	// UDPPublished counts published UDP ports, which v0.1 does not evaluate.
	UDPPublished int
}

// Resolve maps the --docker flag value to a socket path. It returns "" for
// off, and "" with absent=true when auto mode finds no socket.
func Resolve(mode string) (path string, off bool, absent bool) {
	switch mode {
	case "off":
		return "", true, false
	case "auto", "":
		for _, p := range DefaultSocketPaths {
			if fi, err := os.Stat(p); err == nil && fi.Mode()&fs.ModeSocket != 0 {
				return p, false, false
			}
		}
		return "", false, true
	default:
		return mode, false, false
	}
}

// Query reads the engine version and its running containers.
func Query(ctx context.Context, socketPath string, lim Limits) Snapshot {
	snap := Snapshot{SocketPath: socketPath}
	c := newClient(socketPath, lim)
	defer c.http.CloseIdleConnections()

	var ver struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
	}
	if reason, err := c.get(ctx, "/version", lim.MaxVersionBody, &ver); err != nil {
		snap.Status, snap.Reason = statusFor(reason), reason
		return snap
	}
	snap.Version = clip(ver.Version, 64)
	snap.APIVersion = clip(ver.APIVersion, 16)

	var list []struct {
		ID    string   `json:"Id"`
		Names []string `json:"Names"`
		Ports []struct {
			IP          string `json:"IP"`
			PrivatePort int    `json:"PrivatePort"`
			PublicPort  int    `json:"PublicPort"`
			Type        string `json:"Type"`
		} `json:"Ports"`
	}
	if reason, err := c.get(ctx, "/containers/json", lim.MaxContainersBody, &list); err != nil {
		snap.Status, snap.Reason = statusFor(reason), reason
		return snap
	}

	for _, it := range list {
		ct := Container{ID: clip(it.ID, 64), Name: containerName(it.Names, it.ID)}
		seen := map[Port]bool{}
		for _, p := range it.Ports {
			if p.PublicPort <= 0 || p.PublicPort > 65535 {
				continue
			}
			if !strings.EqualFold(p.Type, "tcp") {
				if strings.EqualFold(p.Type, "udp") {
					snap.UDPPublished++
				}
				continue
			}
			hostIP := p.IP
			if hostIP == "" {
				hostIP = "0.0.0.0"
			}
			cp := p.PrivatePort
			if cp < 0 || cp > 65535 {
				cp = 0
			}
			port := Port{HostIP: clip(hostIP, 64), HostPort: uint16(p.PublicPort), ContainerPort: uint16(cp)}
			if !seen[port] {
				seen[port] = true
				ct.Ports = append(ct.Ports, port)
			}
		}
		if len(ct.Ports) > 0 {
			snap.Containers = append(snap.Containers, ct)
		}
	}
	sort.Slice(snap.Containers, func(i, j int) bool {
		if snap.Containers[i].Name != snap.Containers[j].Name {
			return snap.Containers[i].Name < snap.Containers[j].Name
		}
		return snap.Containers[i].ID < snap.Containers[j].ID
	})
	snap.Status = StatusOK
	return snap
}

func containerName(names []string, id string) string {
	for _, n := range names {
		n = strings.TrimPrefix(n, "/")
		if n != "" {
			return clip(n, 256)
		}
	}
	if len(id) > 12 {
		id = id[:12]
	}
	return clip(id, 64)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func statusFor(reason string) string {
	switch reason {
	case "engine_socket_denied":
		return StatusDenied
	default:
		return StatusError
	}
}

type client struct {
	http *http.Client
}

func newClient(socketPath string, lim Limits) *client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
		MaxResponseHeaderBytes: lim.MaxHeaderBytes,
		MaxIdleConns:           1,
	}
	return &client{http: &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// get performs one fixed GET and decodes a capped JSON body into dst. On
// failure it returns a stable reason code.
func (c *client) get(ctx context.Context, path string, max int64, dst any) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
	if err != nil {
		return "engine_error", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return dialReason(ctx, err), err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "engine_http_" + strconv.Itoa(resp.StatusCode), fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return dialReason(ctx, err), err
	}
	if int64(len(body)) > max {
		return "engine_response_too_large", errors.New("response exceeds cap")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return "engine_response_invalid", err
	}
	return "", nil
}

func dialReason(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return "time_budget"
	case errors.Is(err, syscall.EACCES), errors.Is(err, fs.ErrPermission):
		return "engine_socket_denied"
	case errors.Is(err, syscall.ENOENT), errors.Is(err, fs.ErrNotExist):
		// Auto mode only queries sockets that exist, so a missing socket here
		// is an explicit --docker path that does not exist: a visibility gap.
		return "engine_socket_missing"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "engine_not_running"
	default:
		return "engine_error"
	}
}

// LoopbackL2Fixed reports whether an engine version includes the 28.0.0 fix
// that stops hosts on the same L2 segment from reaching ports published on
// host loopback. known is false when the version cannot be parsed. A
// pre-release of 28.0.0 itself is treated as not fixed.
func LoopbackL2Fixed(version string) (fixed, known bool) {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	core, pre, _ := strings.Cut(v, "-")
	core, _, _ = strings.Cut(core, "+")
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return false, false
	}
	nums := [3]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return false, false
		}
		nums[i] = n
	}
	switch {
	case nums[0] != 28:
		return nums[0] > 28, true
	case nums[1] > 0 || nums[2] > 0:
		return true, true
	default:
		return pre == "", true
	}
}

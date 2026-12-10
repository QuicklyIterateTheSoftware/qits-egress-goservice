package proxy

import (
	"strconv"
	"strings"
	"sync"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

// Tunnel records the outer CONNECT caller context for an intercepted loopback connection.
type Tunnel struct {
	Verdict   identity.Verdict
	Authority *ConnectAuthority
	Route     *grants.CompiledRoute // nil for Claude-only tunnels
	Forwarded bool
	Auth      *AuthAudit
}

// Interception maps the outbound loopback socket's local ephemeral port to its Tunnel.
type Interception struct {
	mu      sync.RWMutex
	tunnels map[int]*Tunnel
}

// NewInterception constructs an Interception registry.
func NewInterception() *Interception {
	return &Interception{tunnels: make(map[int]*Tunnel)}
}

// Register binds loopback localPort to t.
func (i *Interception) Register(localPort int, t *Tunnel) {
	i.mu.Lock()
	i.tunnels[localPort] = t
	i.mu.Unlock()
}

// Lookup returns the Tunnel registered for loopback remotePort, or nil.
func (i *Interception) Lookup(remotePort int) *Tunnel {
	i.mu.RLock()
	t := i.tunnels[remotePort]
	i.mu.RUnlock()
	return t
}

// Release removes localPort only if it still maps to t.
func (i *Interception) Release(localPort int, t *Tunnel) {
	i.mu.Lock()
	if cur, ok := i.tunnels[localPort]; ok && cur == t {
		delete(i.tunnels, localPort)
	}
	i.mu.Unlock()
}

// HostMatches checks an inner intercepted request's Host header against the tunnel's SNI host & port.
// Missing/blank Host matches; explicit port must equal tunnelPort; omitted port matches any tunnelPort.
func HostMatches(hostHeader, sniHost string, tunnelPort int) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return true
	}
	var host string
	var portStr string
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return false
		}
		host = strings.ToLower(h[1:end])
		rest := h[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return false
			}
			portStr = rest[1:]
		}
	} else if colon := strings.LastIndexByte(h, ':'); colon >= 0 {
		host = strings.ToLower(h[:colon])
		portStr = h[colon+1:]
	} else {
		host = strings.ToLower(h)
	}
	if host != strings.ToLower(sniHost) {
		return false
	}
	if portStr == "" {
		return true
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p == tunnelPort
}

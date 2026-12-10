package proxy

import (
	"net"
	"net/netip"
	"strconv"
	"sync"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

// Forward records the authenticated caller of an open /egress/api/forward WebSocket.
type Forward struct {
	Verdict identity.Verdict
	Bearer  string // raw bearer token for platform token exchange & Java cutover proxy
}

// ForwardedCallers maps the local ephemeral port of ForwardDoor's loopback connection to 8081
// to the Forward caller context.
type ForwardedCallers struct {
	mu       sync.RWMutex
	forwards map[int]*Forward
}

// NewForwardedCallers constructs a ForwardedCallers registry.
func NewForwardedCallers() *ForwardedCallers {
	return &ForwardedCallers{forwards: make(map[int]*Forward)}
}

// Register binds loopback localPort to f.
func (fc *ForwardedCallers) Register(localPort int, f *Forward) {
	fc.mu.Lock()
	fc.forwards[localPort] = f
	fc.mu.Unlock()
}

// Release removes localPort only if it still maps to f.
func (fc *ForwardedCallers) Release(localPort int, f *Forward) {
	fc.mu.Lock()
	if cur, ok := fc.forwards[localPort]; ok && cur == f {
		delete(fc.forwards, localPort)
	}
	fc.mu.Unlock()
}

// Of looks up the Forward for remoteAddr, enforcing that remoteAddr is loopback.
func (fc *ForwardedCallers) Of(remoteAddr string) *Forward {
	host, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Unmap().IsLoopback() {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil
	}
	fc.mu.RLock()
	f := fc.forwards[port]
	fc.mu.RUnlock()
	return f
}

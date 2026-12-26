package proxy

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

// PassthroughNetwork is the DNS resolver & dial seam (swappable in tests).
type PassthroughNetwork interface {
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	Dial(ctx context.Context, addr netip.Addr, port int) (net.Conn, error)
}

// DefaultPassthroughNetwork resolves via net.DefaultResolver and dials the checked IP directly.
type DefaultPassthroughNetwork struct {
	Dialer *net.Dialer
}

func (n DefaultPassthroughNetwork) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

func (n DefaultPassthroughNetwork) Dial(ctx context.Context, addr netip.Addr, port int) (net.Conn, error) {
	d := n.Dialer
	if d == nil {
		d = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 60 * time.Second}
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
}

// Passthrough enforces the SSRF/allowlist rules for callers of a project or of all projects reaching ungranted public hosts.
type Passthrough struct {
	Enabled        bool
	ConnectPorts   map[int]struct{}
	HTTPPorts      map[int]struct{}
	PlatformDomain string
	Network        PassthroughNetwork
	// PublicDomain and PublicPorts admit CONNECT to <project>.<PublicDomain>, our own public ingress.
	PublicDomain string
	PublicPorts  map[int]struct{}
}

// WithPublicIngress sets the public-ingress rule. An empty domain switches it off.
func (p *Passthrough) WithPublicIngress(domain string, ports []int) *Passthrough {
	p.PublicDomain = strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
	p.PublicPorts = make(map[int]struct{}, len(ports))
	for _, port := range ports {
		p.PublicPorts[port] = struct{}{}
	}
	return p
}

// isPublicIngress reports whether the normalised name is exactly one label under PublicDomain, on a public port.
func (p *Passthrough) isPublicIngress(name string, port int) bool {
	if p.PublicDomain == "" {
		return false
	}
	label, ok := strings.CutSuffix(name, "."+p.PublicDomain)
	if !ok || label == "" || strings.Contains(label, ".") {
		return false
	}
	_, ok = p.PublicPorts[port]
	return ok
}

// NewPassthrough builds a Passthrough checker.
func NewPassthrough(enabled bool, connectPorts, httpPorts []int, platformDomain string, network PassthroughNetwork) *Passthrough {
	cp := make(map[int]struct{}, len(connectPorts))
	for _, p := range connectPorts {
		cp[p] = struct{}{}
	}
	hp := make(map[int]struct{}, len(httpPorts))
	for _, p := range httpPorts {
		hp[p] = struct{}{}
	}
	if network == nil {
		network = DefaultPassthroughNetwork{}
	}
	return &Passthrough{
		Enabled:        enabled,
		ConnectPorts:   cp,
		HTTPPorts:      hp,
		PlatformDomain: strings.ToLower(strings.TrimRight(strings.TrimSpace(platformDomain), ".")),
		Network:        network,
	}
}

// Applies reports whether passthrough is enabled and principal serves a project (never an application).
func (p *Passthrough) Applies(principal identity.Principal) bool {
	if p == nil || !p.Enabled {
		return false
	}
	return principal.Application() == "" && principal.ServesProject()
}

// Checked is the outcome of Passthrough.Check: either Admitted with a resolved public IP, or Refused with status/reason.
type Checked struct {
	Admitted bool
	Addr     netip.Addr
	Port     int
	Status   int    // 403 or 502
	Reason   string // port, platform-host, single-label, private-address, unresolved
}

// Check evaluates port, hostname, resolves ONCE, checks EVERY returned IP, and returns the checked IP to dial.
func (p *Passthrough) Check(ctx context.Context, host string, port int, isConnect bool) Checked {
	allowedPorts := p.HTTPPorts
	if isConnect {
		allowedPorts = p.ConnectPorts
	}
	name := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	if _, ok := allowedPorts[port]; !ok && !(isConnect && p.isPublicIngress(name, port)) {
		return Checked{Status: 403, Reason: "port"}
	}

	if addr, err := netip.ParseAddr(name); err == nil {
		if !IsPublicIP(addr) {
			return Checked{Status: 403, Reason: "private-address"}
		}
		return Checked{Admitted: true, Addr: addr, Port: port}
	}

	if p.PlatformDomain != "" && (name == p.PlatformDomain || strings.HasSuffix(name, "."+p.PlatformDomain)) {
		return Checked{Status: 403, Reason: "platform-host"}
	}
	if name == "" || !strings.Contains(name, ".") {
		return Checked{Status: 403, Reason: "single-label"}
	}

	addrs, err := p.Network.Resolve(ctx, name)
	if err != nil || len(addrs) == 0 {
		return Checked{Status: 502, Reason: "unresolved"}
	}
	for _, a := range addrs {
		if !IsPublicIP(a) {
			return Checked{Status: 403, Reason: "private-address"}
		}
	}
	return Checked{Admitted: true, Addr: addrs[0], Port: port}
}

// IsPublicIP matches Java Passthrough.isPublic exactly for both IPv4 and IPv6
// (including IPv4-mapped ::ffff:a.b.c.d, NAT64 64:ff9b::/96, and deprecated ::a.b.c.d).
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsPrivate() {
		return false
	}
	if addr.Is4() {
		return isPublicV4(addr.As4())
	}
	b := addr.As16()
	// fc00::/7 ULA (also covered by IsPrivate, explicit for parity)
	if (b[0] & 0xfe) == 0xfc {
		return false
	}
	// fe80::/10 link-local
	if b[0] == 0xfe && (b[1]&0xc0) == 0x80 {
		return false
	}
	// fec0::/10 deprecated site-local
	if b[0] == 0xfe && (b[1]&0xc0) == 0xc0 {
		return false
	}
	// 64:ff9b::/96 NAT64
	if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		isZeroBytes(b[4:12]) {
		return isPublicV4([4]byte{b[12], b[13], b[14], b[15]})
	}
	// ::a.b.c.d deprecated IPv4-compatible
	if isZeroBytes(b[0:12]) {
		return isPublicV4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return true
}

func isPublicV4(b [4]byte) bool {
	a0, a1 := b[0], b[1]
	if a0 == 0 { // 0.0.0.0/8
		return false
	}
	if a0 == 10 { // 10.0.0.0/8
		return false
	}
	if a0 == 100 && a1 >= 64 && a1 <= 127 { // 100.64.0.0/10 CGNAT
		return false
	}
	if a0 == 127 { // 127.0.0.0/8 loopback
		return false
	}
	if a0 == 169 && a1 == 254 { // 169.254.0.0/16 link-local / metadata
		return false
	}
	if a0 == 172 && a1 >= 16 && a1 <= 31 { // 172.16.0.0/12
		return false
	}
	if a0 == 192 && a1 == 168 { // 192.168.0.0/16
		return false
	}
	if a0 >= 224 { // multicast (224/4), reserved (240/4), broadcast
		return false
	}
	return true
}

func isZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

package proxy

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
)

// Form identifies the three proxy request forms.
type Form int

const (
	FormGateway Form = iota
	FormAbsolute
	FormConnect
)

var gatewayRouteRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// DetectForm determines whether r is CONNECT, absolute-form, or gateway-form.
func DetectForm(r *http.Request) Form {
	if r.Method == http.MethodConnect {
		return FormConnect
	}
	if IsAbsoluteURI(r.RequestURI) || (r.URL != nil && r.URL.Scheme != "" && r.URL.Host != "") {
		return FormAbsolute
	}
	return FormGateway
}

// IsAbsoluteURI checks if raw starts with "http://" or "https://" (case-insensitive).
func IsAbsoluteURI(raw string) bool {
	if len(raw) < 7 {
		return false
	}
	head := raw
	if len(head) > 8 {
		head = head[:8]
	}
	l := strings.ToLower(head)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// ParseGateway splits "/<route>/<rest>" into route name and rest (starting with "/" or "").
func ParseGateway(path string) (route, rest string, ok bool) {
	if !strings.HasPrefix(path, "/") {
		return "", "", false
	}
	trimmed := path[1:]
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		route = trimmed[:idx]
		rest = trimmed[idx:]
	} else {
		route = trimmed
		rest = ""
	}
	if !gatewayRouteRe.MatchString(route) {
		return "", "", false
	}
	return route, rest, true
}

// SafePath rejects dot segments "." or ".." (plain or %2e/%2E).
func SafePath(rest string) bool {
	if rest == "" {
		return true
	}
	for _, seg := range strings.Split(rest, "/") {
		norm := strings.ReplaceAll(strings.ReplaceAll(seg, "%2e", "."), "%2E", ".")
		if norm == "." || norm == ".." {
			return false
		}
	}
	return true
}

// AbsoluteTarget is a parsed http(s):// absolute-form proxy target.
type AbsoluteTarget struct {
	Scheme string // "http" or "https"
	Host   string // lowercased without brackets
	Port   int    // explicit or default 80/443
	Path   string // raw escaped path, at least "/"
	Query  string // raw query without "?"
}

// ParseAbsolute parses an http(s):// request target.
func ParseAbsolute(raw string) (*AbsoluteTarget, bool) {
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, false
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, false
		}
		port = p
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return &AbsoluteTarget{
		Scheme: scheme,
		Host:   host,
		Port:   port,
		Path:   p,
		Query:  u.RawQuery,
	}, true
}

// Origin formats "<scheme>://<host>[:port]" omitting default ports (80/443).
func (t *AbsoluteTarget) Origin() string {
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	defaultPort := (t.Scheme == "https" && t.Port == 443) || (t.Scheme == "http" && t.Port == 80)
	if defaultPort {
		return t.Scheme + "://" + host
	}
	return fmt.Sprintf("%s://%s:%d", t.Scheme, host, t.Port)
}

// Match finds the matching route with the longest BasePath, honoring http:80 -> https:443 allowance.
func (t *AbsoluteTarget) Match(routes map[string]*grants.CompiledRoute) *grants.CompiledRoute {
	var best *grants.CompiledRoute
	for _, r := range routes {
		if r.TargetProblem != "" || r.Host == "" {
			continue
		}
		if !t.sameOrigin(r) || !t.under(r.BasePath) {
			continue
		}
		if best == nil || len(r.BasePath) > len(best.BasePath) ||
			(len(r.BasePath) == len(best.BasePath) && r.Name < best.Name) {
			best = r
		}
	}
	return best
}

func (t *AbsoluteTarget) sameOrigin(r *grants.CompiledRoute) bool {
	if !strings.EqualFold(r.Host, t.Host) {
		return false
	}
	if t.Scheme == r.Scheme() && t.Port == r.DialPort() {
		return true
	}
	// Single http:80 -> https:443 allowance
	return t.Scheme == "http" && r.SSL && t.Port == 80 && r.DialPort() == 443
}

func (t *AbsoluteTarget) under(basePath string) bool {
	if basePath == "" {
		return true
	}
	return t.Path == basePath || strings.HasPrefix(t.Path, basePath+"/")
}

// ConnectAuthority is a parsed CONNECT host:port authority.
type ConnectAuthority struct {
	Host string // lowercased, no brackets
	Port int    // 1..65535
}

// ParseConnectAuthority parses a CONNECT target ("host:port", "[ipv6]:port", or "host").
func ParseConnectAuthority(raw string) (*ConnectAuthority, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "/") || strings.Contains(raw, "@") {
		return nil, false
	}
	var host string
	port := 443
	if strings.HasPrefix(raw, "[") {
		closeIdx := strings.IndexByte(raw, ']')
		if closeIdx < 0 {
			return nil, false
		}
		host = strings.ToLower(raw[1:closeIdx])
		rest := raw[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return nil, false
			}
			p, err := strconv.Atoi(rest[1:])
			if err != nil || p < 1 || p > 65535 {
				return nil, false
			}
			port = p
		}
	} else if colon := strings.LastIndexByte(raw, ':'); colon >= 0 {
		host = strings.ToLower(raw[:colon])
		p, err := strconv.Atoi(raw[colon+1:])
		if err != nil || p < 1 || p > 65535 {
			return nil, false
		}
		port = p
	} else {
		host = strings.ToLower(raw)
	}
	if host == "" {
		return nil, false
	}
	return &ConnectAuthority{Host: host, Port: port}, true
}

// String formats as "host:port" or "[ipv6]:port".
func (a *ConnectAuthority) String() string {
	if strings.Contains(a.Host, ":") {
		return fmt.Sprintf("[%s]:%d", a.Host, a.Port)
	}
	return fmt.Sprintf("%s:%d", a.Host, a.Port)
}

// Reaches reports whether a CONNECT to a matches r (external https routes only; never platform routes).
func (a *ConnectAuthority) Reaches(r *grants.CompiledRoute) bool {
	return r != nil && !r.IsPlatform() && r.SSL && r.TargetProblem == "" &&
		r.Host != "" && strings.EqualFold(r.Host, a.Host) && r.DialPort() == a.Port
}

// ProxyCredentialBearer extracts a "Bearer <token>" header from Proxy-Authorization
// (accepting both Bearer <token> and Basic <base64(user:token)>).
func ProxyCredentialBearer(header string) string {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "bearer ") {
		tok := strings.TrimSpace(trimmed[7:])
		if tok == "" {
			return ""
		}
		return "Bearer " + tok
	}
	if strings.HasPrefix(lower, "basic ") {
		b64 := strings.TrimSpace(trimmed[6:])
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return ""
		}
		colon := strings.IndexByte(string(raw), ':')
		if colon < 0 {
			return ""
		}
		tok := strings.TrimSpace(string(raw[colon+1:]))
		if tok == "" {
			return ""
		}
		return "Bearer " + tok
	}
	return ""
}

// RawBearer strips a "Bearer " prefix from credential.
func RawBearer(credential string) string {
	trimmed := strings.TrimSpace(credential)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(trimmed[7:])
}

var fixedHopByHop = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Connection",
	"Transfer-Encoding",
	"Upgrade",
	"TE",
	"Trailer",
}

// StripHopByHop removes Connection-nominated headers and the fixed hop-by-hop set.
func StripHopByHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range fixedHopByHop {
		h.Del(name)
	}
}

// StripCallerCredentials removes Authorization, Proxy-Authorization, Cookie, Host, and X-Qits-*.
func StripCallerCredentials(h http.Header) {
	h.Del("Authorization")
	h.Del("Proxy-Authorization")
	h.Del("Cookie")
	h.Del("Host")
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-qits-") {
			delete(h, k)
		}
	}
}

// StripClaudeInbound removes Proxy-Authorization, Host, and X-Qits-* while preserving Cookie
// and non-placeholder Authorization.
func StripClaudeInbound(h http.Header) {
	h.Del("Proxy-Authorization")
	h.Del("Host")
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-qits-") {
			delete(h, k)
		}
	}
}

// IsWebSocketUpgrade reports whether r is a GET WebSocket upgrade request.
func IsWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		if strings.Contains(strings.ToLower(v), "upgrade") {
			return true
		}
	}
	return false
}

// IsStreamRequest reports whether r belongs on the stream upstream pool (WebSocket or GET/HEAD SSE).
func IsStreamRequest(r *http.Request) bool {
	if IsWebSocketUpgrade(r) {
		return true
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		for _, v := range r.Header.Values("Accept") {
			if strings.Contains(strings.ToLower(v), "text/event-stream") {
				return true
			}
		}
	}
	return false
}

// IsReplayable reports whether r can be retried once on a fresh socket before response headers.
func IsReplayable(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if len(r.TransferEncoding) > 0 || r.Header.Get("Transfer-Encoding") != "" {
		return false
	}
	cl := strings.TrimSpace(r.Header.Get("Content-Length"))
	return cl == "" || cl == "0"
}

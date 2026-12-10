// Package proxy implements the qits-egress HTTP/HTTPS/CONNECT/WebSocket/mTLS proxy,
// TLS interception, forward door, passthrough SSRF filter, secret scrubbing, and audit logging.
package proxy

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AuditLoggerName is the OTLP / slog logger name Java qits-egress writes audit lines to.
const AuditLoggerName = "eu.wohlben.qits.egress.audit"

// AuthAudit records how an 8082 mTLS connection authenticated.
type AuthAudit struct {
	How          string // "bearer" or "certificate"
	ClientSerial string // lowercase hex or ""
}

// AuditLine accumulates audit fields for one proxied exchange and writes exactly once.
type AuditLine struct {
	logger *slog.Logger
	start  time.Time

	mu               sync.Mutex
	written          atomic.Bool
	allowed          bool
	upstreamAnswered bool
	principal        string
	route            string
	method           string
	target           string
	path             string
	reason           string
	intercepted      bool
	leafSerial       string
	passthrough      bool
	forwarded        bool
	auth             *AuthAudit
	upstream         string // optional cutover diagnostic ("java-egress")
}

// NewAuditLine starts an audit record for method and path.
func NewAuditLine(logger *slog.Logger, method, path string) *AuditLine {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditLine{
		logger:    logger,
		start:     time.Now(),
		principal: "-",
		route:     "-",
		method:    method,
		target:    "-",
		path:      path,
		reason:    "-",
	}
}

func (a *AuditLine) Principal(p string) *AuditLine {
	a.mu.Lock()
	a.principal = p
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Route(r string) *AuditLine {
	a.mu.Lock()
	a.route = r
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Target(host, path string) *AuditLine {
	a.mu.Lock()
	a.target = host
	a.path = path
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Allow() *AuditLine {
	a.mu.Lock()
	a.allowed = true
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Deny(reason string) *AuditLine {
	a.mu.Lock()
	a.allowed = false
	a.reason = reason
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Reason(reason string) *AuditLine {
	a.mu.Lock()
	a.reason = reason
	a.mu.Unlock()
	return a
}

func (a *AuditLine) UpstreamAnswered() *AuditLine {
	a.mu.Lock()
	a.upstreamAnswered = true
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Intercepted() *AuditLine {
	a.mu.Lock()
	a.intercepted = true
	a.mu.Unlock()
	return a
}

func (a *AuditLine) LeafSerial(serial string) *AuditLine {
	a.mu.Lock()
	a.intercepted = true
	a.leafSerial = serial
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Passthrough() *AuditLine {
	a.mu.Lock()
	a.passthrough = true
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Forwarded() *AuditLine {
	a.mu.Lock()
	a.forwarded = true
	a.mu.Unlock()
	return a
}

func (a *AuditLine) Auth(auth *AuthAudit) *AuditLine {
	a.mu.Lock()
	a.auth = auth
	a.mu.Unlock()
	return a
}

func (a *AuditLine) GetAuth() *AuthAudit {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.auth
}

func (a *AuditLine) Upstream(name string) *AuditLine {
	a.mu.Lock()
	a.upstream = name
	a.mu.Unlock()
	return a
}

// Write formats and logs the audit line at most once.
func (a *AuditLine) Write(status int) string {
	if !a.written.CompareAndSwap(false, true) {
		return ""
	}
	a.mu.Lock()
	decision := "DENY"
	if a.allowed {
		decision = "ALLOW"
	}
	why := a.reason
	if a.allowed && !a.upstreamAnswered && (why == "" || why == "-") {
		why = "upstream-unreachable"
	}
	durMs := time.Since(a.start).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}
	var b strings.Builder
	fmt.Fprintf(&b, "egress decision=%s principal=%s route=%s method=%s target=%s path=%s status=%d durationMs=%d reason=%s",
		decision,
		CleanAudit(a.principal),
		CleanAudit(a.route),
		CleanAudit(a.method),
		CleanAudit(a.target),
		CleanAudit(a.path),
		status,
		durMs,
		CleanAudit(why),
	)
	if a.intercepted {
		b.WriteString(" tls=intercepted")
	}
	if a.leafSerial != "" {
		b.WriteString(" leafSerial=")
		b.WriteString(CleanAudit(a.leafSerial))
	}
	if a.passthrough && a.allowed {
		b.WriteString(" passthrough=true")
	}
	if a.forwarded {
		b.WriteString(" via=forward")
	}
	if a.auth != nil {
		b.WriteString(" auth=")
		b.WriteString(CleanAudit(a.auth.How))
		if a.auth.ClientSerial != "" {
			b.WriteString(" clientSerial=")
			b.WriteString(CleanAudit(a.auth.ClientSerial))
		}
	}
	if a.upstream != "" {
		b.WriteString(" upstream=")
		b.WriteString(CleanAudit(a.upstream))
	}
	a.mu.Unlock()

	line := b.String()
	a.logger.Info(line)
	return line
}

// CleanAudit sanitizes an audit value identically to Java AuditLine.clean:
// empty -> "-", max 512 chars, non-safe chars replaced with '_'.
func CleanAudit(v string) string {
	if v == "" {
		return "-"
	}
	if len(v) > 512 {
		v = v[:512]
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if isAuditSafe(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func isAuditSafe(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '.', '_', '~', ':', '/', '@', '%', '+', ',', '!', '$', '&', '\'', '(', ')', '*', ';', '-':
		return true
	}
	return false
}

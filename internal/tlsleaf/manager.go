package tlsleaf

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// ManagerOptions configures Manager.
type ManagerOptions struct {
	Issuer        Issuer
	RenewFraction float64
	Concurrency   int
	BackoffMin    time.Duration
	BackoffMax    time.Duration
	InlineTimeout time.Duration
	CheckInterval time.Duration
	Now           func() time.Time
	Log           *slog.Logger
}

type failureState struct {
	count   int
	retryAt time.Time
}

type inflightIssue struct {
	done chan struct{}
	leaf *Leaf
	err  error
}

// Manager pre-issues, caches, renews and serves per-host TLS interception leaves by SNI.
type Manager struct {
	issuer        Issuer
	renewFraction float64
	concurrency   int
	backoffMin    time.Duration
	backoffMax    time.Duration
	inlineTimeout time.Duration
	checkInterval time.Duration
	now           func() time.Time
	log           *slog.Logger

	mu       sync.Mutex
	leaves   map[string]*Leaf
	wanted   map[string]struct{}
	queued   []string
	inQueue  map[string]struct{}
	inFlight map[string]*inflightIssue
	failures map[string]*failureState
}

// NewManager creates a per-host leaf manager.
func NewManager(opts ManagerOptions) *Manager {
	if opts.RenewFraction <= 0 || opts.RenewFraction >= 1 {
		opts.RenewFraction = 0.6667
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.BackoffMin <= 0 {
		opts.BackoffMin = 30 * time.Second
	}
	if opts.BackoffMax <= 0 {
		opts.BackoffMax = 10 * time.Minute
	}
	if opts.InlineTimeout <= 0 {
		opts.InlineTimeout = 10 * time.Second
	}
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = 5 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &Manager{
		issuer:        opts.Issuer,
		renewFraction: opts.RenewFraction,
		concurrency:   opts.Concurrency,
		backoffMin:    opts.BackoffMin,
		backoffMax:    opts.BackoffMax,
		inlineTimeout: opts.InlineTimeout,
		checkInterval: opts.CheckInterval,
		now:           opts.Now,
		log:           opts.Log,
		leaves:        make(map[string]*Leaf),
		wanted:        make(map[string]struct{}),
		inQueue:       make(map[string]struct{}),
		inFlight:      make(map[string]*inflightIssue),
		failures:      make(map[string]*failureState),
	}
}

// LeafFor returns the valid cached leaf for host, or nil if absent/expired.
func (m *Manager) LeafFor(host string) *Leaf {
	host = strings.ToLower(strings.TrimSpace(host))
	m.mu.Lock()
	leaf := m.leaves[host]
	m.mu.Unlock()
	if leaf != nil && leaf.ValidAt(m.now().UTC()) {
		return leaf
	}
	return nil
}

// GetCertificate implements tls.Config.GetCertificate for the 127.0.0.1 interception listener.
// Picks the leaf per handshake by SNI with no default fallback.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil || strings.TrimSpace(hello.ServerName) == "" {
		return nil, errors.New("tlsleaf: missing SNI")
	}
	leaf := m.LeafFor(hello.ServerName)
	if leaf == nil {
		return nil, errors.New("tlsleaf: no valid leaf for " + hello.ServerName)
	}
	c := leaf.Cert
	return &c, nil
}

// Want replaces the set of hosts that should be pre-issued and renewed.
func (m *Manager) Want(hosts []string) {
	next := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			next[h] = struct{}{}
		}
	}
	m.mu.Lock()
	m.wanted = next
	// Remove unwatched hosts from failures and queue; keep serving existing leaves until expiry.
	for h := range m.failures {
		if _, ok := next[h]; !ok {
			delete(m.failures, h)
		}
	}
	filtered := m.queued[:0]
	for _, h := range m.queued {
		if _, ok := next[h]; ok {
			filtered = append(filtered, h)
		} else {
			delete(m.inQueue, h)
		}
	}
	m.queued = filtered
	m.mu.Unlock()
}

// IssueNow ensures a valid leaf for host immediately (outside the background concurrency cap),
// bounded by InlineTimeout. Issuance continues in the background if the caller times out.
func (m *Manager) IssueNow(ctx context.Context, host string) (*Leaf, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if leaf := m.LeafFor(host); leaf != nil {
		return leaf, nil
	}
	if m.issuer == nil {
		return nil, errors.New("tlsleaf: no leaf issuer configured")
	}
	m.mu.Lock()
	if leaf := m.leaves[host]; leaf != nil && leaf.ValidAt(m.now().UTC()) {
		m.mu.Unlock()
		return leaf, nil
	}
	req, exists := m.inFlight[host]
	if !exists {
		m.removeQueuedLocked(host)
		req = m.startLocked(context.Background(), host)
	}
	m.mu.Unlock()

	timer := time.NewTimer(m.inlineTimeout)
	defer timer.Stop()
	select {
	case <-req.done:
		return req.leaf, req.err
	case <-timer.C:
		return nil, errors.New("tlsleaf: timed out waiting for leaf")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Tick evicts expired leaves, queues due wanted hosts, and starts issuances up to Concurrency.
func (m *Manager) Tick(ctx context.Context) {
	if m.issuer == nil {
		return
	}
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	for h, leaf := range m.leaves {
		if !now.Before(leaf.NotAfter) {
			delete(m.leaves, h)
		}
	}
	for h := range m.wanted {
		if _, flying := m.inFlight[h]; flying {
			continue
		}
		if _, q := m.inQueue[h]; q {
			continue
		}
		if f := m.failures[h]; f != nil && now.Before(f.retryAt) {
			continue
		}
		leaf := m.leaves[h]
		if leaf == nil || !now.Before(leaf.RenewAt(m.renewFraction)) {
			m.queued = append(m.queued, h)
			m.inQueue[h] = struct{}{}
		}
	}
	for len(m.inFlight) < m.concurrency && len(m.queued) > 0 {
		h := m.queued[0]
		m.queued = m.queued[1:]
		delete(m.inQueue, h)
		if _, flying := m.inFlight[h]; flying {
			continue
		}
		m.startLocked(ctx, h)
	}
}

// Run runs Tick periodically until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	m.Tick(ctx)
	ticker := time.NewTicker(m.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.Tick(ctx)
		}
	}
}

func (m *Manager) removeQueuedLocked(host string) {
	if _, ok := m.inQueue[host]; !ok {
		return
	}
	delete(m.inQueue, host)
	for i, h := range m.queued {
		if h == host {
			m.queued = append(m.queued[:i], m.queued[i+1:]...)
			return
		}
	}
}

func (m *Manager) startLocked(ctx context.Context, host string) *inflightIssue {
	req := &inflightIssue{done: make(chan struct{})}
	m.inFlight[host] = req
	go func() {
		leaf, err := m.issuer.Issue(ctx, host)
		now := m.now().UTC()
		m.mu.Lock()
		delete(m.inFlight, host)
		if err == nil && leaf != nil {
			m.leaves[host] = leaf
			delete(m.failures, host)
			m.mu.Unlock()
			req.leaf = leaf
			close(req.done)
			m.log.Info("egress leaf issued",
				"host", host,
				"serial", leaf.Serial,
				"notAfter", leaf.NotAfter.UTC().Format(time.RFC3339))
			return
		}
		f := m.failures[host]
		if f == nil {
			f = &failureState{}
			m.failures[host] = f
		}
		f.count++
		backoff := m.backoffFor(f.count)
		f.retryAt = now.Add(backoff)
		serving := "-"
		if cur := m.leaves[host]; cur != nil && cur.ValidAt(now) {
			serving = cur.Serial
		}
		m.mu.Unlock()
		req.err = err
		close(req.done)

		status := "-"
		reason := "unknown"
		if err != nil {
			reason = err.Error()
			var ie *IssueError
			if errors.As(err, &ie) {
				if ie.Status > 0 {
					status = string(rune('0'))
					status = formatInt(ie.Status)
				}
				reason = ie.Reason
			}
		}
		reason = strings.ReplaceAll(reason, "\n", " ")
		if len(reason) > 200 {
			reason = reason[:200]
		}
		m.log.Warn("egress leaf failed",
			"host", host,
			"status", status,
			"reason", reason,
			"retryIn", backoff.String(),
			"serving", serving)
	}()
	return req
}

func (m *Manager) backoffFor(n int) time.Duration {
	if n <= 1 {
		return m.backoffMin
	}
	d := m.backoffMin
	for i := 1; i < n; i++ {
		if d >= m.backoffMax/2 {
			return m.backoffMax
		}
		d *= 2
	}
	if d > m.backoffMax {
		return m.backoffMax
	}
	return d
}

func formatInt(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

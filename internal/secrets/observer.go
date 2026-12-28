package secrets

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

var githubExpiryLayouts = []string{
	"2006-01-02 15:04:05 UTC",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05 MST",
	time.RFC3339,
	time.RFC3339Nano,
}

// ParseGitHubTokenExpiration parses GitHub's GitHub-Authentication-Token-Expiration header value.
func ParseGitHubTokenExpiration(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range githubExpiryLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

type rawObservation struct {
	secretName string
	targetHost string
	statusCode int
	expHeader  string
	at         time.Time
}

type pendingBatch struct {
	sawAccepted      bool
	lastAcceptedAt   time.Time
	lastAcceptedHost string
	lastAcceptedCode int
	expiresAt        *time.Time

	trailing401 int32
	first401At  time.Time
	last401At   time.Time
}

// FlushedEvent summarizes what the observer just persisted for one secret.
type FlushedEvent struct {
	SecretName      string
	TargetHost      string
	StatusCode      int
	Accepted        bool
	Count401        int32
	ExpiresAt       *time.Time
	OpenIssueReason string
	At              time.Time
}

// Observer aggregates secret-injected proxy responses without blocking callers and
// flushes them asynchronously to PostgreSQL.
type Observer struct {
	repo          *store.Repository
	flushInterval time.Duration
	now           func() time.Time
	log           *slog.Logger
	onFlushed     func(FlushedEvent)

	ch chan rawObservation

	mu      sync.Mutex
	pending map[string]*pendingBatch
}

// ObserverOptions configures Observer.
type ObserverOptions struct {
	Repo          *store.Repository
	FlushInterval time.Duration
	BufferSize    int
	Now           func() time.Time
	Log           *slog.Logger
	OnFlushed     func(FlushedEvent)
}

// NewObserver constructs a non-blocking Observer.
func NewObserver(opts ObserverOptions) *Observer {
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = time.Second
	}
	if opts.BufferSize <= 0 {
		opts.BufferSize = 1024
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &Observer{
		repo:          opts.Repo,
		flushInterval: opts.FlushInterval,
		now:           opts.Now,
		log:           opts.Log,
		onFlushed:     opts.OnFlushed,
		ch:            make(chan rawObservation, opts.BufferSize),
		pending:       make(map[string]*pendingBatch),
	}
}

// ObserveSecretResponse implements proxy.SecretResponseObserver.
// Never blocks the caller and never logs secret values.
func (o *Observer) ObserveSecretResponse(secretName, targetHost string, statusCode int, tokenExpirationHeader string) {
	if o == nil || secretName == "" {
		return
	}
	// Only 2xx and 401 change secret state; 403, other 4xx, and 5xx are neutral.
	if !isAcceptedStatus(statusCode) && statusCode != http.StatusUnauthorized {
		return
	}
	ev := rawObservation{
		secretName: secretName,
		targetHost: targetHost,
		statusCode: statusCode,
		expHeader:  tokenExpirationHeader,
		at:         o.now().UTC(),
	}
	select {
	case o.ch <- ev:
	default:
		// Channel saturated under extreme load; drop rather than block proxy traffic.
	}
}

func isAcceptedStatus(code int) bool {
	return code >= 200 && code <= 299
}

// Run drains observations and flushes them periodically until ctx is canceled.
func (o *Observer) Run(ctx context.Context) {
	ticker := time.NewTicker(o.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			o.drainChannel()
			flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = o.Flush(flushCtx)
			cancel()
			return
		case ev := <-o.ch:
			o.absorb(ev)
		case <-ticker.C:
			o.drainChannel()
			if err := o.Flush(ctx); err != nil && ctx.Err() == nil {
				o.log.Warn("failed flushing egress secret observations", "error", err)
			}
		}
	}
}

func (o *Observer) drainChannel() {
	for {
		select {
		case ev := <-o.ch:
			o.absorb(ev)
		default:
			return
		}
	}
}

func (o *Observer) absorb(ev rawObservation) {
	o.mu.Lock()
	defer o.mu.Unlock()

	b := o.pending[ev.secretName]
	if b == nil {
		b = &pendingBatch{}
		o.pending[ev.secretName] = b
	}
	if isAcceptedStatus(ev.statusCode) {
		b.sawAccepted = true
		if ev.at.After(b.lastAcceptedAt) || b.lastAcceptedAt.IsZero() {
			b.lastAcceptedAt = ev.at
			b.lastAcceptedHost = ev.targetHost
			b.lastAcceptedCode = ev.statusCode
		}
		if exp, ok := ParseGitHubTokenExpiration(ev.expHeader); ok {
			t := exp
			b.expiresAt = &t
		}
		// Acceptance clears any prior 401 streak within this batch.
		b.trailing401 = 0
		b.first401At = time.Time{}
		b.last401At = time.Time{}
		return
	}
	if ev.statusCode == http.StatusUnauthorized {
		b.trailing401++
		if b.first401At.IsZero() || ev.at.Before(b.first401At) {
			b.first401At = ev.at
		}
		if ev.at.After(b.last401At) {
			b.last401At = ev.at
		}
	}
}

// Flush drains any queued observations and persists them to PostgreSQL.
func (o *Observer) Flush(ctx context.Context) error {
	if o == nil || o.repo == nil {
		return nil
	}
	o.drainChannel()

	o.mu.Lock()
	if len(o.pending) == 0 {
		o.mu.Unlock()
		return nil
	}
	batch := o.pending
	o.pending = make(map[string]*pendingBatch)
	o.mu.Unlock()

	var firstErr error
	for name, b := range batch {
		effectiveExpiresAt := b.expiresAt
		openIssueReason := ""
		if b.sawAccepted {
			accRes, err := o.repo.RecordSecretAccepted(ctx, name, b.lastAcceptedAt, b.expiresAt)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if accRes.ExpiresAt != nil {
				effectiveExpiresAt = accRes.ExpiresAt
			}
			openIssueReason = accRes.OpenIssueReason
		}
		if b.trailing401 > 0 {
			if err := o.repo.RecordSecret401(ctx, name, b.trailing401, b.first401At, b.last401At); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
		}
		if o.onFlushed != nil {
			at := b.lastAcceptedAt
			if b.trailing401 > 0 && b.last401At.After(at) {
				at = b.last401At
			}
			o.onFlushed(FlushedEvent{
				SecretName:      name,
				TargetHost:      b.lastAcceptedHost,
				StatusCode:      b.lastAcceptedCode,
				Accepted:        b.sawAccepted && b.trailing401 == 0,
				Count401:        b.trailing401,
				ExpiresAt:       effectiveExpiresAt,
				OpenIssueReason: openIssueReason,
				At:              at,
			})
		}
	}
	return firstErr
}

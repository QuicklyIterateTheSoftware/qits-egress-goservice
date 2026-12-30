package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
)

const (
	// claudeReplayMaxBody is the largest request body kept for a second attempt.
	claudeReplayMaxBody = 8 << 20
	// claudeReplayBudget bounds the bodies kept at the same time. A body is kept only until the
	// upstream answers. The container has 256 MiB, and the collector may let the heap double.
	claudeReplayBudget = 48 << 20
)

var errBodyReplayed = errors.New("the request body belongs to the second attempt")

// claudeRetry sends a Claude call a second time when its injected token was refused and the
// stored login has changed since.
type claudeRetry struct {
	renewer     func(ctx context.Context, sent string) (access, refresh string, ok bool)
	sentAccess  string
	sentRefresh string

	bodyless bool        // nothing to replay
	body     *replayBody // nil when bodyless, or when the body cannot be kept

	headers  http.Header
	scrubber *Scrubber
}

// newClaudeRetry returns the retry for a call that carries sent's access token, and the body to
// send with the first attempt.
func (p *EgressProxy) newClaudeRetry(method string, protoMajor int, sent *claude.Held, headers http.Header, body io.Reader, contentLength int64) (*claudeRetry, io.Reader) {
	creds := p.opts.ClaudeCreds
	return p.newTokenRetry(method, protoMajor, sent.AccessToken, sent.RefreshToken, func(ctx context.Context, prev string) (string, string, bool) {
		if creds == nil {
			return "", "", false
		}
		h := creds.Renewed(ctx, prev)
		if h == nil {
			return "", "", false
		}
		return h.AccessToken, h.RefreshToken, true
	}, headers, body, contentLength)
}

func (p *EgressProxy) newAgyRetry(method string, protoMajor int, sentAccess, sentRefresh string, headers http.Header, body io.Reader, contentLength int64) (*claudeRetry, io.Reader) {
	creds := p.opts.AgyCreds
	return p.newTokenRetry(method, protoMajor, sentAccess, sentRefresh, func(ctx context.Context, prev string) (string, string, bool) {
		if creds == nil {
			return "", "", false
		}
		h := creds.Renewed(ctx, prev)
		if h == nil {
			return "", "", false
		}
		return h.AccessToken, h.RefreshToken, true
	}, headers, body, contentLength)
}

func (p *EgressProxy) newTokenRetry(method string, protoMajor int, sentAccess, sentRefresh string, renewer func(context.Context, string) (string, string, bool), headers http.Header, body io.Reader, contentLength int64) (*claudeRetry, io.Reader) {
	r := &claudeRetry{renewer: renewer, sentAccess: sentAccess, sentRefresh: sentRefresh, headers: headers}
	if contentLength == 0 || method == http.MethodGet || method == http.MethodHead {
		r.bodyless = true
		return r, body
	}
	// Unknown-length HTTP/2 requests (e.g. bidirectional gRPC streams) cannot be replayed
	// and must not reserve replay buffer budget while open. Still return r so a 401 refreshes
	// the held login for the caller's own retry.
	if protoMajor >= 2 && contentLength < 0 {
		return r, body
	}
	if r.body = keepBody(body, contentLength, &p.replayBudget); r.body == nil {
		return r, body
	}
	return r, r.body
}

// renew rereads the stored login and reports whether the call can be sent again, with headers,
// scrubber and body.replay. The reread also happens for a body that was not kept, so that the
// client's own retry carries the new token.
func (r *claudeRetry) renew(ctx context.Context) bool {
	if r.renewer == nil {
		return false
	}
	nextAccess, nextRefresh, ok := r.renewer(ctx, r.sentAccess)
	if !ok || !(r.bodyless || r.body != nil && r.body.rewind()) {
		return false
	}
	r.headers = r.headers.Clone()
	r.headers.Set("Authorization", "Bearer "+nextAccess)
	r.scrubber = NewScrubber(nextAccess, nextRefresh, r.sentAccess, r.sentRefresh)
	return true
}

// release gives up the kept body; it may be called more than once.
func (r *claudeRetry) release() {
	if r != nil && r.body != nil {
		r.body.release()
	}
}

// replayBody hands a request body through as it arrives and keeps what was read, so that a second
// attempt can send the same bytes followed by whatever the first attempt had not read yet.
type replayBody struct {
	src    io.Reader
	budget *atomic.Int64
	replay io.ReadCloser // set by rewind

	readMu sync.Mutex // held during a read of src

	mu       sync.Mutex
	kept     []byte // nil once dropped; its capacity never grows
	reserved int64
	holding  bool // Close is put off while a second attempt may need src
	closed   bool // a Close was put off
	detached bool // src belongs to the second attempt
}

// keepBody returns nil when the body is larger than the limit or the budget is spent.
func keepBody(src io.Reader, contentLength int64, budget *atomic.Int64) *replayBody {
	size := contentLength
	if size < 0 {
		size = claudeReplayMaxBody
	}
	if size > claudeReplayMaxBody {
		return nil
	}
	if budget.Add(size) > claudeReplayBudget {
		budget.Add(-size)
		return nil
	}
	return &replayBody{src: src, budget: budget, kept: make([]byte, 0, size), reserved: size, holding: true}
}

func (b *replayBody) Read(p []byte) (int, error) {
	b.readMu.Lock()
	defer b.readMu.Unlock()
	b.mu.Lock()
	detached := b.detached
	b.mu.Unlock()
	if detached {
		return 0, errBodyReplayed
	}
	n, err := b.src.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.kept != nil {
		if len(b.kept)+n <= cap(b.kept) {
			b.kept = append(b.kept, p[:n]...)
		} else {
			b.drop()
		}
	}
	return n, err
}

// Close closes src as the transport asks, but not before it is known whether src is needed again.
func (b *replayBody) Close() error {
	b.mu.Lock()
	if b.detached || b.holding {
		b.closed = b.holding
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	return b.closeSrc()
}

// rewind takes src away from the first attempt and sets replay. It waits for a read in progress.
func (b *replayBody) rewind() bool {
	b.mu.Lock()
	dropped := b.kept == nil
	b.mu.Unlock()
	if dropped {
		return false
	}
	b.readMu.Lock()
	defer b.readMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.kept == nil {
		return false
	}
	b.detached, b.holding, b.closed = true, false, false
	b.replay = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b.kept), b.src), closerFunc(b.closeSrc)}
	return true
}

// release gives the kept bytes back once no further attempt can follow.
func (b *replayBody) release() {
	b.mu.Lock()
	b.drop()
	b.holding = false
	closed := b.closed
	b.closed = false
	b.mu.Unlock()
	if closed {
		_ = b.closeSrc()
	}
}

func (b *replayBody) drop() {
	b.kept = nil
	b.budget.Add(-b.reserved)
	b.reserved = 0
}

func (b *replayBody) closeSrc() error {
	if c, ok := b.src.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

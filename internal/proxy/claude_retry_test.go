package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const (
	retryFirstToken  = "retry-access-one"
	retrySecondToken = "retry-access-two"
	rereadLine       = "claude credential reread after a 401"
)

// retryAttempt is one call the fake Claude upstream received.
type retryAttempt struct {
	token    string
	body     []byte
	length   int64
	encoding []string
}

// retryPlatform is two egress replicas on one database, the token endpoint they refresh at, and a
// Claude upstream which accepts only the token issued last.
type retryPlatform struct {
	pool   *db.Pool
	repo   *store.Repository
	credsA *claude.Credentials
	credsB *claude.Credentials
	b      *coreRig
	logB   *retryLog

	issued chan struct{} // when set, the token endpoint answers only after a receive

	mu       sync.Mutex
	current  string
	attempts []retryAttempt

	accepted     http.HandlerFunc // answers an accepted call
	refused      func()           // runs before a 401 is written
	earlyRefusal bool             // a 401 is answered before the body is read
}

type retryLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *retryLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(p))
	return len(p), nil
}

func (l *retryLog) count(part string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if strings.Contains(line, part) {
			n++
		}
	}
	return n
}

func (p *retryPlatform) upstream(w http.ResponseWriter, r *http.Request) {
	a := retryAttempt{
		token:  strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
		length: r.ContentLength, encoding: r.TransferEncoding,
	}
	p.mu.Lock()
	n := len(p.attempts)
	p.attempts = append(p.attempts, a)
	ok := a.token == p.current
	p.mu.Unlock()
	early := p.earlyRefusal && !ok
	if early {
		_ = http.NewResponseController(w).EnableFullDuplex()
	} else {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.attempts[n].body = body
		p.mu.Unlock()
	}
	if !ok {
		if p.refused != nil {
			p.refused()
		}
		w.Header().Set("X-Refused", "yes")
		if early {
			w.Header().Set("Content-Length", "13")
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "token refused")
		if early {
			// The answer is out and the connection stays open, as behind a buffering front.
			_ = http.NewResponseController(w).Flush()
			for until := time.Now().Add(10 * time.Second); len(p.seen()) < 2 && time.Now().Before(until); {
				time.Sleep(time.Millisecond)
			}
		}
		return
	}
	if p.accepted != nil {
		p.accepted(w, r)
		return
	}
	_, _ = io.WriteString(w, "accepted")
}

func (p *retryPlatform) seen() []retryAttempt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]retryAttempt(nil), p.attempts...)
}

func newRetryPlatform(t *testing.T) *retryPlatform {
	t.Helper()
	p := &retryPlatform{current: retryFirstToken, logB: &retryLog{}}
	p.pool = testkit.Database(t)
	p.repo = store.NewRepository(p.pool)

	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		p.current = retrySecondToken // the old token is dead from here on
		p.mu.Unlock()
		if p.issued != nil {
			<-p.issued
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": retrySecondToken, "refresh_token": "retry-refresh-two", "expires_in": 28800,
		})
	}))
	t.Cleanup(tokens.Close)
	up := httptest.NewTLSServer(http.HandlerFunc(p.upstream))
	t.Cleanup(up.Close)

	replica := func(log io.Writer) *claude.Credentials {
		return claude.NewCredentials(claude.Options{
			Repo:          p.repo,
			Endpoint:      &claude.TokenEndpoint{URL: tokens.URL, ClientID: "c", Timeout: 10 * time.Second},
			RefreshMargin: time.Hour,
			Log:           slog.New(slog.NewTextHandler(log, nil)),
		})
	}
	p.credsA, p.credsB = replica(io.Discard), replica(p.logB)
	if err := p.repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken: retryFirstToken, RefreshToken: "retry-refresh-one", ExpiresAt: time.Now().Add(10 * time.Minute),
		Scopes: "user:inference", Source: "retry test",
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*claude.Credentials{p.credsA, p.credsB} {
		if err := c.Reload(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	p.b = coreStart(t, coreRigOptions{
		claudeHosts: []string{"api.anthropic.com"},
		claudeCreds: p.credsB,
		claudeDialer: func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", up.Listener.Addr().String())
			return c, &tls.Config{InsecureSkipVerify: true}, err == nil
		},
	})
	return p
}

// refreshThroughA rotates the login in replica A; replica B is told nothing.
func (p *retryPlatform) refreshThroughA(t *testing.T) {
	t.Helper()
	if res, err := p.credsA.RefreshIfDue(context.Background()); err != nil || res != store.RefreshRotated {
		t.Errorf("refresh: %v %v", res, err)
	}
}

// open sends one POST through replica B and returns the answer with its body unread.
func (p *retryPlatform) open(t *testing.T, bearer string, body []byte, chunked bool) (*http.Response, net.Conn) {
	t.Helper()
	conn, err := net.Dial("tcp", p.b.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	req := &bytes.Buffer{}
	fmt.Fprintf(req, "POST https://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n"+
		"Proxy-Authorization: %s\r\nAuthorization: Bearer %s\r\n", coreBasic(p.b.agentToken(t, "a1", "p1")), bearer)
	if chunked {
		fmt.Fprintf(req, "Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(body), body)
	} else {
		fmt.Fprintf(req, "Content-Length: %d\r\n\r\n%s", len(body), body)
	}
	go func() { _, _ = conn.Write(req.Bytes()) }()
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res, conn
}

func (p *retryPlatform) post(t *testing.T, bearer string, body []byte, chunked bool) coreAnswer {
	t.Helper()
	res, conn := p.open(t, bearer, body, chunked)
	defer conn.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return coreAnswer{status: res.StatusCode, header: res.Header, body: string(raw)}
}

func (p *retryPlatform) wantTokens(t *testing.T, tokens ...string) []retryAttempt {
	t.Helper()
	seen := p.seen()
	var got []string
	for _, a := range seen {
		got = append(got, a.token)
	}
	if fmt.Sprint(got) != fmt.Sprint(tokens) {
		t.Fatalf("the upstream saw %v, want %v", got, tokens)
	}
	return seen
}

func retryBody(size int) []byte {
	return bytes.Repeat([]byte("0123456789abcdef"), size/16)
}

func TestClaudeRefreshByOneReplicaIsNotSeenThroughTheOther(t *testing.T) {
	for name, chunked := range map[string]bool{"content length": false, "chunked": true} {
		t.Run(name, func(t *testing.T) {
			p := newRetryPlatform(t)
			body := retryBody(300 * 1024)
			if a := p.post(t, claude.Placeholder, body, chunked); a.status != 200 {
				t.Fatalf("before the refresh: %d %s", a.status, a.body)
			}
			p.b.auditLine(t)
			p.refreshThroughA(t)

			a := p.post(t, claude.Placeholder, body, chunked)
			if a.status != 200 || a.body != "accepted" || a.header.Get("X-Refused") != "" {
				t.Fatalf("after the refresh: %d %v %s", a.status, a.header, a.body)
			}
			seen := p.wantTokens(t, retryFirstToken, retryFirstToken, retrySecondToken)
			for i, s := range seen {
				if !bytes.Equal(s.body, body) || s.length != seen[0].length || fmt.Sprint(s.encoding) != fmt.Sprint(seen[0].encoding) {
					t.Fatalf("attempt %d: %d bytes, length %d, encoding %v", i, len(s.body), s.length, s.encoding)
				}
			}
			if l := p.b.auditLine(t); !strings.Contains(l, " status=200 ") || !strings.HasSuffix(l, " reason=-") {
				t.Fatalf("audit %q", l)
			}
			select {
			case l := <-p.b.sink.lines:
				t.Fatalf("one call, but a second audit line: %q", l)
			default:
			}

			// The replica keeps the new token: the next call needs one attempt.
			if a := p.post(t, claude.Placeholder, body, chunked); a.status != 200 {
				t.Fatalf("third call: %d", a.status)
			}
			p.wantTokens(t, retryFirstToken, retryFirstToken, retrySecondToken, retrySecondToken)
		})
	}
}

func TestClaudeUnchangedTokenIsNotRetried(t *testing.T) {
	p := newRetryPlatform(t)
	p.current = "revoked elsewhere"
	a := p.post(t, claude.Placeholder, []byte("{}"), false)
	if a.status != 401 || a.body != "token refused" || a.header.Get("X-Refused") != "yes" {
		t.Fatalf("%d %v %s", a.status, a.header, a.body)
	}
	p.wantTokens(t, retryFirstToken)
	if n := p.logB.count(rereadLine); n != 1 {
		t.Fatalf("%d rereads, want 1", n)
	}
	if l := p.b.auditLine(t); !strings.Contains(l, " status=401 ") {
		t.Fatalf("audit %q", l)
	}
}

func TestClaudeSecondRefusalIsPassedOn(t *testing.T) {
	p := newRetryPlatform(t)
	p.refreshThroughA(t)
	p.mu.Lock()
	p.current = "neither of them"
	p.mu.Unlock()
	if a := p.post(t, claude.Placeholder, []byte("{}"), false); a.status != 401 || a.body != "token refused" {
		t.Fatalf("%d %s", a.status, a.body)
	}
	p.wantTokens(t, retryFirstToken, retrySecondToken)
}

// The largest body kept is 8 MiB. A larger one gets the 401, and the client's own retry succeeds.
func TestClaudeBodyOverTheLimitIsNotRetried(t *testing.T) {
	for name, chunked := range map[string]bool{"content length": false, "chunked": true} {
		t.Run(name, func(t *testing.T) {
			p := newRetryPlatform(t)
			p.refreshThroughA(t)
			body := retryBody(8<<20 + 16)
			if a := p.post(t, claude.Placeholder, body, chunked); a.status != 401 || a.body != "token refused" {
				t.Fatalf("%d %s", a.status, a.body)
			}
			p.wantTokens(t, retryFirstToken)
			if a := p.post(t, claude.Placeholder, body, chunked); a.status != 200 {
				t.Fatalf("the client's retry: %d %s", a.status, a.body)
			}
			for _, s := range p.wantTokens(t, retryFirstToken, retrySecondToken) {
				if !bytes.Equal(s.body, body) {
					t.Fatalf("the upstream read %d bytes of %d", len(s.body), len(body))
				}
			}
		})
	}
}

func TestClaudeRetriedAnswerIsStreamed(t *testing.T) {
	p := newRetryPlatform(t)
	more := make(chan struct{})
	p.accepted = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-more
		_, _ = io.WriteString(w, "data: "+retrySecondToken+"\n\n")
	}
	p.refreshThroughA(t)
	res, _ := p.open(t, claude.Placeholder, []byte("{}"), false)
	first := make([]byte, len("data: one\n\n"))
	_, err := io.ReadFull(res.Body, first)
	close(more)
	if err != nil || res.StatusCode != 200 || string(first) != "data: one\n\n" {
		t.Fatalf("%d %q %v", res.StatusCode, first, err)
	}
	// The scrubber of the second attempt knows the second token.
	if rest, err := io.ReadAll(res.Body); err != nil || string(rest) != "data: [redacted]\n\n" {
		t.Fatalf("%q %v", rest, err)
	}
}

func TestClaudeRetryEndsWhenTheClientLeaves(t *testing.T) {
	p := newRetryPlatform(t)
	left := make(chan struct{})
	p.accepted = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(left)
	}
	p.refreshThroughA(t)
	_, conn := p.open(t, claude.Placeholder, []byte("{}"), false)
	conn.Close()
	select {
	case <-left:
	case <-time.After(10 * time.Second):
		t.Fatal("the second attempt outlived the client")
	}
}

func TestClaudeOwnCredentialIsNotRetried(t *testing.T) {
	p := newRetryPlatform(t)
	p.refreshThroughA(t)
	if a := p.post(t, "the-callers-own", []byte("{}"), false); a.status != 401 || a.body != "token refused" {
		t.Fatalf("%d %s", a.status, a.body)
	}
	p.wantTokens(t, "the-callers-own")
	if n := p.logB.count(rereadLine); n != 0 {
		t.Fatalf("%d rereads for a credential that is not ours", n)
	}
}

func TestClaudeConcurrentRefusalsRereadOnce(t *testing.T) {
	const calls = 20
	p := newRetryPlatform(t)
	var arrived sync.WaitGroup
	arrived.Add(calls)
	p.refused = func() { arrived.Done(); arrived.Wait() }
	p.refreshThroughA(t)

	answers := make([]coreAnswer, calls)
	var done sync.WaitGroup
	for i := range answers {
		done.Add(1)
		go func() {
			defer done.Done()
			answers[i] = p.post(t, claude.Placeholder, []byte(fmt.Sprintf(`{"call":%d}`, i)), false)
		}()
	}
	done.Wait()
	for i, a := range answers {
		if a.status != 200 {
			t.Fatalf("call %d: %d %s", i, a.status, a.body)
		}
	}
	if n := len(p.seen()); n != 2*calls {
		t.Fatalf("%d attempts, want %d", n, 2*calls)
	}
	if n := p.logB.count(rereadLine); n != 1 {
		t.Fatalf("%d rereads, want 1", n)
	}
}

// The old token is dead as soon as the token endpoint has answered, before the row is written.
// The reread waits for the replica that is refreshing.
func TestClaudeRereadWaitsForARunningRefresh(t *testing.T) {
	p := newRetryPlatform(t)
	p.issued = make(chan struct{})
	refreshed := make(chan struct{})
	refused := make(chan struct{})
	p.refused = func() { close(refused) }
	go func() { defer close(refreshed); p.refreshThroughA(t) }()
	go func() {
		defer close(p.issued)
		<-refused
		for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
			var waiting int
			if err := p.pool.QueryRow(context.Background(), `select count(*) from pg_stat_activity
				where wait_event_type = 'Lock' and query like '%egress_claude_credential%FOR SHARE%'`).Scan(&waiting); err == nil && waiting > 0 {
				return
			}
		}
	}()
	for { // until the refresh has revoked the first token
		p.mu.Lock()
		revoked := p.current == retrySecondToken
		p.mu.Unlock()
		if revoked {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if a := p.post(t, claude.Placeholder, []byte("{}"), false); a.status != 200 {
		t.Fatalf("%d %s", a.status, a.body)
	}
	<-refreshed
	p.wantTokens(t, retryFirstToken, retrySecondToken)
}

// An upstream may refuse a call before it has read the body; the second attempt still sends all.
func TestClaudeRefusalBeforeTheBodyIsRead(t *testing.T) {
	p := newRetryPlatform(t)
	p.earlyRefusal = true
	p.refreshThroughA(t)
	body := retryBody(6 << 20)
	if a := p.post(t, claude.Placeholder, body, false); a.status != 200 {
		t.Fatalf("%d %s after %d attempts", a.status, a.body, len(p.seen()))
	}
	if seen := p.wantTokens(t, retryFirstToken, retrySecondToken); !bytes.Equal(seen[1].body, body) {
		t.Fatalf("the second attempt carried %d bytes of %d", len(seen[1].body), len(body))
	}
}

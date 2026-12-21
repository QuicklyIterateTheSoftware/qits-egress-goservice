package identity

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// exchangeFakeIdp is a fake qits-idp /token endpoint for RFC 8693 exchanges.
type exchangeFakeIdp struct {
	srv    *httptest.Server
	calls  atomic.Int32
	mu     sync.Mutex
	status int
	body   string
	last   *http.Request
	form   url.Values
}

func newExchangeFakeIdp(t *testing.T) *exchangeFakeIdp {
	t.Helper()
	f := &exchangeFakeIdp{status: http.StatusOK, body: `{"access_token":"platform-bearer","token_type":"Bearer","expires_in":3600}`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		f.mu.Lock()
		f.last = r.Clone(context.Background())
		f.form = form
		status, body := f.status, f.body
		f.mu.Unlock()
		if r.URL.Path != "/idp/token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *exchangeFakeIdp) answer(status int, body string) {
	f.mu.Lock()
	f.status, f.body = status, body
	f.mu.Unlock()
}

// exchangeClock is a settable clock.
type exchangeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *exchangeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *exchangeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newExchangeBearers(idpURL string, clock *exchangeClock) *PlatformBearers {
	return NewPlatformBearers(PlatformBearersOptions{
		IdpURL:       idpURL + "/",
		ClientID:     "dev-qits-egress",
		ClientSecret: "s3cret",
		Timeout:      5 * time.Second,
		Now:          clock.Now,
	})
}

func TestExchangeSendsAnRFC8693RequestAndAdmits(t *testing.T) {
	idp := newExchangeFakeIdp(t)
	clock := &exchangeClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	p := newExchangeBearers(idp.srv.URL+"/idp", clock)

	got := p.Exchange(context.Background(), "  caller+bearer/=  ")
	if !got.Admitted || got.Token != "platform-bearer" || got.Status != http.StatusOK || got.Reason != "" {
		t.Fatalf("unexpected exchange result: %+v", got)
	}
	idp.mu.Lock()
	defer idp.mu.Unlock()
	if idp.last.Method != http.MethodPost {
		t.Fatalf("method %s", idp.last.Method)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("dev-qits-egress:s3cret"))
	if h := idp.last.Header.Get("Authorization"); h != wantBasic {
		t.Fatalf("authorization %q, want %q", h, wantBasic)
	}
	if ct := idp.last.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Fatalf("content type %q", ct)
	}
	if a := idp.last.Header.Get("Accept"); a != "application/json" {
		t.Fatalf("accept %q", a)
	}
	if g := idp.form.Get("grant_type"); g != "urn:ietf:params:oauth:grant-type:token-exchange" {
		t.Fatalf("grant_type %q", g)
	}
	if s := idp.form.Get("subject_token"); s != "caller+bearer/=" {
		t.Fatalf("subject_token %q: the bearer must be trimmed and escaped", s)
	}
	if s := idp.form.Get("subject_token_type"); s != "urn:ietf:params:oauth:token-type:access_token" {
		t.Fatalf("subject_token_type %q", s)
	}
}

func TestExchangeRefusesWithoutCallingTheIdp(t *testing.T) {
	idp := newExchangeFakeIdp(t)
	clock := &exchangeClock{now: time.Now()}
	cases := []struct {
		name           string
		bearer, id, pw string
	}{
		{"blank bearer", "   ", "id", "pw"},
		{"no client id", "tok", "", "pw"},
		{"no client secret", "tok", "id", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPlatformBearers(PlatformBearersOptions{IdpURL: idp.srv.URL + "/idp", ClientID: tc.id, ClientSecret: tc.pw, Now: clock.Now})
			got := p.Exchange(context.Background(), tc.bearer)
			if got.Admitted || got.Status != http.StatusBadGateway || got.Reason != "exchange-refused" || got.Token != "" {
				t.Fatalf("unexpected result: %+v", got)
			}
		})
	}
	if n := idp.calls.Load(); n != 0 {
		t.Fatalf("idp called %d times", n)
	}
}

func TestExchangeRefusalsFromTheIdp(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"client is no actor (400)", http.StatusBadRequest, `{"error":"invalid_request"}`},
		{"already exchanged (400)", http.StatusBadRequest, `{"error":"invalid_grant"}`},
		{"unauthorized client (401)", http.StatusUnauthorized, ``},
		{"idp failure (500)", http.StatusInternalServerError, `oops`},
		{"malformed body", http.StatusOK, `{not json`},
		{"json array", http.StatusOK, `[]`},
		{"no access_token", http.StatusOK, `{"expires_in":3600}`},
		{"blank access_token", http.StatusOK, `{"access_token":"   ","expires_in":3600}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newExchangeFakeIdp(t)
			idp.answer(tc.status, tc.body)
			p := newExchangeBearers(idp.srv.URL+"/idp", &exchangeClock{now: time.Now()})
			got := p.Exchange(context.Background(), "caller")
			if got.Admitted || got.Status != http.StatusBadGateway || got.Reason != "exchange-refused" || got.Token != "" {
				t.Fatalf("unexpected result: %+v", got)
			}
			// A refusal is never cached: the next exchange asks again.
			p.Exchange(context.Background(), "caller")
			if n := idp.calls.Load(); n != 2 {
				t.Fatalf("idp called %d times, want 2", n)
			}
		})
	}
}

func TestExchangeUnreachableIdp(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	p := NewPlatformBearers(PlatformBearersOptions{IdpURL: base, ClientID: "id", ClientSecret: "pw"})
	got := p.Exchange(context.Background(), "caller")
	if got.Admitted || got.Status != http.StatusServiceUnavailable || got.Reason != "idp-unreachable" {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestExchangeInvalidIdpURLIsRefused(t *testing.T) {
	p := NewPlatformBearers(PlatformBearersOptions{IdpURL: "http://bad\x7fhost", ClientID: "id", ClientSecret: "pw"})
	got := p.Exchange(context.Background(), "caller")
	if got.Admitted || got.Status != http.StatusBadGateway || got.Reason != "exchange-refused" {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestExchangeDefaults(t *testing.T) {
	p := NewPlatformBearers(PlatformBearersOptions{IdpURL: "http://idp/"})
	if p.client == nil || p.client.Timeout != 5*time.Second {
		t.Fatalf("default client timeout: %+v", p.client)
	}
	if p.now == nil || p.idpURL != "http://idp" {
		t.Fatalf("defaults not applied: %+v", p)
	}
	own := &http.Client{}
	p = NewPlatformBearers(PlatformBearersOptions{Client: own, Timeout: time.Second})
	if p.client != own {
		t.Fatal("an explicit client must be used as is")
	}
	p = NewPlatformBearers(PlatformBearersOptions{Timeout: 2 * time.Second})
	if p.client.Timeout != 2*time.Second {
		t.Fatalf("timeout %v", p.client.Timeout)
	}
}

func TestExchangeCachesUntilShortlyBeforeExpiry(t *testing.T) {
	idp := newExchangeFakeIdp(t)
	clock := &exchangeClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	p := newExchangeBearers(idp.srv.URL+"/idp", clock)
	idp.answer(http.StatusOK, `{"access_token":"first","expires_in":120}`)

	if got := p.Exchange(context.Background(), "caller"); got.Token != "first" {
		t.Fatalf("unexpected: %+v", got)
	}
	idp.answer(http.StatusOK, `{"access_token":"second","expires_in":120}`)
	clock.advance(89 * time.Second)
	if got := p.Exchange(context.Background(), "caller"); !got.Admitted || got.Token != "first" {
		t.Fatalf("expected the cached bearer, got %+v", got)
	}
	if n := idp.calls.Load(); n != 1 {
		t.Fatalf("idp called %d times, want 1", n)
	}
	// Another caller bearer is another cache key.
	if got := p.Exchange(context.Background(), "other-caller"); got.Token != "second" {
		t.Fatalf("unexpected: %+v", got)
	}
	// 120 s minus the 30 s margin: at +90 s the cached bearer is spent.
	clock.advance(time.Second)
	if got := p.Exchange(context.Background(), "caller"); got.Token != "second" {
		t.Fatalf("expected a fresh exchange, got %+v", got)
	}
	if n := idp.calls.Load(); n != 3 {
		t.Fatalf("idp called %d times, want 3", n)
	}
}

func TestExchangeShortLivedBearerIsNotCached(t *testing.T) {
	for _, body := range []string{
		`{"access_token":"short","expires_in":30}`,
		`{"access_token":"short"}`,
	} {
		idp := newExchangeFakeIdp(t)
		idp.answer(http.StatusOK, body)
		p := newExchangeBearers(idp.srv.URL+"/idp", &exchangeClock{now: time.Now()})
		for i := 0; i < 2; i++ {
			if got := p.Exchange(context.Background(), "caller"); !got.Admitted || got.Token != "short" {
				t.Fatalf("unexpected: %+v", got)
			}
		}
		if n := idp.calls.Load(); n != 2 {
			t.Fatalf("%s: idp called %d times, want 2", body, n)
		}
	}
}

func TestExchangeCacheIsABoundedLRU(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	p := NewPlatformBearers(PlatformBearersOptions{Now: func() time.Time { return now }})
	until := now.Add(time.Hour)

	p.put("k0", "t0", until)
	for i := 1; i < exchangeCacheMax; i++ {
		p.put(fmt.Sprintf("k%d", i), fmt.Sprintf("t%d", i), until)
	}
	// Touch k0 so k1 is the least recently used.
	if tok, ok := p.get("k0", now); !ok || tok != "t0" {
		t.Fatalf("k0: %q %v", tok, ok)
	}
	// Updating an existing key keeps the count and replaces the token.
	p.put("k2", "t2-new", until)
	if tok, _ := p.get("k2", now); tok != "t2-new" {
		t.Fatalf("k2 not updated: %q", tok)
	}
	if p.order.Len() != exchangeCacheMax {
		t.Fatalf("len %d", p.order.Len())
	}
	p.put("overflow", "tx", until)
	if p.order.Len() != exchangeCacheMax || len(p.items) != exchangeCacheMax {
		t.Fatalf("cache exceeded its bound: %d/%d", p.order.Len(), len(p.items))
	}
	if _, ok := p.get("k1", now); ok {
		t.Fatal("the least recently used entry must be evicted")
	}
	for _, k := range []string{"k0", "k2", "overflow"} {
		if _, ok := p.get(k, now); !ok {
			t.Fatalf("%s evicted", k)
		}
	}
	// An expired entry is dropped on read.
	if _, ok := p.get("k3", until); ok {
		t.Fatal("an entry at its expiry must not be served")
	}
	if _, present := p.items["k3"]; present {
		t.Fatal("an expired entry must be removed")
	}
}

func TestExchangeConcurrentCallersAreSafe(t *testing.T) {
	idp := newExchangeFakeIdp(t)
	p := newExchangeBearers(idp.srv.URL+"/idp", &exchangeClock{now: time.Now()})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if got := p.Exchange(context.Background(), "caller-"+strings.Repeat("x", i%4)); !got.Admitted {
				t.Errorf("unexpected: %+v", got)
			}
		}(i)
	}
	wg.Wait()
}

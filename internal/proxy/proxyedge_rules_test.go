package proxy_test

// Pure-rule tests for the scrubber, the Claude hosts, the secret store, the interception
// registry and the passthrough checks. Ported from the Java ScrubberTest, ClaudeHostsTest
// (theClaudeHostsAreServedOn443Only) and PassthroughRulesTest, plus the Go-only edges.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
)

const edgeScrubSecret = "s3cr3t value/with+chars"

// --- scrubber ------------------------------------------------------------------------------------

func TestEdgeScrubberEveryFormIsReplacedInText(t *testing.T) {
	s := proxy.NewScrubber(edgeScrubSecret)
	// Java's padded base64; the Go scrubber matches the unpadded prefix, so the padding stays.
	b64 := base64.StdEncoding.EncodeToString([]byte(edgeScrubSecret))
	form := url.QueryEscape(edgeScrubSecret)
	text := "raw=" + edgeScrubSecret + " b64=" + b64 + " url=" + form + " pct=" + strings.ReplaceAll(form, "+", "%20")
	got := s.ScrubString(text)
	normalised := strings.NewReplacer("[redacted]==", "[redacted]", "[redacted]=", "[redacted]").Replace(got)
	if normalised != "raw=[redacted] b64=[redacted] url=[redacted] pct=[redacted]" {
		t.Fatalf("scrubbed %q", got)
	}
	urlB64 := base64.RawURLEncoding.EncodeToString([]byte(edgeScrubSecret))
	if got := s.ScrubString("u=" + urlB64); got != "u=[redacted]" {
		t.Fatalf("url-safe base64 form: %q", got)
	}
	if got := s.ScrubString("nothing secret"); got != "nothing secret" {
		t.Fatalf("plain text changed: %q", got)
	}
	if got := s.ScrubString(""); got != "" {
		t.Fatalf("empty text changed: %q", got)
	}
}

func TestEdgeScrubberHeaderValuesAreScrubbedLocationIncluded(t *testing.T) {
	s := proxy.NewScrubber(edgeScrubSecret)
	h := http.Header{}
	h.Add("Location", "https://example.test/cb?key="+url.QueryEscape(edgeScrubSecret))
	h.Add("X-Echo", "Bearer "+edgeScrubSecret)
	h.Add("X-Echo", "second "+edgeScrubSecret)
	h.Add("X-Plain", "nothing here")
	s.ScrubHeaders(h)
	if got := h.Get("Location"); got != "https://example.test/cb?key=[redacted]" {
		t.Fatalf("Location %q", got)
	}
	if got := h.Values("X-Echo"); len(got) != 2 || got[0] != "Bearer [redacted]" || got[1] != "second [redacted]" {
		t.Fatalf("X-Echo %q", got)
	}
	if got := h.Get("X-Plain"); got != "nothing here" {
		t.Fatalf("X-Plain %q", got)
	}
}

func edgeWindowRun(s *proxy.Scrubber, chunks ...[]byte) string {
	w := s.NewWindow()
	var out bytes.Buffer
	for _, c := range chunks {
		out.Write(w.Push(c))
	}
	out.Write(w.Finish())
	return out.String()
}

func TestEdgeScrubberASecretSplitAtEveryPointIsStillCaught(t *testing.T) {
	s := proxy.NewScrubber(edgeScrubSecret)
	body := []byte("before " + edgeScrubSecret + " middle " + edgeScrubSecret + " after")
	want := "before [redacted] middle [redacted] after"
	for cut := 0; cut <= len(body); cut++ {
		for second := cut; second <= len(body); second += 7 {
			if got := edgeWindowRun(s, body[:cut], body[cut:second], body[second:]); got != want {
				t.Fatalf("cut %d/%d: %q", cut, second, got)
			}
		}
	}
}

func TestEdgeScrubberAByteAtATimeIsStillCaught(t *testing.T) {
	s := proxy.NewScrubber(edgeScrubSecret)
	body := strings.Repeat("x", 50) + edgeScrubSecret + strings.Repeat("y", 50)
	// The longest form is the percent-encoded one with %20 for the spaces.
	longest := len(strings.ReplaceAll(url.QueryEscape(edgeScrubSecret), "+", "%20"))
	w := s.NewWindow()
	var out bytes.Buffer
	for i := 0; i < len(body); i++ {
		out.Write(w.Push([]byte{body[i]}))
		redactions := strings.Count(out.String(), "[redacted]")
		consumed := out.Len() + redactions*(len(edgeScrubSecret)-len("[redacted]"))
		if held := i + 1 - consumed; held >= longest {
			t.Fatalf("window holds %d bytes at %d (longest form %d)", held, i, longest)
		}
	}
	out.Write(w.Finish())
	if out.String() != strings.Repeat("x", 50)+"[redacted]"+strings.Repeat("y", 50) {
		t.Fatalf("got %q", out.String())
	}
}

func TestEdgeScrubberTextThatCannotStartAFormIsReleasedAtOnce(t *testing.T) {
	s := proxy.NewScrubber(edgeScrubSecret)
	w := s.NewWindow()
	if got := string(w.Push([]byte("data: one\n\n"))); got != "data: one\n\n" {
		t.Fatalf("first push %q", got)
	}
	// The tail could be the secret's start: held back, released once it turns out not to be.
	if got := string(w.Push([]byte("data: s3c"))); got != "data: " {
		t.Fatalf("second push %q", got)
	}
	if got := string(w.Push([]byte("ond\n\n"))); got != "s3cond\n\n" {
		t.Fatalf("third push %q", got)
	}
	if got := w.Finish(); len(got) != 0 {
		t.Fatalf("nothing should be held, finish gave %q", got)
	}
	if got := w.Push(nil); len(got) != 0 {
		t.Fatalf("empty push %q", got)
	}
	// A held-back prefix that never completes is released verbatim at EOF.
	if got := string(w.Push([]byte("tail s3cr"))); got != "tail " {
		t.Fatalf("held tail push %q", got)
	}
	if got := string(w.Finish()); got != "s3cr" {
		t.Fatalf("finish released %q", got)
	}
}

func TestEdgeScrubberSeveralSecretsAreEachScrubbedStreamedToo(t *testing.T) {
	both := proxy.NewScrubber("sk-ant-oat01-access", "", "sk-ant-ort01-refresh", "sk-ant-oat01-access")
	if got := both.ScrubString("a=sk-ant-oat01-access r=sk-ant-ort01-refresh"); got != "a=[redacted] r=[redacted]" {
		t.Fatalf("got %q", got)
	}
	got := edgeWindowRun(both, []byte("x sk-ant-oat01-acc"), []byte("ess y sk-ant-ort01-re"), []byte("fresh z"))
	if got != "x [redacted] y [redacted] z" {
		t.Fatalf("streamed %q", got)
	}
	// Two secrets of the same length are both caught, whatever order they sort in.
	same := proxy.NewScrubber("bravo-two", "alpha-one")
	if got := same.ScrubString("alpha-one bravo-two"); got != "[redacted] [redacted]" {
		t.Fatalf("same-length secrets: %q", got)
	}
}

func TestEdgeScrubberWithoutSecretsIsNilAndPassesEverything(t *testing.T) {
	if s := proxy.NewScrubber(); s != nil {
		t.Fatal("no secrets must give a nil scrubber")
	}
	var s *proxy.Scrubber = proxy.NewScrubber("", "")
	if s != nil {
		t.Fatal("blank secrets must give a nil scrubber")
	}
	if got := s.ScrubString("raw text"); got != "raw text" {
		t.Fatalf("nil scrubber changed text: %q", got)
	}
	h := http.Header{"X": {"v"}}
	s.ScrubHeaders(h)
	if h.Get("X") != "v" {
		t.Fatal("nil scrubber changed headers")
	}
	w := s.NewWindow()
	if got := string(w.Push([]byte("abc"))); got != "abc" {
		t.Fatalf("nil window push %q", got)
	}
	if got := w.Finish(); got != nil {
		t.Fatalf("nil window finish %q", got)
	}
}

// edgeFlushRecorder counts flushes and can fail writes after a budget.
type edgeFlushRecorder struct {
	bytes.Buffer
	flushes   int
	failAfter int // writes allowed before failing; <0 never fails
	writes    int
}

func (r *edgeFlushRecorder) Write(p []byte) (int, error) {
	if r.failAfter >= 0 && r.writes >= r.failAfter {
		return 0, errors.New("client went away")
	}
	r.writes++
	return r.Buffer.Write(p)
}

func (r *edgeFlushRecorder) Flush() { r.flushes++ }

// edgeChunkReader returns its chunks one Read at a time, then err.
type edgeChunkReader struct {
	chunks [][]byte
	err    error
}

func (r *edgeChunkReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, r.err
	}
	n := copy(p, r.chunks[0])
	r.chunks = r.chunks[1:]
	return n, nil
}

func TestEdgeScrubCopyStreamsFlushesAndReportsErrors(t *testing.T) {
	s := proxy.NewScrubber("topsecret")

	t.Run("scrubbed and flushed per chunk", func(t *testing.T) {
		dst := &edgeFlushRecorder{failAfter: -1}
		src := &edgeChunkReader{chunks: [][]byte{[]byte("data: top"), []byte("secret\n\n"), []byte("bye top")}, err: io.EOF}
		n, err := proxy.ScrubCopy(dst, src, s)
		if err != nil {
			t.Fatal(err)
		}
		if dst.String() != "data: [redacted]\n\nbye top" || n != int64(dst.Len()) {
			t.Fatalf("copied %q (%d)", dst.String(), n)
		}
		if dst.flushes < 3 {
			t.Fatalf("expected a flush per emitted chunk, got %d", dst.flushes)
		}
	})

	t.Run("read error is returned after the held tail", func(t *testing.T) {
		dst := &edgeFlushRecorder{failAfter: -1}
		boom := errors.New("upstream reset")
		_, err := proxy.ScrubCopy(dst, &edgeChunkReader{chunks: [][]byte{[]byte("x top")}, err: boom}, s)
		if !errors.Is(err, boom) || dst.String() != "x top" {
			t.Fatalf("err=%v out=%q", err, dst.String())
		}
	})

	t.Run("write error stops the copy", func(t *testing.T) {
		dst := &edgeFlushRecorder{failAfter: 0}
		_, err := proxy.ScrubCopy(dst, &edgeChunkReader{chunks: [][]byte{[]byte("plain")}, err: io.EOF}, s)
		if err == nil {
			t.Fatal("expected the write error")
		}
	})

	t.Run("write error on the held tail", func(t *testing.T) {
		dst := &edgeFlushRecorder{failAfter: 1}
		_, err := proxy.ScrubCopy(dst, &edgeChunkReader{chunks: [][]byte{[]byte("ok top")}, err: io.EOF}, s)
		if err == nil || dst.String() != "ok " {
			t.Fatalf("err=%v out=%q", err, dst.String())
		}
	})

	t.Run("no scrubber copies verbatim", func(t *testing.T) {
		dst := &edgeFlushRecorder{failAfter: -1}
		n, err := proxy.ScrubCopy(dst, &edgeChunkReader{chunks: [][]byte{[]byte("top"), []byte("secret")}, err: io.EOF}, nil)
		if err != nil || dst.String() != "topsecret" || n != 9 || dst.flushes != 2 {
			t.Fatalf("n=%d err=%v out=%q flushes=%d", n, err, dst.String(), dst.flushes)
		}
		boom := errors.New("reset")
		if _, err := proxy.ScrubCopy(&edgeFlushRecorder{failAfter: -1}, &edgeChunkReader{err: boom}, nil); !errors.Is(err, boom) {
			t.Fatalf("read error lost: %v", err)
		}
		if _, err := proxy.ScrubCopy(&edgeFlushRecorder{failAfter: 0}, &edgeChunkReader{chunks: [][]byte{[]byte("a")}, err: io.EOF}, nil); err == nil {
			t.Fatal("write error lost")
		}
	})
}

// --- Claude hosts ----------------------------------------------------------------------------------

func TestEdgeClaudeHostsAreServedOn443Only(t *testing.T) {
	hosts := proxy.NewClaudeHosts([]string{" API.anthropic.com ", "claude.ai", "", "api.anthropic.com", "platform.claude.com"})
	if got := strings.Join(hosts.Hosts(), ","); got != "api.anthropic.com,claude.ai,platform.claude.com" {
		t.Fatalf("hosts %q", got)
	}
	// Hosts returns a copy.
	hosts.Hosts()[0] = "mutated"
	if hosts.Hosts()[0] != "api.anthropic.com" {
		t.Fatal("Hosts must return a copy")
	}

	agent := identity.NewPrincipal("agent", "developer", "qits")
	cases := []struct {
		name      string
		principal identity.Principal
		host      string
		port      int
		want      bool
	}{
		{"api host", agent, "api.anthropic.com", 443, true},
		{"case-insensitive", agent, "CLAUDE.ai", 443, true},
		{"other port", agent, "api.anthropic.com", 8443, false},
		{"unlisted parent domain", agent, "anthropic.com", 443, false},
		{"application", identity.NewPrincipal("application", "qits-edge", ""), "api.anthropic.com", 443, false},
		{"no project", identity.NewPrincipal("subject", "someone", ""), "api.anthropic.com", 443, false},
	}
	for _, tc := range cases {
		if got := hosts.Serves(tc.principal, tc.host, tc.port); got != tc.want {
			t.Errorf("%s: Serves=%v", tc.name, got)
		}
	}
	var none *proxy.ClaudeHosts
	if none.Hosts() != nil || none.Serves(agent, "api.anthropic.com", 443) {
		t.Fatal("a nil ClaudeHosts serves nothing")
	}
}

func TestEdgeClaudePlaceholderAuthAndRefreshEndpoint(t *testing.T) {
	for auth, want := range map[string]bool{
		"bearer " + claude.Placeholder:           true,
		"  Bearer   " + claude.Placeholder + " ": true,
		"Bearer " + claude.Placeholder + "-not":  false,
		"Basic " + claude.Placeholder:            false,
		"Bearer":                                 false,
		"":                                       false,
	} {
		if got := proxy.IsPlaceholderAuth(auth); got != want {
			t.Errorf("IsPlaceholderAuth(%q)=%v", auth, got)
		}
	}
	if !proxy.IsClaudeRefreshEndpoint(http.MethodPost, "PLATFORM.claude.com", "/v1/oauth/token") {
		t.Error("the refresh endpoint must match case-insensitively on host")
	}
	for _, c := range [][3]string{
		{http.MethodGet, "platform.claude.com", "/v1/oauth/token"},
		{http.MethodPost, "api.anthropic.com", "/v1/oauth/token"},
		{http.MethodPost, "platform.claude.com", "/v1/oauth/token/x"},
	} {
		if proxy.IsClaudeRefreshEndpoint(c[0], c[1], c[2]) {
			t.Errorf("%v must not be the refresh endpoint", c)
		}
	}
}

func TestEdgeClaudePlaceholderRefreshBody(t *testing.T) {
	ph := claude.Placeholder
	cases := []struct {
		name, contentType, body string
		want                    bool
	}{
		{"json", "application/json", `{"grant_type":"refresh_token","refresh_token":"` + ph + `","client_id":"x"}`, true},
		{"json by shape", "", ` {"refresh_token":"` + ph + `"}`, true},
		{"json real token", "application/json", `{"refresh_token":"sk-ant-ort01-own"}`, false},
		{"json non-string", "application/json", `{"refresh_token":42}`, false},
		{"json malformed", "application/json; charset=utf-8", `refresh_token=` + ph, false},
		{"form", "application/x-www-form-urlencoded", "grant_type=refresh_token&refresh_token=" + ph, true},
		{"form encoded key", "application/x-www-form-urlencoded", "refresh%5Ftoken=" + url.QueryEscape(ph), true},
		{"form real token", "application/x-www-form-urlencoded", "refresh_token=sk-ant-ort01-own", false},
		{"form pair without value", "", "refresh_token&grant_type=x", false},
		{"form bad escape", "", "refresh_token=%zz", false},
		{"empty", "application/json", "   ", false},
	}
	for _, tc := range cases {
		if got := proxy.IsPlaceholderRefreshBody(tc.contentType, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}

func TestEdgeSyntheticClaudeRefreshJSON(t *testing.T) {
	var got map[string]any
	if err := json.Unmarshal(proxy.SyntheticClaudeRefreshJSON("user:inference user:profile"), &got); err != nil {
		t.Fatal(err)
	}
	if got["access_token"] != claude.Placeholder || got["refresh_token"] != claude.Placeholder ||
		got["token_type"] != "Bearer" || got["expires_in"] != float64(31536000) || got["scope"] != "user:inference user:profile" {
		t.Fatalf("synthetic token %v", got)
	}
}

// --- secrets ---------------------------------------------------------------------------------------

func TestEdgeSecretsLoadFromEnvAndNeverPrint(t *testing.T) {
	t.Setenv("QITS_EGRESS_SECRET_EDGE_API_KEY", "edge-value-1")
	t.Setenv("QITS_EGRESS_SECRET_EDGE_BLANK", "   ")
	t.Setenv("QITS_EGRESS_SECRET_", "nameless")
	t.Setenv("NOT_QITS_EGRESS_SECRET_EDGE", "ignored")
	// Tuning knobs and AGY OAuth client fallback aliases must never enter SecretStore.
	for _, excluded := range []string{
		"QITS_EGRESS_SECRET_ISSUES_ENABLED",
		"QITS_EGRESS_SECRET_ISSUES_PROJECT",
		"QITS_EGRESS_SECRET_REFUSED_THRESHOLD",
		"QITS_EGRESS_SECRET_ISSUE_CONFIRM",
		"QITS_EGRESS_SECRET_EXPIRY_WARNING",
		"QITS_EGRESS_SECRET_ISSUES_SWEEP",
		"QITS_EGRESS_SECRET_OPEN_ISSUE_PROBE",
		"QITS_EGRESS_SECRET_AGY_CLIENT_ID",
		"QITS_EGRESS_SECRET_AGY_CLIENT_SECRET",
	} {
		t.Setenv(excluded, "must-be-excluded")
	}
	s := proxy.LoadSecretsFromEnv()
	if v, ok := s.Get("EDGE_API_KEY"); !ok || v != "edge-value-1" {
		t.Fatalf("EDGE_API_KEY=%q ok=%v", v, ok)
	}
	for _, name := range []string{
		"EDGE_BLANK", "", "EDGE", "QITS_EGRESS_SECRET_EDGE_API_KEY",
		"ISSUES_ENABLED", "ISSUES_PROJECT", "REFUSED_THRESHOLD", "ISSUE_CONFIRM",
		"EXPIRY_WARNING", "ISSUES_SWEEP", "OPEN_ISSUE_PROBE",
		"AGY_CLIENT_ID", "AGY_CLIENT_SECRET",
	} {
		if _, ok := s.Get(name); ok {
			t.Errorf("%q must not be loaded", name)
		}
	}
	if str := s.String(); strings.Contains(str, "edge-value-1") || str != "SecretStore[redacted]" {
		t.Fatalf("String leaked: %q", str)
	}

	explicit := proxy.NewSecretStore(map[string]string{"A": "a", "B": " ", "": "x"})
	if v, ok := explicit.Get("A"); !ok || v != "a" {
		t.Fatal("explicit secret lost")
	}
	if _, ok := explicit.Get("B"); ok {
		t.Fatal("blank explicit secret kept")
	}
	var none *proxy.SecretStore
	if _, ok := none.Get("A"); ok {
		t.Fatal("a nil store holds nothing")
	}
}

// --- interception ----------------------------------------------------------------------------------

func TestEdgeInterceptionRegistryReleasesOnlyItsOwnTunnel(t *testing.T) {
	reg := proxy.NewInterception()
	first := &proxy.Tunnel{Forwarded: true}
	second := &proxy.Tunnel{}
	if reg.Lookup(40000) != nil {
		t.Fatal("empty registry found a tunnel")
	}
	reg.Register(40000, first)
	if reg.Lookup(40000) != first {
		t.Fatal("registered tunnel not found")
	}
	// The port is reused by a newer tunnel: releasing the old one must not drop the new one.
	reg.Register(40000, second)
	reg.Release(40000, first)
	if reg.Lookup(40000) != second {
		t.Fatal("a stale release dropped the newer tunnel")
	}
	reg.Release(40000, second)
	if reg.Lookup(40000) != nil {
		t.Fatal("released tunnel still found")
	}
	reg.Release(40001, second) // releasing an unknown port is a no-op
}

func TestEdgeInterceptedHostMatchesTheTunnel(t *testing.T) {
	cases := []struct {
		host, sni string
		port      int
		want      bool
	}{
		{"", "api.example.org", 443, true},
		{"  ", "api.example.org", 443, true},
		{"api.example.org", "api.example.org", 443, true},
		{"API.Example.org", "api.example.org", 8443, true},
		{"api.example.org:443", "api.example.org", 443, true},
		{"api.example.org:8443", "api.example.org", 443, false},
		{"api.example.org:x", "api.example.org", 443, false},
		{"evil.example.com", "api.example.org", 443, false},
		{"[::1]", "::1", 443, true},
		{"[::1]:443", "::1", 443, true},
		{"[::1]:444", "::1", 443, false},
		{"[::1]443", "::1", 443, false},
		{"[::1", "::1", 443, false},
		{"[::2]", "::1", 443, false},
	}
	for _, tc := range cases {
		if got := proxy.HostMatches(tc.host, tc.sni, tc.port); got != tc.want {
			t.Errorf("HostMatches(%q, %q, %d)=%v", tc.host, tc.sni, tc.port, got)
		}
	}
}

// --- passthrough -----------------------------------------------------------------------------------

func TestEdgePassthroughEveryNonPublicRangeIsRefused(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "127.1.2.3", "0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255",
		"172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"100.127.255.255", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1", "::ffff:10.0.0.1",
		"::ffff:127.0.0.1", "64:ff9b::a00:1", "::10.0.0.1", "fec0::1", "feb0::1",
		// NAT64 and IPv4-compatible forms embed the IPv4 ranges, which are judged as IPv4.
		"64:ff9b::ac10:1", "64:ff9b::c0a8:101", "64:ff9b::a9fe:a9fe", "64:ff9b::6440:1", "64:ff9b::e000:1", "::172.16.0.1",
	} {
		if proxy.IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s must not be public", s)
		}
	}
	if proxy.IsPublicIP(netip.Addr{}) {
		t.Error("the zero address must not be public")
	}
}

func TestEdgePassthroughPublicAddressesPass(t *testing.T) {
	for _, s := range []string{
		"1.1.1.1", "8.8.8.8", "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1",
		"192.169.0.1", "203.0.113.7", "2606:4700::1111", "64:ff9b::808:808", "::ffff:8.8.8.8", "::8.8.8.8",
	} {
		if !proxy.IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s must be public", s)
		}
	}
}

// edgeNet is a scripted PassthroughNetwork that records every lookup.
type edgeNet struct {
	names   map[string][]netip.Addr
	lookups []string
}

func (n *edgeNet) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	n.lookups = append(n.lookups, host)
	if a, ok := n.names[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: host}
}

func (n *edgeNet) Dial(context.Context, netip.Addr, int) (net.Conn, error) {
	return nil, errors.New("not dialled in this test")
}

func TestEdgePassthroughNamesAreJudgedBeforeAnyLookup(t *testing.T) {
	network := &edgeNet{names: map[string][]netip.Addr{
		"api.github.com":     {netip.MustParseAddr("140.82.112.6")},
		"wohlben.eu":         {netip.MustParseAddr("203.0.113.9")},
		"notqits.wohlben.eu": {netip.MustParseAddr("203.0.113.10")},
		"empty.example":      {},
	}}
	pt := proxy.NewPassthrough(true, []int{443}, []int{80}, " QITS.wohlben.eu. ", network)
	ctx := context.Background()
	cases := []struct {
		host    string
		port    int
		connect bool
		status  int
		reason  string
	}{
		{"qits.wohlben.eu", 443, true, 403, "platform-host"},
		{"idp.qits.wohlben.eu", 443, true, 403, "platform-host"},
		{"a.b.qits.wohlben.eu.", 443, true, 403, "platform-host"},
		{"IDP.QITS.WOHLBEN.EU", 80, false, 403, "platform-host"},
		{"dev-qits-idp", 443, true, 403, "single-label"},
		{"localhost.", 443, true, 403, "single-label"},
		{"10.0.0.1", 443, true, 403, "private-address"},
		{"::1", 443, true, 403, "private-address"},
		{"api.github.com", 80, true, 403, "port"},
		{"api.github.com", 443, false, 403, "port"},
		{"empty.example", 443, true, 502, "unresolved"},
	}
	for _, tc := range cases {
		c := pt.Check(ctx, tc.host, tc.port, tc.connect)
		if c.Admitted || c.Status != tc.status || c.Reason != tc.reason {
			t.Errorf("%s:%d connect=%v: %+v", tc.host, tc.port, tc.connect, c)
		}
	}
	if len(network.lookups) != 1 || network.lookups[0] != "empty.example" {
		t.Fatalf("refused names must never be looked up, lookups=%v", network.lookups)
	}

	for host, want := range map[string]string{"wohlben.eu": "203.0.113.9", "notqits.wohlben.eu": "203.0.113.10", "API.GitHub.com.": "140.82.112.6", "8.8.8.8": "8.8.8.8"} {
		c := pt.Check(ctx, host, 443, true)
		if !c.Admitted || c.Addr.String() != want || c.Port != 443 {
			t.Errorf("%s: %+v", host, c)
		}
	}
	if c := pt.Check(ctx, "api.github.com", 80, false); !c.Admitted {
		t.Errorf("plain HTTP on 80: %+v", c)
	}
}

func TestEdgePassthroughPublicIngressPort(t *testing.T) {
	public := []netip.Addr{netip.MustParseAddr("203.0.113.20")}
	network := &edgeNet{names: map[string][]netip.Addr{
		"nodes.public.wohlben.eu":   public,
		"private.public.wohlben.eu": {netip.MustParseAddr("203.0.113.21"), netip.MustParseAddr("10.0.0.1")},
	}}
	pt := proxy.NewPassthrough(true, []int{443}, []int{80}, "qits.wohlben.eu", network).
		WithPublicIngress(" Public.Wohlben.eu. ", []int{8443})
	ctx := context.Background()

	for _, c := range []struct {
		host string
		port int
	}{
		{"nodes.public.wohlben.eu", 8443},
		{"NODES.Public.Wohlben.EU", 8443},
		{"nodes.public.wohlben.eu.", 8443},
		{"nodes.public.wohlben.eu", 443},
	} {
		got := pt.Check(ctx, c.host, c.port, true)
		if !got.Admitted || got.Addr != public[0] || got.Port != c.port {
			t.Errorf("%s:%d: %+v", c.host, c.port, got)
		}
	}

	network.lookups = nil
	for _, c := range []struct {
		host    string
		port    int
		connect bool
	}{
		{"api.github.com", 8443, true},
		{"evilpublic.wohlben.eu", 8443, true},
		{"public.wohlben.eu", 8443, true},
		{".public.wohlben.eu", 8443, true},
		{"a.b.public.wohlben.eu", 8443, true},
		{"8.8.8.8", 8443, true},
		{"nodes.public.wohlben.eu", 9443, true},
		{"nodes.public.wohlben.eu", 8443, false},
	} {
		got := pt.Check(ctx, c.host, c.port, c.connect)
		if got.Admitted || got.Status != 403 || got.Reason != "port" {
			t.Errorf("%s:%d connect=%v: %+v", c.host, c.port, c.connect, got)
		}
	}
	if len(network.lookups) != 0 {
		t.Errorf("a refused port must not be looked up: %v", network.lookups)
	}

	got := pt.Check(ctx, "private.public.wohlben.eu", 8443, true)
	if got.Admitted || got.Status != 403 || got.Reason != "private-address" {
		t.Errorf("a private address behind a public name: %+v", got)
	}

	off := pt.WithPublicIngress("", []int{8443})
	if got := off.Check(ctx, "nodes.public.wohlben.eu", 8443, true); got.Admitted || got.Reason != "port" {
		t.Errorf("an empty domain switches the rule off: %+v", got)
	}
}

func TestEdgePassthroughAppliesToProjectsOnly(t *testing.T) {
	pt := proxy.NewPassthrough(true, nil, nil, "", nil)
	if _, ok := pt.Network.(proxy.DefaultPassthroughNetwork); !ok {
		t.Fatalf("a nil network must default, got %T", pt.Network)
	}
	if !pt.Applies(identity.NewPrincipal("agent", "developer", "qits")) {
		t.Error("an agent of a project gets the passthrough")
	}
	if !pt.Applies(identity.NewPrincipal("project", "qits", "qits")) {
		t.Error("a project gets the passthrough")
	}
	if pt.Applies(identity.NewPrincipal("application", "qits-edge", "qits")) {
		t.Error("an application never gets the passthrough")
	}
	if pt.Applies(identity.NewPrincipal("agent", "developer", "")) {
		t.Error("no project, no passthrough")
	}
	disabled := proxy.NewPassthrough(false, []int{443}, nil, "", nil)
	if disabled.Applies(identity.NewPrincipal("agent", "developer", "qits")) {
		t.Error("a disabled passthrough applies to nobody")
	}
	var none *proxy.Passthrough
	if none.Applies(identity.NewPrincipal("agent", "developer", "qits")) {
		t.Error("a nil passthrough applies to nobody")
	}
}

func TestEdgeDefaultPassthroughNetworkResolvesAndDials(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	tcp := srv.Listener.Addr().(*net.TCPAddr)
	ctx := context.Background()

	var network proxy.DefaultPassthroughNetwork
	addrs, err := network.Resolve(ctx, "127.0.0.1")
	if err != nil || len(addrs) != 1 || addrs[0].Unmap() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("resolve literal: %v %v", addrs, err)
	}
	if _, err := network.Resolve(ctx, "no-such-host.invalid"); err == nil {
		t.Fatal("an .invalid name must not resolve")
	}
	c, err := network.Dial(ctx, netip.MustParseAddr("127.0.0.1"), tcp.Port)
	if err != nil {
		t.Fatalf("default dialer: %v", err)
	}
	_ = c.Close()
	custom := proxy.DefaultPassthroughNetwork{Dialer: &net.Dialer{}}
	c, err = custom.Dial(ctx, netip.MustParseAddr("127.0.0.1"), tcp.Port)
	if err != nil {
		t.Fatalf("custom dialer: %v", err)
	}
	_ = c.Close()
}

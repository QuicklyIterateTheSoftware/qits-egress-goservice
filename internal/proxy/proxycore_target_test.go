package proxy_test

import (
	"bytes"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
)

// coreAbsoluteRoutes mirrors AbsoluteTargetTest.ROUTES: three external routes and one platform route
// held by application:qits-edge.
func coreAbsoluteRoutes(t *testing.T) map[string]*grants.CompiledRoute {
	t.Helper()
	idx := grants.NewIndex(grants.Options{PlatformOrigin: "https://{label}.qits.wohlben.eu", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	route := func(name, target string) grants.Route {
		r := grants.Route{Principal: strPtr("application:qits-edge"), Name: name, Target: target, Methods: []string{"GET"}}
		if name != "self-check" {
			r.Secret = strPtr("KEY")
			r.Inject = strPtr("bearer")
		}
		return r
	}
	idx.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{
		route("hetzner", "https://api.hetzner.cloud/v1"),
		route("hetzner-dns", "https://api.hetzner.cloud/v1/dns"),
		route("other", "https://api.example:8443"),
		route("self-check", "platform:projects"),
	}})
	return idx.Current().Routes(identity.NewPrincipal("application", "qits-edge", ""))
}

func coreMatched(t *testing.T, routes map[string]*grants.CompiledRoute, uri string) string {
	t.Helper()
	target, ok := proxy.ParseAbsolute(uri)
	if !ok {
		t.Fatalf("%s did not parse", uri)
	}
	if r := target.Match(routes); r != nil {
		return r.Name
	}
	return ""
}

// AbsoluteTargetTest.theLongestBasePathOfTheSameOriginWins / plainHttpOnTheDefaultPortReachesAnHttpsRoute /
// aPlatformRouteMatchesItsPlatformOrigin.
func TestCoreAbsoluteTargetMatch(t *testing.T) {
	routes := coreAbsoluteRoutes(t)
	cases := []struct{ uri, want string }{
		{"https://api.hetzner.cloud/v1/zones", "hetzner"},
		{"https://API.Hetzner.cloud:443/v1", "hetzner"},
		{"https://api.hetzner.cloud/v1/dns/records?x=1", "hetzner-dns"},
		{"https://api.hetzner.cloud/v2/zones", ""},      // outside every base path
		{"https://api.hetzner.cloud/v1x", ""},           // a prefix is a whole segment
		{"https://api.hetzner.cloud:8443/v1/zones", ""}, // another port
		{"https://evil.example/v1/zones", ""},
		{"http://api.hetzner.cloud/v1/zones", "hetzner"}, // http:80 stands for https:443
		{"http://api.hetzner.cloud:8080/v1/zones", ""},
		{"http://api.example:8443/x", ""}, // only 80 stands for 443
		{"https://api.example:8443/anything", "other"},
		{"https://projects.qits.wohlben.eu/projects/api/projects", "self-check"},
		{"https://ci.qits.wohlben.eu/ci/api/runs", ""},
	}
	for _, c := range cases {
		if got := coreMatched(t, routes, c.uri); got != c.want {
			t.Errorf("match(%s) = %q, want %q", c.uri, got, c.want)
		}
	}

	// Equal base paths: the lexically first name wins, deterministically. A route whose target is
	// broken or that has no host never matches.
	idx := grants.NewIndex(grants.Options{PlatformOrigin: "https://{label}.qits.wohlben.eu", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	mk := func(name, target string) grants.Route {
		return grants.Route{Principal: strPtr("application:qits-edge"), Name: name, Target: target,
			Secret: strPtr("KEY"), Inject: strPtr("bearer"), Methods: []string{"GET"}}
	}
	idx.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{
		mk("zeta", "https://tie.example/p"),
		mk("alpha", "https://tie.example/p"),
		mk("broken", "ftp://tie.example/p"),
		mk("nolabel", "platform:Bad_Label"),
	}})
	tied := idx.Current().Routes(identity.NewPrincipal("application", "qits-edge", ""))
	for i := 0; i < 5; i++ {
		if got := coreMatched(t, tied, "https://tie.example/p/x"); got != "alpha" {
			t.Fatalf("tie-break picked %q, want alpha", got)
		}
	}
}

// AbsoluteTargetTest.theTargetIsParsedWithItsDefaults, extended to every refusal ParseAbsolute knows.
func TestCoreParseAbsolute(t *testing.T) {
	got, ok := proxy.ParseAbsolute("http://Example.test?q=1")
	if !ok {
		t.Fatal("expected a parse")
	}
	want := proxy.AbsoluteTarget{Scheme: "http", Host: "example.test", Port: 80, Path: "/", Query: "q=1"}
	if *got != want {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
	if got.Origin() != "http://example.test" {
		t.Fatalf("origin %q", got.Origin())
	}

	https, ok := proxy.ParseAbsolute("HTTPS://[::1]:8443/a%2Fb?x")
	if !ok || https.Scheme != "https" || https.Host != "::1" || https.Port != 8443 || https.Path != "/a%2Fb" {
		t.Fatalf("unexpected ipv6 parse %+v", https)
	}
	if https.Origin() != "https://[::1]:8443" {
		t.Fatalf("ipv6 origin %q", https.Origin())
	}
	if d, _ := proxy.ParseAbsolute("https://a.example/"); d.Port != 443 || d.Origin() != "https://a.example" {
		t.Fatalf("https default port: %+v %s", d, d.Origin())
	}
	if d, _ := proxy.ParseAbsolute("http://a.example:8080/"); d.Origin() != "http://a.example:8080" {
		t.Fatalf("non-default http origin %s", d.Origin())
	}

	for _, bad := range []string{
		"http://user:pw@example.test/",
		"ftp://example.test/",
		"http://%zz/",
		"http:///nohost",
		"http://example.test/#frag",
		"http://example.test/#",
		"http://example.test:0/",
		"http://example.test:70000/",
	} {
		if _, ok := proxy.ParseAbsolute(bad); ok {
			t.Errorf("ParseAbsolute(%q) should refuse", bad)
		}
	}

	for raw, want := range map[string]bool{
		"HTTPS://example.test/": true,
		"http://":               true,
		"http:/":                false,
		"/hetzner/v1":           false,
		"ftp://example.test/":   false,
	} {
		if proxy.IsAbsoluteURI(raw) != want {
			t.Errorf("IsAbsoluteURI(%q) != %v", raw, want)
		}
	}
}

func TestCoreDetectForm(t *testing.T) {
	connect := &http.Request{Method: http.MethodConnect, RequestURI: "a:443", URL: &url.URL{}}
	absolute := &http.Request{Method: http.MethodGet, RequestURI: "http://a.example/x", URL: &url.URL{}}
	built := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: "a.example", Path: "/"}}
	gateway := &http.Request{Method: http.MethodGet, RequestURI: "/route/x", URL: &url.URL{Path: "/route/x"}}
	noURL := &http.Request{Method: http.MethodGet, RequestURI: "/route/x"}
	for name, c := range map[string]struct {
		r    *http.Request
		want proxy.Form
	}{
		"connect": {connect, proxy.FormConnect}, "absolute": {absolute, proxy.FormAbsolute},
		"built": {built, proxy.FormAbsolute}, "gateway": {gateway, proxy.FormGateway}, "no-url": {noURL, proxy.FormGateway},
	} {
		if got := proxy.DetectForm(c.r); got != c.want {
			t.Errorf("%s: form %v, want %v", name, got, c.want)
		}
	}
}

// GatewayFormTest.theFirstSegmentIsTheRoute / dotSegmentsAreUnsafe.
func TestCoreGatewayParseAndSafePath(t *testing.T) {
	type gw struct {
		route, rest string
		ok          bool
	}
	for path, want := range map[string]gw{
		"/hetzner/v1/zones": {"hetzner", "/v1/zones", true},
		"/hetzner":          {"hetzner", "", true},
		"/hetzner/":         {"hetzner", "/", true},
		"/":                 {"", "", false},
		"/Hetzner/x":        {"", "", false},
		"/%2e%2e/x":         {"", "", false},
		"relative":          {"", "", false},
	} {
		r, rest, ok := proxy.ParseGateway(path)
		if (gw{r, rest, ok}) != want {
			t.Errorf("ParseGateway(%q) = %q %q %v, want %+v", path, r, rest, ok, want)
		}
	}
	for rest, want := range map[string]bool{
		"/v1/zones":     true,
		"":              true,
		"/a..b/":        true,
		"/v1/../admin":  false,
		"/v1/./x":       false,
		"/v1/%2E%2e/x":  false,
		"/v1/%2e/x":     false,
		"/v1/..":        false,
		"/v1/%2e%2ex/y": true,
	} {
		if proxy.SafePath(rest) != want {
			t.Errorf("SafePath(%q) != %v", rest, want)
		}
	}
}

// AbsoluteTargetTest.aConnectAuthorityDefaultsTo443 / aTunnelReachesOnlyItsRoutesHostAndPortAndNeverAPlatformRoute.
func TestCoreConnectAuthority(t *testing.T) {
	type auth struct {
		host string
		port int
	}
	good := map[string]auth{
		"API.example":       {"api.example", 443},
		"api.example:8443":  {"api.example", 8443},
		"[::1]:443":         {"::1", 443},
		"[::1]":             {"::1", 443},
		" [FE80::1]:8443 ":  {"fe80::1", 8443},
		"api.example:65535": {"api.example", 65535},
	}
	for raw, want := range good {
		a, ok := proxy.ParseConnectAuthority(raw)
		if !ok || a.Host != want.host || a.Port != want.port {
			t.Errorf("ParseConnectAuthority(%q) = %+v %v, want %+v", raw, a, ok, want)
		}
	}
	for _, bad := range []string{
		"api.example:0", "http://api.example/", "", "user@api.example:443", "api.example:x",
		"api.example:65536", "[::1", "[::1]x", "[::1]:", "[::1]:0", "[]:443", ":443",
	} {
		if a, ok := proxy.ParseConnectAuthority(bad); ok {
			t.Errorf("ParseConnectAuthority(%q) should refuse, got %+v", bad, a)
		}
	}
	if s := (&proxy.ConnectAuthority{Host: "::1", Port: 443}).String(); s != "[::1]:443" {
		t.Errorf("ipv6 authority string %q", s)
	}
	if s := (&proxy.ConnectAuthority{Host: "a.example", Port: 8443}).String(); s != "a.example:8443" {
		t.Errorf("authority string %q", s)
	}

	routes := coreAbsoluteRoutes(t)
	reachesAny := func(raw string) bool {
		a, _ := proxy.ParseConnectAuthority(raw)
		for _, r := range routes {
			if a.Reaches(r) {
				return true
			}
		}
		return false
	}
	if !reachesAny("api.hetzner.cloud:443") {
		t.Error("the hetzner tunnel must reach its route")
	}
	if reachesAny("projects.qits.wohlben.eu:443") {
		t.Error("a tunnel never reaches a platform route")
	}
	if reachesAny("api.hetzner.cloud:8443") {
		t.Error("another port reaches nothing")
	}
	if (&proxy.ConnectAuthority{Host: "a", Port: 443}).Reaches(nil) {
		t.Error("nil route reached")
	}
}

// AbsoluteTargetTest.theProxyCredentialIsTheBasicPasswordOrTheBearer.
func TestCoreProxyCredentialAndRawBearer(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for header, want := range map[string]string{
		"Basic " + b64("anyone:the-token"): "Bearer the-token",
		"Bearer the-token":                 "Bearer the-token",
		"  bearer   spaced  ":              "Bearer spaced",
		"":                                 "",
		"Bearer   ":                        "",
		"Basic not-base64!":                "",
		"Basic " + b64("only-a-user"):      "",
		"Basic " + b64("user:  "):          "",
		"Digest x":                         "",
	} {
		if got := proxy.ProxyCredentialBearer(header); got != want {
			t.Errorf("ProxyCredentialBearer(%q) = %q, want %q", header, got, want)
		}
	}
	for cred, want := range map[string]string{
		"Bearer abc":   "abc",
		" bearer  x  ": "x",
		"Basic abc":    "",
		"Bearer":       "",
		"":             "",
	} {
		if got := proxy.RawBearer(cred); got != want {
			t.Errorf("RawBearer(%q) = %q, want %q", cred, got, want)
		}
	}
}

// GatewayFormTest.theCallersCredentialsAndPlatformHeadersAreStripped, plus the hop-by-hop and Claude strips.
func TestCoreHeaderStrips(t *testing.T) {
	h := http.Header{}
	h.Add("Authorization", "Bearer caller")
	h.Add("proxy-authorization", "Basic x")
	h.Add("Cookie", "a=b")
	h.Add("X-Qits-Caller", "qits-edge")
	h.Add("x-qits-project", "qits")
	h.Add("Host", "dev-qits-egress:8081")
	h.Add("Accept", "application/json")
	h["x-qits-raw"] = []string{"non-canonical"}
	proxy.StripCallerCredentials(h)
	if len(h) != 1 || h.Get("Accept") != "application/json" {
		t.Fatalf("expected only Accept to survive, got %v", h)
	}

	hop := http.Header{}
	hop.Add("Connection", "X-Custom, , keep-alive")
	hop.Add("Connection", "X-Other")
	hop.Set("X-Custom", "1")
	hop.Set("X-Other", "1")
	hop.Set("Keep-Alive", "timeout=5")
	hop.Set("Proxy-Connection", "keep-alive")
	hop.Set("Transfer-Encoding", "chunked")
	hop.Set("Upgrade", "websocket")
	hop.Set("TE", "trailers")
	hop.Set("Trailer", "X")
	hop.Set("X-Kept", "yes")
	proxy.StripHopByHop(hop)
	if len(hop) != 1 || hop.Get("X-Kept") != "yes" {
		t.Fatalf("hop-by-hop strip left %v", hop)
	}

	cl := http.Header{}
	cl.Set("Authorization", "Bearer real-user-token")
	cl.Set("Cookie", "s=1")
	cl.Set("Proxy-Authorization", "Bearer x")
	cl.Set("Host", "h")
	cl.Set("X-Qits-Agent", "a")
	proxy.StripClaudeInbound(cl)
	if len(cl) != 2 || cl.Get("Authorization") != "Bearer real-user-token" || cl.Get("Cookie") != "s=1" {
		t.Fatalf("claude strip: %v", cl)
	}
}

// EgressStreamingTest.theStreamRuleIsGetOrHeadAskingForEvents, plus the websocket and replay rules.
func TestCoreRequestClassification(t *testing.T) {
	req := func(method string, hdr ...string) *http.Request {
		r := &http.Request{Method: method, Header: http.Header{}}
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Add(hdr[i], hdr[i+1])
		}
		return r
	}
	ws := req(http.MethodGet, "Upgrade", " WebSocket ", "Connection", "keep-alive", "Connection", "Upgrade")
	cases := []struct {
		name              string
		r                 *http.Request
		ws, stream, reply bool
	}{
		{"sse-get", req(http.MethodGet, "Accept", "text/event-stream"), false, true, true},
		{"sse-head", req(http.MethodHead, "Accept", "application/json, Text/Event-Stream"), false, true, true},
		{"post-events", req(http.MethodPost, "Accept", "application/json, text/event-stream"), false, false, false},
		{"plain-get", req(http.MethodGet, "Accept", "application/json"), false, false, true},
		{"websocket", ws, true, true, true},
		{"post-upgrade", req(http.MethodPost, "Upgrade", "websocket", "Connection", "upgrade"), false, false, false},
		{"upgrade-no-connection", req(http.MethodGet, "Upgrade", "websocket", "Connection", "keep-alive"), false, false, true},
		{"other-upgrade", req(http.MethodGet, "Upgrade", "h2c", "Connection", "upgrade"), false, false, true},
		{"get-with-length", req(http.MethodGet, "Content-Length", "5"), false, false, false},
		{"get-zero-length", req(http.MethodGet, "Content-Length", "0"), false, false, true},
		{"get-te-header", req(http.MethodGet, "Transfer-Encoding", "chunked"), false, false, false},
	}
	chunked := req(http.MethodGet)
	chunked.TransferEncoding = []string{"chunked"}
	cases = append(cases, struct {
		name              string
		r                 *http.Request
		ws, stream, reply bool
	}{"get-chunked", chunked, false, false, false})
	for _, c := range cases {
		if got := proxy.IsWebSocketUpgrade(c.r); got != c.ws {
			t.Errorf("%s: IsWebSocketUpgrade=%v", c.name, got)
		}
		if got := proxy.IsStreamRequest(c.r); got != c.stream {
			t.Errorf("%s: IsStreamRequest=%v", c.name, got)
		}
		if got := proxy.IsReplayable(c.r); got != c.reply {
			t.Errorf("%s: IsReplayable=%v", c.name, got)
		}
	}
}

func TestCoreForwardedCallers(t *testing.T) {
	fc := proxy.NewForwardedCallers()
	f := &proxy.Forward{Verdict: identity.Admit(identity.NewPrincipal("agent", "a1", "p1")), Bearer: "b"}
	fc.Register(40000, f)
	if fc.Of("127.0.0.1:40000") != f || fc.Of("[::1]:40000") != f || fc.Of("[::ffff:127.0.0.1]:40000") != f {
		t.Fatal("a loopback caller on the registered port is the forward")
	}
	for _, addr := range []string{"nonsense", "10.0.0.1:40000", "example.test:40000", "127.0.0.1:abc", "127.0.0.1:40001"} {
		if fc.Of(addr) != nil {
			t.Errorf("Of(%q) must be nil", addr)
		}
	}
	other := &proxy.Forward{}
	fc.Release(40000, other)
	if fc.Of("127.0.0.1:40000") != f {
		t.Fatal("releasing another forward must keep the registration")
	}
	fc.Release(40000, f)
	if fc.Of("127.0.0.1:40000") != nil {
		t.Fatal("released forward still found")
	}
}

func TestCoreInFlightSettlesOnce(t *testing.T) {
	var f proxy.InFlight
	var statuses []int
	ex := f.Open(func(s int) { statuses = append(statuses, s) })
	silent := f.Open(nil)
	if f.Count() != 2 {
		t.Fatalf("count %d", f.Count())
	}
	ex.Settle(200)
	ex.Settle(500)
	silent.Settle(204)
	if f.Count() != 0 || len(statuses) != 1 || statuses[0] != 200 {
		t.Fatalf("count=%d statuses=%v", f.Count(), statuses)
	}
	var none *proxy.Exchange
	none.Settle(200) // a nil exchange is a no-op
	if rem := f.Drain(0); rem != 0 || !f.Closed() {
		t.Fatalf("drain rem=%d closed=%v", rem, f.Closed())
	}

	var held proxy.InFlight
	held.Open(nil)
	if rem := held.Drain(0); rem != 1 {
		t.Fatalf("an exchange still open must be reported, got %d", rem)
	}
}

// GatewayFormTest.anAuditValueCannotForgeAKeyOrALine, plus every optional audit field.
func TestCoreAuditLine(t *testing.T) {
	if proxy.CleanAudit("") != "-" ||
		proxy.CleanAudit("/a b reason=ALLOW\nx") != "/a_b_reason_ALLOW_x" ||
		proxy.CleanAudit("application:qits-edge") != "application:qits-edge" {
		t.Fatal("CleanAudit alphabet")
	}
	if got := proxy.CleanAudit(strings.Repeat("a", 600)); len(got) != 512 {
		t.Fatalf("CleanAudit must cap at 512, got %d", len(got))
	}
	if got := proxy.CleanAudit("._~:/@%+,!$&'()*;-\"<>"); got != "._~:/@%+,!$&'()*;-___" {
		t.Fatalf("safe set %q", got)
	}

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	deny := proxy.NewAuditLine(log, "GET", "/x").Principal("project:p1").Passthrough().Deny("passthrough-port").Write(403)
	if !strings.HasPrefix(deny, "egress decision=DENY principal=project:p1 route=- method=GET target=- path=/x status=403 durationMs=") ||
		!strings.HasSuffix(deny, " reason=passthrough-port") {
		t.Fatalf("deny line %q", deny)
	}

	unreachable := proxy.NewAuditLine(log, "GET", "/y").Allow().Write(502)
	if !strings.HasSuffix(unreachable, " reason=upstream-unreachable") {
		t.Fatalf("an allowed call nobody answered is upstream-unreachable: %q", unreachable)
	}

	a := proxy.NewAuditLine(log, "POST", "/z").Allow().UpstreamAnswered().Reason("websocket").Intercepted().
		Passthrough().Auth(&proxy.AuthAudit{How: "bearer"}).Upstream("java-egress")
	if a.GetAuth().How != "bearer" {
		t.Fatal("GetAuth")
	}
	line := a.Write(101)
	if !strings.HasSuffix(line, " reason=websocket tls=intercepted passthrough=true auth=bearer upstream=java-egress") {
		t.Fatalf("optional fields %q", line)
	}
	if strings.Contains(line, "leafSerial") || strings.Contains(line, "clientSerial") {
		t.Fatalf("absent serials leaked into %q", line)
	}
	if !strings.Contains(buf.String(), "egress decision=ALLOW") {
		t.Fatalf("the line was not logged: %s", buf.String())
	}

	prev := slog.Default()
	var dflt bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&dflt, nil)))
	defer slog.SetDefault(prev)
	if l := proxy.NewAuditLine(nil, "GET", "/d").Write(200); !strings.Contains(dflt.String(), "path=/d") || l == "" {
		t.Fatalf("a nil logger falls back to slog.Default: %q", dflt.String())
	}
}

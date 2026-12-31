package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-egress-goservice/internal/tlsleaf"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

// coreAuditSink is a slog.Handler that hands every audit line to the test, in order.
type coreAuditSink struct {
	lines chan string
}

func (s *coreAuditSink) Enabled(context.Context, slog.Level) bool { return true }
func (s *coreAuditSink) Handle(_ context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "egress decision=") {
		s.lines <- r.Message
	}
	return nil
}
func (s *coreAuditSink) WithAttrs([]slog.Attr) slog.Handler { return s }
func (s *coreAuditSink) WithGroup(string) slog.Handler      { return s }

// coreRigOptions shapes the proxy one test needs; the zero value is a proxy with grants, leaves,
// platform bearers and no passthrough, Claude hosts or 8082.
type coreRigOptions struct {
	secrets           map[string]string
	platformOrigin    string
	noGrants          bool
	noLeaves          bool
	leafIssuer        tlsleaf.Issuer
	noPlatformBearers bool
	exchangeIdpURL    string
	claudeHosts       []string
	claudeCreds       *claude.Credentials
	claudeDialer      proxy.ClaudeDialer
	passthrough       *proxy.Passthrough
	upstreamTLS       *tls.Config
	workload          proxy.WorkloadCertProvider
	tlsProxyAddr      string
	tlsCheck          time.Duration
}

// coreRig is the egress proxy wired like testkit.Start, minus Postgres and the management API,
// with its audit lines captured.
type coreRig struct {
	p        *proxy.EgressProxy
	idp      *testkit.Idp
	ca       *testkit.TestCA
	grants   *grants.Index
	leaves   *tlsleaf.Manager
	forwards *proxy.ForwardedCallers
	sink     *coreAuditSink
	cancel   context.CancelFunc
}

func coreStart(t *testing.T, o coreRigOptions) *coreRig {
	t.Helper()
	idp := testkit.NewIdp(t)
	ca := testkit.NewTestCA(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	sink := &coreAuditSink{lines: make(chan string, 256)}

	origin := o.platformOrigin
	if origin == "" {
		origin = "https://{label}.qits.example.test"
	}
	var idx *grants.Index
	if !o.noGrants {
		idx = grants.NewIndex(grants.Options{PlatformOrigin: origin, AllowPlainHTTP: true, Log: quiet})
	}
	var leaves *tlsleaf.Manager
	if !o.noLeaves {
		var issuer tlsleaf.Issuer = ca
		if o.leafIssuer != nil {
			issuer = o.leafIssuer
		}
		leaves = tlsleaf.NewManager(tlsleaf.ManagerOptions{Issuer: issuer, InlineTimeout: 5 * time.Second, Log: quiet})
	}
	normalizer := &auth.Normalizer{
		Validator: &auth.Validator{IdpURL: idp.URL},
		Client: &auth.ClientCredentials{
			TokenURL: idp.URL + "/token", ClientID: "dev-qits-egress-goservice", ClientSecret: "test-secret",
		},
		IdpURL: idp.URL,
		Domain: "example.test",
		Log:    quiet,
	}
	var bearers *identity.PlatformBearers
	if !o.noPlatformBearers {
		exURL := idp.URL
		if o.exchangeIdpURL != "" {
			exURL = o.exchangeIdpURL
		}
		bearers = identity.NewPlatformBearers(identity.PlatformBearersOptions{
			IdpURL: exURL, ClientID: "dev-qits-egress-goservice", ClientSecret: "test-secret", Timeout: 5 * time.Second,
		})
	}
	var claudeHosts *proxy.ClaudeHosts
	if o.claudeHosts != nil {
		claudeHosts = proxy.NewClaudeHosts(o.claudeHosts)
	}
	tlsAddr := o.tlsProxyAddr
	if tlsAddr == "" {
		tlsAddr = "127.0.0.1:0"
	}
	check := o.tlsCheck
	if check == 0 {
		check = 10 * time.Millisecond
	}
	forwards := proxy.NewForwardedCallers()
	reg := secretreg.NewRegistry()
	secretStore := proxy.NewSecretStore(o.secrets)
	secretsHandle := secretreg.Register(reg, secretStore, secrets.NewManager(secrets.ManagerOptions{
		Grants:  idx,
		Secrets: secretStore,
		Log:     quiet,
	}))
	var claudeCredsHandle secretreg.Handle[*claude.Credentials]
	if o.claudeCreds != nil {
		claudeCredsHandle = secretreg.Register(reg, o.claudeCreds, claude.NewSecretProvider(o.claudeCreds, o.claudeHosts, 0))
	}
	opts := proxy.Options{
		Grants:           idx,
		Identity:         identity.NewCallerIdentity(normalizer, "dev"),
		PlatformBearers:  bearers,
		Secrets:          secretsHandle,
		Leaves:           leaves,
		ClaudeHosts:      claudeHosts,
		ClaudeCreds:      claudeCredsHandle,
		Passthrough:      o.passthrough,
		Forwards:         forwards,
		ProxyAddr:        "127.0.0.1:0",
		InterceptionAddr: "127.0.0.1:0",
		TLSProxyEnabled:  o.workload != nil,
		TLSProxyAddr:     tlsAddr,
		TLSProxyCheck:    check,
		WorkloadTLS:      o.workload,
		UpstreamTLS:      o.upstreamTLS,
		ClaudeDialer:     o.claudeDialer,
		AuditLogger:      slog.New(sink),
		Log:              quiet,
	}
	p := proxy.New(opts)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return &coreRig{p: p, idp: idp, ca: ca, grants: idx, leaves: leaves, forwards: forwards, sink: sink, cancel: cancel}
}

func (r *coreRig) adopt(routes ...grants.Route) {
	r.grants.Adopt(grants.GrantTable{Version: time.Now().UnixNano(), Routes: routes})
}

// coreRoute builds a wire route; methods default to GET.
func coreRoute(principal, name, target, secret, inject string, methods ...string) grants.Route {
	if len(methods) == 0 {
		methods = []string{"GET"}
	}
	r := grants.Route{Principal: strPtr(principal), Name: name, Target: target, Methods: methods}
	if secret != "" {
		r.Secret = strPtr(secret)
	}
	if inject != "" {
		r.Inject = strPtr(inject)
	}
	return r
}

// appToken is a platform service's own client token, as qits-idp mints it.
func (r *coreRig) appToken(t *testing.T, app string) string {
	return r.idp.Mint(t, []string{"qits:system", "clients/dev-" + app}, map[string]any{"sub": "dev-" + app})
}

func (r *coreRig) agentToken(t *testing.T, agent, project string) string {
	return r.idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-" + agent, "agent": agent, "project": project})
}

func (r *coreRig) projectToken(t *testing.T, project string) string {
	return r.idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ws-" + project, "project": project})
}

func (r *coreRig) proxyAddr() string { return fmt.Sprintf("127.0.0.1:%d", r.p.ProxyPort()) }

// auditLine waits for the next audit line.
func (r *coreRig) auditLine(t *testing.T) string {
	t.Helper()
	select {
	case l := <-r.sink.lines:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no audit line was written")
		return ""
	}
}

// coreAnswer is one parsed proxy answer.
type coreAnswer struct {
	status int
	header http.Header
	body   string
}

func (a coreAnswer) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(a.body), &m); err != nil {
		t.Fatalf("answer is no JSON object: %q", a.body)
	}
	return m
}

// raw sends one request head (and body) on a fresh connection to the 8081 proxy and reads the answer.
func (r *coreRig) raw(t *testing.T, request string) coreAnswer {
	t.Helper()
	conn, err := net.DialTimeout("tcp", r.proxyAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return coreExchange(t, conn, bufio.NewReader(conn), request)
}

func coreExchange(t *testing.T, conn net.Conn, br *bufio.Reader, request string) coreAnswer {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	method, _, _ := strings.Cut(request, " ")
	res, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("no answer to %q: %v", strings.SplitN(request, "\r\n", 2)[0], err)
	}
	if method == http.MethodConnect && res.StatusCode == http.StatusOK {
		return coreAnswer{status: res.StatusCode, header: res.Header}
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return coreAnswer{status: res.StatusCode, header: res.Header, body: string(body)}
}

func coreBasic(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:"+token))
}

// coreSeen is one request an upstream received.
type coreSeen struct {
	method, uri, host, body string
	header                  http.Header
}

// coreUpstream records every request it receives and answers via handle (or 200 "upstream answered").
type coreUpstream struct {
	*httptest.Server
	seen chan coreSeen
}

func coreNewUpstream(t *testing.T, tlsOn bool, handle http.HandlerFunc) *coreUpstream {
	t.Helper()
	u := &coreUpstream{seen: make(chan coreSeen, 64)}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.seen <- coreSeen{method: r.Method, uri: r.RequestURI, host: r.Host, body: string(body), header: r.Header.Clone()}
		if handle != nil {
			handle(w, r)
			return
		}
		_, _ = io.WriteString(w, "upstream answered")
	})
	if tlsOn {
		u.Server = httptest.NewTLSServer(h)
	} else {
		u.Server = httptest.NewServer(h)
	}
	t.Cleanup(u.Close)
	return u
}

func (u *coreUpstream) next(t *testing.T) coreSeen {
	t.Helper()
	select {
	case s := <-u.seen:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream was not reached")
		return coreSeen{}
	}
}

func (u *coreUpstream) assertUntouched(t *testing.T) {
	t.Helper()
	select {
	case s := <-u.seen:
		t.Fatalf("nothing may reach the upstream, got %s %s", s.method, s.uri)
	default:
	}
}

func (u *coreUpstream) port() string {
	_, port, _ := net.SplitHostPort(u.Listener.Addr().String())
	return port
}

// coreWorkload is a WorkloadCertProvider whose certificate the test swaps.
type coreWorkload struct {
	mu      sync.Mutex
	cert    *tls.Certificate
	anchors []byte
	calls   chan struct{}
}

func (w *coreWorkload) CurrentCert() *tls.Certificate {
	if w.calls != nil {
		select {
		case w.calls <- struct{}{}:
		default:
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cert
}

func (w *coreWorkload) PlatformAnchorsPEM() []byte { return w.anchors }

func (w *coreWorkload) set(c *tls.Certificate) {
	w.mu.Lock()
	w.cert = c
	w.mu.Unlock()
}

// coreFailingIssuer refuses every leaf.
type coreFailingIssuer struct{}

func (coreFailingIssuer) Issue(context.Context, string) (*tlsleaf.Leaf, error) {
	return nil, errors.New("the CA refuses")
}

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/tlsleaf"
)

// WorkloadCertProvider supplies the rotating workload certificate and platform CA PEM bundle for 8082 mTLS.
type WorkloadCertProvider interface {
	CurrentCert() *tls.Certificate
	PlatformAnchorsPEM() []byte
}

// ClaudeDialer overrides upstream dialing for Claude hosts in tests (nil in production).
type ClaudeDialer func(ctx context.Context, host string, port int) (net.Conn, *tls.Config, bool)

// SecretResponseObserver receives non-blocking observations of upstream responses
// on secret-injected granted routes (qits-5777).
type SecretResponseObserver interface {
	ObserveSecretResponse(secretName, targetHost string, statusCode int, tokenExpirationHeader string)
}

// Options configures EgressProxy.
type Options struct {
	Grants          *grants.Index
	Identity        *identity.CallerIdentity
	PlatformBearers *identity.PlatformBearers
	Secrets         secretreg.Handle[*SecretStore]
	SecretObserver  SecretResponseObserver
	Leaves          *tlsleaf.Manager
	ClaudeHosts     *ClaudeHosts
	ClaudeCreds     secretreg.Handle[*claude.Credentials]
	ClaudeQuotas    *claude.QuotaTracker
	AgyHosts        *AgyHosts
	AgyCreds        secretreg.Handle[*agy.Credentials]
	Passthrough     *Passthrough
	Forwards        *ForwardedCallers
	VoiceMedia      *VoiceMediaHub

	ProxyAddr        string
	InterceptionAddr string
	TLSProxyEnabled  bool
	TLSProxyAddr     string
	TLSProxyCheck    time.Duration
	WorkloadTLS      WorkloadCertProvider

	// Test seams
	UpstreamTLS  *tls.Config
	ClaudeDialer ClaudeDialer
	AgyDialer    ClaudeDialer

	AuditLogger *slog.Logger
	Log         *slog.Logger
}

// EgressProxy runs the 8081 plain proxy, 8082 mTLS proxy, and 127.0.0.1:8443 TLS interception listener.
type EgressProxy struct {
	opts         Options
	interception *Interception
	inFlight     *InFlight
	replayBudget atomic.Int64

	ordinary      *http.Transport
	ordinaryFresh *http.Transport
	stream        *http.Transport
	streamFresh   *http.Transport
	h2            *http.Transport
	dialer        *net.Dialer

	proxyPort        atomic.Int32
	interceptionPort atomic.Int32
	tlsProxyPort     atomic.Int32

	mu              sync.Mutex
	proxyServer     *http.Server
	interceptServer *http.Server
	tlsProxyServer  *http.Server
	onTLSProxyOpen  []func(port int)
}

// New constructs an EgressProxy.
func New(opts Options) *EgressProxy {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.AuditLogger == nil {
		opts.AuditLogger = opts.Log
	}
	if opts.Forwards == nil {
		opts.Forwards = NewForwardedCallers()
	}
	if opts.TLSProxyCheck <= 0 {
		opts.TLSProxyCheck = 5 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 60 * time.Second,
	}
	makeTransport := func(keepAlive, http2 bool) *http.Transport {
		t := &http.Transport{
			DialContext:           dialer.DialContext,
			DisableKeepAlives:     !keepAlive,
			MaxIdleConns:          512,
			MaxIdleConnsPerHost:   256,
			MaxConnsPerHost:       256,
			IdleConnTimeout:       0, // matches Vert.x idleTimeout=0
			ResponseHeaderTimeout: 0, // streaming responses may take minutes
			ExpectContinueTimeout: 1 * time.Second,
			ForceAttemptHTTP2:     http2,
		}
		if opts.UpstreamTLS != nil {
			t.TLSClientConfig = opts.UpstreamTLS.Clone()
		}
		return t
	}

	return &EgressProxy{
		opts:          opts,
		interception:  NewInterception(),
		inFlight:      &InFlight{},
		ordinary:      makeTransport(true, false),
		ordinaryFresh: makeTransport(false, false),
		stream:        makeTransport(true, false),
		streamFresh:   makeTransport(false, false),
		h2:            makeTransport(true, true),
		dialer:        dialer,
	}
}

// InFlight returns the proxy's InFlight tracker (shared with ForwardDoor).
func (p *EgressProxy) InFlight() *InFlight { return p.inFlight }

// ProxyPort returns the bound port of the plain 8081 proxy listener.
func (p *EgressProxy) ProxyPort() int { return int(p.proxyPort.Load()) }

// InterceptionPort returns the bound port of the 127.0.0.1:8443 interception listener.
func (p *EgressProxy) InterceptionPort() int { return int(p.interceptionPort.Load()) }

// TLSProxyPort returns the bound port of the 8082 mTLS proxy listener (0 if not open yet).
func (p *EgressProxy) TLSProxyPort() int { return int(p.tlsProxyPort.Load()) }

// OnTLSProxyOpen registers a callback invoked once the 8082 mTLS listener opens.
func (p *EgressProxy) OnTLSProxyOpen(fn func(port int)) {
	p.mu.Lock()
	port := int(p.tlsProxyPort.Load())
	if port > 0 {
		p.mu.Unlock()
		fn(port)
		return
	}
	p.onTLSProxyOpen = append(p.onTLSProxyOpen, fn)
	p.mu.Unlock()
}

// Start binds the 8081 proxy and 127.0.0.1:8443 interception listeners, and starts the
// background watcher that opens 8082 once a workload certificate is available.
func (p *EgressProxy) Start(ctx context.Context) error {
	// 1. Loopback TLS interception listener (127.0.0.1 only!)
	iAddr := p.opts.InterceptionAddr
	if iAddr == "" {
		iAddr = "127.0.0.1:8443"
	}
	iHost, _, err := net.SplitHostPort(iAddr)
	if err != nil {
		return fmt.Errorf("proxy: invalid interception address %q: %w", iAddr, err)
	}
	if ip, err := netip.ParseAddr(iHost); err != nil || !ip.IsLoopback() {
		return fmt.Errorf("proxy: interception listener must bind to loopback only, got %q", iAddr)
	}
	iRaw, err := net.Listen("tcp", iAddr)
	if err != nil {
		return fmt.Errorf("proxy: listen interception %s: %w", iAddr, err)
	}
	p.interceptionPort.Store(int32(iRaw.Addr().(*net.TCPAddr).Port))

	iSrv := &http.Server{
		Handler: http.HandlerFunc(p.handleIntercepted),
		TLSConfig: &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if p.opts.Leaves == nil {
					return nil, errors.New("no leaf manager")
				}
				return p.opts.Leaves.GetCertificate(hello)
			},
			NextProtos: []string{"h2", "http/1.1"},
		},
	}

	// 2. Plain HTTP/1.1 proxy listener (8081)
	pAddr := p.opts.ProxyAddr
	if pAddr == "" {
		pAddr = ":8081"
	}
	pRaw, err := net.Listen("tcp", pAddr)
	if err != nil {
		iRaw.Close()
		return fmt.Errorf("proxy: listen proxy %s: %w", pAddr, err)
	}
	p.proxyPort.Store(int32(pRaw.Addr().(*net.TCPAddr).Port))
	pSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.handle(w, r, false)
		}),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}

	p.mu.Lock()
	p.interceptServer = iSrv
	p.proxyServer = pSrv
	p.mu.Unlock()

	go func() {
		if err := iSrv.ServeTLS(iRaw, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.opts.Log.Error("interception listener stopped", "error", err)
		}
	}()
	go func() {
		if err := pSrv.Serve(&drainingListener{Listener: pRaw, inFlight: p.inFlight}); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.opts.Log.Error("proxy listener stopped", "error", err)
		}
	}()

	// 3. Optional mTLS proxy listener (8082) — opens once workload certificate is held
	if p.opts.TLSProxyEnabled && p.opts.WorkloadTLS != nil {
		go p.watchTLSProxy(ctx)
	}

	p.opts.Log.Info("egress proxy listeners started",
		"proxyPort", p.ProxyPort(),
		"interceptionPort", p.InterceptionPort())
	return nil
}

func (p *EgressProxy) watchTLSProxy(ctx context.Context) {
	tryOpen := func() bool {
		if p.inFlight.Draining() {
			return true
		}
		if p.opts.WorkloadTLS.CurrentCert() == nil {
			return false
		}
		addr := p.opts.TLSProxyAddr
		if addr == "" {
			addr = ":8082"
		}
		raw, err := net.Listen("tcp", addr)
		if err != nil {
			p.opts.Log.Warn("could not bind mTLS proxy listener", "addr", addr, "error", err)
			return false
		}
		port := raw.Addr().(*net.TCPAddr).Port
		tlsCfg := &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				c := p.opts.WorkloadTLS.CurrentCert()
				if c == nil {
					return nil, errors.New("no workload certificate held")
				}
				return c, nil
			},
			ClientAuth: tls.RequestClientCert,
			NextProtos: []string{"http/1.1"},
			VerifyConnection: func(cs tls.ConnectionState) error {
				// ClientAuth=RequestClientCert lets clients connect with no cert (bearer auth).
				// When a client cert IS presented, verify it strictly against platform anchors ONLY
				// (never system/public CAs) and require EKU clientAuth.
				if len(cs.PeerCertificates) == 0 {
					return nil
				}
				return verifyClientCertAnchorsOnly(cs.PeerCertificates, p.opts.WorkloadTLS.PlatformAnchorsPEM())
			},
		}
		tlsLn := tls.NewListener(&drainingListener{Listener: raw, inFlight: p.inFlight}, tlsCfg)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p.handle(w, r, true)
			}),
			TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		}
		p.mu.Lock()
		p.tlsProxyServer = srv
		p.tlsProxyPort.Store(int32(port))
		cbs := append([]func(int){}, p.onTLSProxyOpen...)
		p.onTLSProxyOpen = nil
		p.mu.Unlock()

		go func() {
			if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				p.opts.Log.Error("mTLS proxy listener stopped", "error", err)
			}
		}()
		p.opts.Log.Info("egress mTLS proxy listener opened", "port", port)
		for _, cb := range cbs {
			go cb(port)
		}
		return true
	}

	if tryOpen() {
		return
	}
	ticker := time.NewTicker(p.opts.TLSProxyCheck)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if tryOpen() {
				return
			}
		}
	}
}

// Drain gracefully drains all proxy listeners and lingers before closing.
func (p *EgressProxy) Drain(delay, timeout, linger time.Duration) {
	if delay > 0 {
		p.opts.Log.Info("egress proxy shutdown delay", "delay", delay.String(), "inFlight", p.inFlight.Count())
		time.Sleep(delay)
	}
	rem := p.inFlight.Drain(timeout)
	if rem > 0 {
		p.opts.Log.Warn("egress proxy drain finished with exchanges still in flight", "remaining", rem)
	}
	if linger > 0 {
		time.Sleep(linger)
	}
	p.Close()
}

// Close shuts down all listeners and closes idle upstream connections immediately.
func (p *EgressProxy) Close() {
	p.mu.Lock()
	pSrv := p.proxyServer
	iSrv := p.interceptServer
	tSrv := p.tlsProxyServer
	p.mu.Unlock()
	if pSrv != nil {
		_ = pSrv.Close()
	}
	if tSrv != nil {
		_ = tSrv.Close()
	}
	if iSrv != nil {
		_ = iSrv.Close()
	}
	p.ordinary.CloseIdleConnections()
	p.ordinaryFresh.CloseIdleConnections()
	p.stream.CloseIdleConnections()
	p.streamFresh.CloseIdleConnections()
	p.h2.CloseIdleConnections()
}

// callContext holds per-request authenticated context passed into route dispatchers.
type callContext struct {
	w         http.ResponseWriter
	r         *http.Request
	form      Form
	verdict   identity.Verdict
	bearer    string
	forwarded bool
	audit     *AuditLine
	exchange  *Exchange
}

func (p *EgressProxy) handle(w http.ResponseWriter, r *http.Request, isTLS bool) {
	form := DetectForm(r)
	initialPath := r.URL.Path
	switch form {
	case FormConnect:
		initialPath = "-"
	case FormAbsolute:
		if t, ok := ParseAbsolute(requestRawTarget(r)); ok {
			initialPath = t.Path
		} else {
			initialPath = "-"
		}
	}

	audit := NewAuditLine(p.opts.AuditLogger, r.Method, initialPath)
	exchange := p.inFlight.Open(func(status int) {
		audit.Write(status)
	})
	if exchange == nil {
		closeUnanswered(w)
		return
	}

	// The gateway's route names the audit line before the caller is known, so a refused
	// credential is still audited against the route it asked for (as Java's EgressProxy does).
	if form == FormGateway {
		if routeName, _, ok := ParseGateway(r.URL.EscapedPath()); ok {
			audit.Route(routeName)
		}
	}

	var fwd *Forward
	if !isTLS && p.opts.Forwards != nil {
		fwd = p.opts.Forwards.Of(r.RemoteAddr)
		if fwd != nil {
			audit.Forwarded()
		}
	}

	var presented string
	var credential string
	if form == FormGateway {
		presented = r.Header.Get("Authorization")
		credential = presented
	} else {
		presented = r.Header.Get("Proxy-Authorization")
		credential = ProxyCredentialBearer(presented)
	}

	asForwarded := fwd != nil && presented == ""
	var certID *identity.CertIdentity
	if isTLS && presented == "" {
		cid := identity.IdentifyCertificate(r.TLS)
		certID = &cid
		audit.Auth(&AuthAudit{How: "certificate", ClientSerial: cid.Serial})
	} else if isTLS {
		audit.Auth(&AuthAudit{How: "bearer"})
	}

	var bearer string
	if asForwarded {
		bearer = fwd.Bearer
	} else {
		bearer = RawBearer(credential)
	}

	var verdict identity.Verdict
	switch {
	case asForwarded:
		verdict = fwd.Verdict
	case certID != nil:
		verdict = certID.Verdict
	default:
		verdict = p.opts.Identity.Identify(r.Context(), credential)
	}

	if !verdict.Admitted {
		status := verdict.Status
		if status == http.StatusUnauthorized {
			if form == FormGateway {
				w.Header().Set("WWW-Authenticate", `Bearer realm="qits-egress"`)
			} else {
				status = http.StatusProxyAuthRequired
				w.Header().Set("Proxy-Authenticate", `Basic realm="qits-egress"`)
			}
		}
		audit.Deny(verdict.Reason)
		drainAndWriteJSON(w, r, status, map[string]any{"error": verdict.Message})
		exchange.Settle(status)
		return
	}
	audit.Principal(verdict.Principal.String())

	call := &callContext{
		w:         w,
		r:         r,
		form:      form,
		verdict:   verdict,
		bearer:    bearer,
		forwarded: fwd != nil,
		audit:     audit,
		exchange:  exchange,
	}

	switch form {
	case FormGateway:
		p.handleGateway(call)
	case FormAbsolute:
		p.handleAbsolute(call, nil)
	case FormConnect:
		p.handleConnect(call)
	}
}

func (p *EgressProxy) handleIntercepted(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	audit := NewAuditLine(p.opts.AuditLogger, r.Method, reqPath).Intercepted()
	exchange := p.inFlight.Open(func(status int) {
		audit.Write(status)
	})
	if exchange == nil {
		closeUnanswered(w)
		return
	}

	_, portStr, _ := net.SplitHostPort(r.RemoteAddr)
	remotePort, _ := strconv.Atoi(portStr)
	tunnel := p.interception.Lookup(remotePort)
	if tunnel == nil {
		audit.Deny("no-tunnel")
		drainAndWriteJSON(w, r, http.StatusForbidden, map[string]any{"error": "not a tunnel this proxy opened"})
		exchange.Settle(http.StatusForbidden)
		return
	}

	audit.Principal(tunnel.Verdict.Principal.String())
	if tunnel.Forwarded {
		audit.Forwarded()
	}
	if tunnel.Auth != nil {
		audit.Auth(tunnel.Auth)
	}

	sni := ""
	if r.TLS != nil {
		sni = strings.ToLower(strings.TrimSpace(r.TLS.ServerName))
	}
	targetHost := sni
	if targetHost == "" {
		targetHost = tunnel.Authority.Host
	}
	audit.Target(targetHost, reqPath)

	if sni == "" || sni != tunnel.Authority.Host || !HostMatches(r.Host, sni, tunnel.Authority.Port) {
		audit.Deny("misdirected")
		drainAndWriteJSON(w, r, http.StatusMisdirectedRequest, map[string]any{"error": "the request's Host is not the tunnel's host"})
		exchange.Settle(http.StatusMisdirectedRequest)
		return
	}

	target := &AbsoluteTarget{
		Scheme: "https",
		Host:   sni,
		Port:   tunnel.Authority.Port,
		Path:   reqPath,
		Query:  r.URL.RawQuery,
	}
	call := &callContext{
		w:         w,
		r:         r,
		form:      FormAbsolute,
		verdict:   tunnel.Verdict,
		bearer:    "",
		forwarded: tunnel.Forwarded,
		audit:     audit,
		exchange:  exchange,
	}
	p.handleAbsolute(call, target)
}

func (p *EgressProxy) handleGateway(call *callContext) {
	// Without a grant table every call is refused, whatever its path (Java's EgressProxy.route).
	table := p.currentTable()
	if table == nil {
		call.audit.Deny("no-table")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no grant table yet"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}

	routeName, rest, ok := ParseGateway(call.r.URL.EscapedPath())
	if !ok {
		call.audit.Deny("no-route")
		drainAndWriteJSON(call.w, call.r, http.StatusNotFound, map[string]any{
			"error": "no route: the gateway form is /<route>/<path>",
		})
		call.exchange.Settle(http.StatusNotFound)
		return
	}
	if !SafePath(rest) {
		call.audit.Deny("bad-path")
		drainAndWriteJSON(call.w, call.r, http.StatusBadRequest, map[string]any{
			"error": "a path with dot segments is refused",
		})
		call.exchange.Settle(http.StatusBadRequest)
		return
	}

	route := table.Route(call.verdict.Principal, routeName)
	if route == nil || !route.Allows(call.r.Method) {
		reason := "no-grant"
		if route != nil {
			reason = "method-not-granted"
		}
		call.audit.Deny(reason)
		drainAndWriteJSON(call.w, call.r, http.StatusForbidden, map[string]any{
			"error":     "no grant",
			"principal": call.verdict.Principal.String(),
			"route":     routeName,
			"method":    call.r.Method,
		})
		call.exchange.Settle(http.StatusForbidden)
		return
	}

	upPath := route.BasePath + rest
	if upPath == "" {
		upPath = "/"
	}
	p.serveGrantedRoute(call, route, upPath, call.r.URL.RawQuery, true)
}

func (p *EgressProxy) handleAbsolute(call *callContext, preParsed *AbsoluteTarget) {
	target := preParsed
	if target == nil {
		var ok bool
		target, ok = ParseAbsolute(requestRawTarget(call.r))
		if !ok {
			call.audit.Deny("bad-target")
			drainAndWriteJSON(call.w, call.r, http.StatusBadRequest, map[string]any{
				"error": "the request target is not an http(s) URL",
			})
			call.exchange.Settle(http.StatusBadRequest)
			return
		}
	}
	call.audit.Target(target.Host, target.Path)
	if !SafePath(target.Path) {
		call.audit.Deny("bad-path")
		drainAndWriteJSON(call.w, call.r, http.StatusBadRequest, map[string]any{
			"error": "a path with dot segments is refused",
		})
		call.exchange.Settle(http.StatusBadRequest)
		return
	}

	table := p.currentTable()
	var matched *grants.CompiledRoute
	if table != nil {
		// The first match counts, unless a later set has one that allows the method.
		for _, routes := range table.Views(call.verdict.Principal) {
			m := target.Match(routes)
			if m != nil && (matched == nil || m.Allows(call.r.Method)) {
				matched = m
			}
			if matched != nil && matched.Allows(call.r.Method) {
				break
			}
		}
	}
	if matched != nil {
		call.audit.Route(matched.Name)
		if !matched.Allows(call.r.Method) {
			call.audit.Deny("method-not-granted")
			drainAndWriteJSON(call.w, call.r, http.StatusForbidden, map[string]any{
				"error":     "no grant",
				"principal": call.verdict.Principal.String(),
				"route":     matched.Name,
				"method":    call.r.Method,
				"target":    target.Origin(),
			})
			call.exchange.Settle(http.StatusForbidden)
			return
		}
		p.serveGrantedRoute(call, matched, target.Path, target.Query, false)
		return
	}

	// Claude hosts (https only, after granted routes, before passthrough)
	if target.Scheme == "https" && p.opts.ClaudeHosts != nil && p.opts.ClaudeHosts.Serves(call.verdict.Principal, target.Host, target.Port) {
		p.serveClaude(call, target)
		return
	}

	// Antigravity (AGY) hosts (https only, after granted routes, before passthrough)
	if target.Scheme == "https" && p.opts.AgyHosts != nil && p.opts.AgyHosts.Serves(call.verdict.Principal, target.Host, target.Port) {
		p.serveAgy(call, target)
		return
	}

	// Passthrough (plain http only for absolute-form)
	if target.Scheme == "http" && p.opts.Passthrough != nil && p.opts.Passthrough.Applies(call.verdict.Principal) {
		p.servePassthroughHTTP(call, target)
		return
	}

	if table == nil {
		call.audit.Deny("no-table")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no grant table yet"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}

	call.audit.Deny("no-grant")
	drainAndWriteJSON(call.w, call.r, http.StatusForbidden, map[string]any{
		"error":     "no grant",
		"principal": call.verdict.Principal.String(),
		"route":     nil,
		"method":    call.r.Method,
		"target":    target.Origin(),
	})
	call.exchange.Settle(http.StatusForbidden)
}

func (p *EgressProxy) handleConnect(call *callContext) {
	rawAuth := call.r.RequestURI
	if rawAuth == "" {
		rawAuth = call.r.Host
	}
	authority, ok := ParseConnectAuthority(rawAuth)
	if !ok {
		call.audit.Deny("bad-target")
		drainAndWriteJSON(call.w, call.r, http.StatusBadRequest, map[string]any{
			"error": "CONNECT takes host:port",
		})
		call.exchange.Settle(http.StatusBadRequest)
		return
	}
	call.audit.Target(authority.String(), "-")

	table := p.currentTable()
	var reached []*grants.CompiledRoute
	if table != nil {
		for _, routes := range table.Views(call.verdict.Principal) {
			var inView []*grants.CompiledRoute
			for _, r := range routes {
				if authority.Reaches(r) {
					inView = append(inView, r)
				}
			}
			sort.Slice(inView, func(i, j int) bool { return inView[i].Name < inView[j].Name })
			reached = append(reached, inView...)
		}
	}

	if len(reached) > 0 {
		var granted *grants.CompiledRoute
		for _, r := range reached {
			if r.Allows(http.MethodConnect) {
				granted = r
				break
			}
		}
		if granted == nil {
			first := reached[0]
			call.audit.Route(first.Name).Deny("method-not-granted")
			drainAndWriteJSON(call.w, call.r, http.StatusForbidden, map[string]any{
				"error":     "no grant",
				"principal": call.verdict.Principal.String(),
				"route":     first.Name,
				"method":    http.MethodConnect,
				"target":    authority.String(),
			})
			call.exchange.Settle(http.StatusForbidden)
			return
		}
		call.audit.Route(granted.Name)
		p.openInterceptedTunnel(call, authority, granted)
		return
	}

	// Claude hosts (only intercept when Go holds a usable login; otherwise blind passthrough).
	if p.opts.ClaudeHosts != nil && p.opts.ClaudeHosts.Serves(call.verdict.Principal, authority.Host, authority.Port) {
		if creds := p.claudeCreds(); creds != nil && creds.Usable() {
			call.audit.Route("claude")
			p.openInterceptedTunnel(call, authority, nil)
			return
		}
	}

	// Antigravity (AGY) hosts (only intercept when Go holds a usable login; otherwise blind passthrough).
	if p.opts.AgyHosts != nil && p.opts.AgyHosts.Serves(call.verdict.Principal, authority.Host, authority.Port) {
		if creds := p.agyCreds(); creds != nil && creds.Usable() {
			call.audit.Route("agy")
			p.openInterceptedTunnel(call, authority, nil)
			return
		}
	}

	// Passthrough blind CONNECT splice
	if p.opts.Passthrough != nil && p.opts.Passthrough.Applies(call.verdict.Principal) {
		p.servePassthroughConnect(call, authority)
		return
	}

	if table == nil {
		call.audit.Deny("no-table")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no grant table yet"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}

	call.audit.Deny("no-grant")
	drainAndWriteJSON(call.w, call.r, http.StatusForbidden, map[string]any{
		"error":     "no grant",
		"principal": call.verdict.Principal.String(),
		"route":     nil,
		"method":    http.MethodConnect,
		"target":    authority.String(),
	})
	call.exchange.Settle(http.StatusForbidden)
}

func (p *EgressProxy) serveGrantedRoute(call *callContext, route *grants.CompiledRoute, upPath, rawQuery string, isGateway bool) {
	call.audit.Target(route.Host, upPath)
	if route.Problem != "" {
		call.audit.Deny("bad-route")
		drainAndWriteJSON(call.w, call.r, http.StatusBadGateway, map[string]any{
			"error": "the route cannot be served: " + route.Problem,
		})
		call.exchange.Settle(http.StatusBadGateway)
		return
	}

	var injectHeader, injectValue string
	var scrubber *Scrubber
	dropCookies := false

	if route.IsPlatform() {
		if p.opts.PlatformBearers == nil {
			call.audit.Deny("exchange-refused")
			drainAndWriteJSON(call.w, call.r, http.StatusBadGateway, map[string]any{"error": "token exchange refused"})
			call.exchange.Settle(http.StatusBadGateway)
			return
		}
		ex := p.opts.PlatformBearers.Exchange(call.r.Context(), call.bearer)
		if !ex.Admitted {
			call.audit.Deny(ex.Reason)
			msg := "token exchange refused"
			if ex.Status == http.StatusServiceUnavailable {
				msg = "the identity provider cannot be reached"
			}
			drainAndWriteJSON(call.w, call.r, ex.Status, map[string]any{"error": msg})
			call.exchange.Settle(ex.Status)
			return
		}
		injectHeader = "Authorization"
		injectValue = "Bearer " + ex.Token
	} else {
		secretVal, ok := p.secretStore().Get(route.Secret)
		if !ok {
			call.audit.Deny("no-secret")
			drainAndWriteJSON(call.w, call.r, http.StatusBadGateway, map[string]any{"error": "secret not configured"})
			call.exchange.Settle(http.StatusBadGateway)
			return
		}
		injectHeader = route.InjectHeader
		if route.InjectBasicUser != "" {
			encoded := base64.StdEncoding.EncodeToString([]byte(route.InjectBasicUser + ":" + secretVal))
			injectValue = route.InjectPrefix + encoded
			scrubber = NewScrubber(secretVal, encoded)
		} else {
			injectValue = route.InjectPrefix + secretVal
			scrubber = NewScrubber(secretVal)
		}
		dropCookies = true
	}

	call.audit.Allow()

	if IsWebSocketUpgrade(call.r) {
		hdrs := call.r.Header.Clone()
		upgrade := hdrs.Get("Upgrade")
		StripCallerCredentials(hdrs)
		StripHopByHop(hdrs)
		if upgrade != "" {
			hdrs.Set("Upgrade", upgrade)
		}
		hdrs.Set(injectHeader, injectValue)
		fullPath := upPath
		if rawQuery != "" {
			fullPath += "?" + rawQuery
		}
		serveWebSocketSplice(call.w, call.r, wsSpliceOptions{
			Host:        route.Host,
			Port:        route.DialPort(),
			SSL:         route.SSL,
			Path:        fullPath,
			Authority:   route.Authority(),
			Headers:     hdrs,
			DropCookies: dropCookies,
			Scrubber:    scrubber,
			TLSConfig:   p.opts.UpstreamTLS,
			Audit:       call.audit,
			Exchange:    call.exchange,
		})
		return
	}

	outHeaders := call.r.Header.Clone()
	StripCallerCredentials(outHeaders)
	StripHopByHop(outHeaders)
	preserveHTTP2TE(outHeaders, call.r)
	outHeaders.Set(injectHeader, injectValue)
	if scrubber != nil {
		outHeaders.Set("Accept-Encoding", "identity")
	}

	targetURL := fmt.Sprintf("%s://%s%s", route.Scheme(), net.JoinHostPort(route.Host, strconv.Itoa(route.DialPort())), upPath)
	if rawQuery != "" {
		targetURL += "?" + rawQuery
	}
	var onResp func(*http.Response)
	if !route.IsPlatform() && route.Secret != "" && p.opts.SecretObserver != nil {
		secName, host := route.Secret, route.Host
		obs := p.opts.SecretObserver
		onResp = func(resp *http.Response) {
			obs.ObserveSecretResponse(secName, host, resp.StatusCode, resp.Header.Get("GitHub-Authentication-Token-Expiration"))
		}
	}
	p.roundTripAndWrite(call, targetURL, route.Authority(), outHeaders, call.r.Body, call.r.ContentLength, scrubber, dropCookies, nil, nil, onResp)
}

func (p *EgressProxy) serveClaude(call *callContext, target *AbsoluteTarget) {
	call.audit.Route("claude")
	var held *claude.Held
	if creds := p.claudeCreds(); creds != nil {
		held = creds.Current()
	}

	var preReadBody []byte
	hasPreRead := false
	if IsClaudeRefreshEndpoint(call.r.Method, target.Host, target.Path) {
		if clStr := strings.TrimSpace(call.r.Header.Get("Content-Length")); clStr != "" {
			if cl, err := strconv.Atoi(clStr); err == nil && cl >= 0 && cl <= claudeRefreshMaxBody {
				raw, err := io.ReadAll(io.LimitReader(call.r.Body, claudeRefreshMaxBody+1))
				if err != nil {
					call.audit.Deny("bad-body")
					writeProxyJSON(call.w, http.StatusBadRequest, map[string]any{"error": "the request body cannot be read"})
					call.exchange.Settle(http.StatusBadRequest)
					return
				}
				if isPlaceholder, reqScope := ParsePlaceholderRefresh(call.r.Header.Get("Content-Type"), raw); isPlaceholder {
					if held == nil {
						call.audit.Deny("no-claude-credential")
						writeProxyJSON(call.w, http.StatusServiceUnavailable, map[string]any{"error": "no claude credential held"})
						call.exchange.Settle(http.StatusServiceUnavailable)
						return
					}
					if reqScope != "" && len(claude.MissingScopes(held.Scopes, reqScope)) > 0 {
						if creds := p.claudeCreds(); creds != nil {
							if updated := creds.UpgradeScopes(call.r.Context(), reqScope); updated != nil {
								held = updated
							}
						}
					}
					call.audit.Allow().Reason("claude-refresh").UpstreamAnswered()
					call.w.Header().Set("Content-Type", "application/json")
					call.w.Header().Set("Cache-Control", "no-store")
					call.w.WriteHeader(http.StatusOK)
					_, _ = call.w.Write(SyntheticClaudeRefreshJSON(held.Scopes))
					call.exchange.Settle(http.StatusOK)
					return
				}
				preReadBody = raw
				hasPreRead = true
			}
		}
	}

	placeholder := IsPlaceholderAuth(call.r.Header.Get("Authorization"))
	if placeholder && held == nil {
		call.audit.Deny("no-claude-credential")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no claude credential held"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}

	var scrubber *Scrubber
	if held != nil {
		scrubber = NewScrubber(held.AccessToken, held.RefreshToken)
	}
	injectedAccess := ""
	if placeholder && held != nil {
		injectedAccess = held.AccessToken
	}
	dropCookies := injectedAccess != ""
	call.audit.Allow()

	if IsWebSocketUpgrade(call.r) {
		hdrs := call.r.Header.Clone()
		upgrade := hdrs.Get("Upgrade")
		StripClaudeInbound(hdrs)
		StripHopByHop(hdrs)
		if upgrade != "" {
			hdrs.Set("Upgrade", upgrade)
		}
		if injectedAccess != "" {
			hdrs.Set("Authorization", "Bearer "+injectedAccess)
		}
		if held != nil && p.opts.VoiceMedia != nil && IsClaudeVoiceWebRTC(target.Host, target.Path) {
			p.serveVoiceWebRTC(call, target, hdrs, dropCookies, scrubber)
			return
		}
		fullPath := target.Path
		if target.Query != "" {
			fullPath += "?" + target.Query
		}
		var wsDial func(ctx context.Context) (net.Conn, error)
		if p.opts.ClaudeDialer != nil {
			wsDial = func(ctx context.Context) (net.Conn, error) {
				conn, tlsCfg, ok := p.opts.ClaudeDialer(ctx, target.Host, target.Port)
				if !ok {
					return nil, errors.New("claude test dialer declined")
				}
				if tlsCfg == nil {
					tlsCfg = &tls.Config{ServerName: target.Host}
				} else {
					tlsCfg = tlsCfg.Clone()
				}
				tlsCfg.NextProtos = []string{"http/1.1"}
				tc := tls.Client(conn, tlsCfg)
				if err := tc.HandshakeContext(ctx); err != nil {
					conn.Close()
					return nil, err
				}
				return tc, nil
			}
		}
		serveWebSocketSplice(call.w, call.r, wsSpliceOptions{
			Host:        target.Host,
			Port:        target.Port,
			SSL:         true,
			Path:        fullPath,
			Authority:   target.Host,
			Headers:     hdrs,
			DropCookies: dropCookies,
			Scrubber:    scrubber,
			TLSConfig:   p.opts.UpstreamTLS,
			Dial:        wsDial,
			Audit:       call.audit,
			Exchange:    call.exchange,
		})
		return
	}

	outHeaders := call.r.Header.Clone()
	StripClaudeInbound(outHeaders)
	StripHopByHop(outHeaders)
	preserveHTTP2TE(outHeaders, call.r)
	if injectedAccess != "" {
		outHeaders.Set("Authorization", "Bearer "+injectedAccess)
	}
	if scrubber != nil {
		outHeaders.Set("Accept-Encoding", "identity")
	}

	var body io.Reader = call.r.Body
	cl := call.r.ContentLength
	if hasPreRead {
		body = bytes.NewReader(preReadBody)
		cl = int64(len(preReadBody))
	}

	var retry *claudeRetry
	if injectedAccess != "" {
		retry, body = p.newClaudeRetry(call.r.Method, call.r.ProtoMajor, held, outHeaders, body, cl)
	}

	var customTransport *http.Transport
	if p.opts.ClaudeDialer != nil {
		isH2 := call.r.ProtoMajor >= 2
		customTransport = &http.Transport{
			DisableKeepAlives: !isH2,
			ForceAttemptHTTP2: isH2,
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, tlsCfg, ok := p.opts.ClaudeDialer(ctx, target.Host, target.Port)
				if !ok {
					return nil, errors.New("claude test dialer declined")
				}
				if isH2 && tlsCfg != nil && len(tlsCfg.NextProtos) == 0 {
					tlsCfg = tlsCfg.Clone()
					tlsCfg.NextProtos = []string{"h2", "http/1.1"}
				}
				tc := tls.Client(conn, tlsCfg)
				if err := tc.HandshakeContext(ctx); err != nil {
					conn.Close()
					return nil, err
				}
				return tc, nil
			},
		}
	}

	targetURL := fmt.Sprintf("https://%s%s", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), target.Path)
	if target.Query != "" {
		targetURL += "?" + target.Query
	}
	var onResp func(*http.Response)
	if p.opts.ClaudeQuotas != nil {
		onResp = p.opts.ClaudeQuotas.ObserveResponse
	}
	p.roundTripAndWrite(call, targetURL, target.Host, outHeaders, body, cl, scrubber, dropCookies, customTransport, retry, onResp)
}

func (p *EgressProxy) serveAgy(call *callContext, target *AbsoluteTarget) {
	call.audit.Route("agy")
	var held *agy.Held
	if creds := p.agyCreds(); creds != nil {
		held = creds.Current()
	}

	var preReadBody []byte
	hasPreRead := false
	if IsAgyRefreshEndpoint(call.r.Method, target.Host, target.Path) {
		if clStr := strings.TrimSpace(call.r.Header.Get("Content-Length")); clStr != "" {
			if cl, err := strconv.Atoi(clStr); err == nil && cl >= 0 && cl <= agyRefreshMaxBody {
				raw, err := io.ReadAll(io.LimitReader(call.r.Body, agyRefreshMaxBody+1))
				if err != nil {
					call.audit.Deny("bad-body")
					writeProxyJSON(call.w, http.StatusBadRequest, map[string]any{"error": "the request body cannot be read"})
					call.exchange.Settle(http.StatusBadRequest)
					return
				}
				if IsPlaceholderRefreshBody(call.r.Header.Get("Content-Type"), raw) {
					if held == nil {
						call.audit.Deny("no-agy-credential")
						writeProxyJSON(call.w, http.StatusServiceUnavailable, map[string]any{"error": "no agy credential held"})
						call.exchange.Settle(http.StatusServiceUnavailable)
						return
					}
					call.audit.Allow().Reason("agy-refresh").UpstreamAnswered()
					call.w.Header().Set("Content-Type", "application/json")
					call.w.Header().Set("Cache-Control", "no-store")
					call.w.WriteHeader(http.StatusOK)
					_, _ = call.w.Write(SyntheticAgyRefreshJSON())
					call.exchange.Settle(http.StatusOK)
					return
				}
				preReadBody = raw
				hasPreRead = true
			}
		}
	}

	placeholder := IsPlaceholderAuth(call.r.Header.Get("Authorization"))
	if placeholder && held == nil {
		call.audit.Deny("no-agy-credential")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no agy credential held"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}

	var scrubber *Scrubber
	if held != nil {
		scrubber = NewScrubber(held.AccessToken, held.RefreshToken)
	}
	injectedAccess := ""
	if placeholder && held != nil {
		injectedAccess = held.AccessToken
	}
	dropCookies := injectedAccess != ""
	call.audit.Allow()

	if IsWebSocketUpgrade(call.r) {
		hdrs := call.r.Header.Clone()
		upgrade := hdrs.Get("Upgrade")
		StripClaudeInbound(hdrs)
		StripHopByHop(hdrs)
		if upgrade != "" {
			hdrs.Set("Upgrade", upgrade)
		}
		if injectedAccess != "" {
			hdrs.Set("Authorization", "Bearer "+injectedAccess)
		}
		fullPath := target.Path
		if target.Query != "" {
			fullPath += "?" + target.Query
		}
		serveWebSocketSplice(call.w, call.r, wsSpliceOptions{
			Host:        target.Host,
			Port:        target.Port,
			SSL:         true,
			Path:        fullPath,
			Authority:   target.Host,
			Headers:     hdrs,
			DropCookies: dropCookies,
			Scrubber:    scrubber,
			TLSConfig:   p.opts.UpstreamTLS,
			Audit:       call.audit,
			Exchange:    call.exchange,
		})
		return
	}

	outHeaders := call.r.Header.Clone()
	StripClaudeInbound(outHeaders)
	StripHopByHop(outHeaders)
	preserveHTTP2TE(outHeaders, call.r)
	if injectedAccess != "" {
		outHeaders.Set("Authorization", "Bearer "+injectedAccess)
	}
	if scrubber != nil {
		outHeaders.Set("Accept-Encoding", "identity")
	}

	var body io.Reader = call.r.Body
	cl := call.r.ContentLength
	if hasPreRead {
		body = bytes.NewReader(preReadBody)
		cl = int64(len(preReadBody))
	}

	var retry *claudeRetry
	if injectedAccess != "" {
		retry, body = p.newAgyRetry(call.r.Method, call.r.ProtoMajor, held.AccessToken, held.RefreshToken, outHeaders, body, cl)
	}

	var customTransport *http.Transport
	if p.opts.AgyDialer != nil {
		isH2 := call.r.ProtoMajor >= 2
		customTransport = &http.Transport{
			DisableKeepAlives: !isH2,
			ForceAttemptHTTP2: isH2,
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, tlsCfg, ok := p.opts.AgyDialer(ctx, target.Host, target.Port)
				if !ok {
					return nil, errors.New("agy test dialer declined")
				}
				if isH2 && tlsCfg != nil && len(tlsCfg.NextProtos) == 0 {
					tlsCfg = tlsCfg.Clone()
					tlsCfg.NextProtos = []string{"h2", "http/1.1"}
				}
				tc := tls.Client(conn, tlsCfg)
				if err := tc.HandshakeContext(ctx); err != nil {
					conn.Close()
					return nil, err
				}
				return tc, nil
			},
		}
	}

	targetURL := fmt.Sprintf("https://%s%s", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), target.Path)
	if target.Query != "" {
		targetURL += "?" + target.Query
	}
	p.roundTripAndWrite(call, targetURL, target.Host, outHeaders, body, cl, scrubber, dropCookies, customTransport, retry, nil)
}

func (p *EgressProxy) servePassthroughHTTP(call *callContext, target *AbsoluteTarget) {
	checked := p.opts.Passthrough.Check(call.r.Context(), target.Host, target.Port, false)
	if !checked.Admitted {
		call.audit.Deny("passthrough-" + checked.Reason)
		errMsg := "passthrough refused"
		if checked.Status == http.StatusBadGateway {
			errMsg = "the target cannot be resolved"
		}
		drainAndWriteJSON(call.w, call.r, checked.Status, map[string]any{
			"error":     errMsg,
			"reason":    checked.Reason,
			"principal": call.verdict.Principal.String(),
			"target":    target.Origin(),
		})
		call.exchange.Settle(checked.Status)
		return
	}

	call.audit.Allow().Passthrough()
	outHeaders := call.r.Header.Clone()
	outHeaders.Del("Proxy-Authorization")
	outHeaders.Del("Host")
	StripHopByHop(outHeaders)

	hostHeader := target.Host
	if target.Port != 80 {
		hostHeader = fmt.Sprintf("%s:%d", target.Host, target.Port)
	}
	// Dial the checked IP directly — never re-resolve the hostname!
	directTransport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.opts.Passthrough.Network.Dial(ctx, checked.Addr, checked.Port)
		},
	}
	targetURL := fmt.Sprintf("http://%s%s", net.JoinHostPort(checked.Addr.String(), strconv.Itoa(checked.Port)), target.Path)
	if target.Query != "" {
		targetURL += "?" + target.Query
	}
	p.roundTripAndWrite(call, targetURL, hostHeader, outHeaders, call.r.Body, call.r.ContentLength, nil, false, directTransport, nil, nil)
}

func (p *EgressProxy) servePassthroughConnect(call *callContext, authority *ConnectAuthority) {
	checked := p.opts.Passthrough.Check(call.r.Context(), authority.Host, authority.Port, true)
	if !checked.Admitted {
		call.audit.Deny("passthrough-" + checked.Reason)
		errMsg := "passthrough refused"
		if checked.Status == http.StatusBadGateway {
			errMsg = "the target cannot be resolved"
		}
		drainAndWriteJSON(call.w, call.r, checked.Status, map[string]any{
			"error":     errMsg,
			"reason":    checked.Reason,
			"principal": call.verdict.Principal.String(),
			"target":    authority.String(),
		})
		call.exchange.Settle(checked.Status)
		return
	}

	call.audit.Allow().Passthrough()
	upConn, err := p.opts.Passthrough.Network.Dial(call.r.Context(), checked.Addr, checked.Port)
	if err != nil {
		drainAndWriteJSON(call.w, call.r, http.StatusBadGateway, map[string]any{"error": "the target cannot be reached"})
		call.exchange.Settle(http.StatusBadGateway)
		return
	}
	call.audit.UpstreamAnswered()
	hijackAndSpliceConnect(call, upConn, nil)
}

func (p *EgressProxy) openInterceptedTunnel(call *callContext, authority *ConnectAuthority, route *grants.CompiledRoute) {
	if p.opts.Leaves == nil {
		call.audit.Deny("no-leaf")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no certificate for the host yet"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}
	leaf, err := p.opts.Leaves.IssueNow(call.r.Context(), authority.Host)
	if err != nil || leaf == nil {
		call.audit.Deny("no-leaf")
		drainAndWriteJSON(call.w, call.r, http.StatusServiceUnavailable, map[string]any{"error": "no certificate for the host yet"})
		call.exchange.Settle(http.StatusServiceUnavailable)
		return
	}
	call.audit.Allow().LeafSerial(leaf.Serial)

	iPort := p.InterceptionPort()
	upConn, err := p.dialer.DialContext(call.r.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", iPort))
	if err != nil {
		drainAndWriteJSON(call.w, call.r, http.StatusBadGateway, map[string]any{"error": "the tunnel cannot be opened"})
		call.exchange.Settle(http.StatusBadGateway)
		return
	}

	localPort := upConn.LocalAddr().(*net.TCPAddr).Port
	tunnel := &Tunnel{
		Verdict:   call.verdict,
		Authority: authority,
		Route:     route,
		Forwarded: call.forwarded,
		Auth:      call.audit.GetAuth(),
	}
	p.interception.Register(localPort, tunnel)
	call.audit.UpstreamAnswered()

	hijackAndSpliceConnect(call, upConn, func() {
		p.interception.Release(localPort, tunnel)
	})
}

func (p *EgressProxy) roundTripAndWrite(
	call *callContext,
	targetURL string,
	hostHeader string,
	outHeaders http.Header,
	body io.Reader,
	contentLength int64,
	scrubber *Scrubber,
	dropCookies bool,
	customTransport *http.Transport,
	retry *claudeRetry,
	onResp func(*http.Response),
) {
	defer retry.release()
	var primary, fresh *http.Transport
	if customTransport != nil {
		primary = customTransport
		defer customTransport.CloseIdleConnections()
	} else if call.r.ProtoMajor >= 2 {
		primary = p.h2
	} else if IsStreamRequest(call.r) {
		primary = p.stream
		fresh = p.streamFresh
	} else {
		primary = p.ordinary
		fresh = p.ordinaryFresh
	}

	buildReq := func() (*http.Request, error) {
		var reqBody io.Reader
		if call.r.Method != http.MethodGet && call.r.Method != http.MethodHead {
			reqBody = body
		}
		req, err := http.NewRequestWithContext(call.r.Context(), call.r.Method, targetURL, reqBody)
		if err != nil {
			return nil, err
		}
		req.Host = hostHeader
		req.Header = outHeaders.Clone()
		if reqBody != nil {
			if contentLength >= 0 {
				req.ContentLength = contentLength
			} else {
				// Explicit -1 tells http2.Transport to send HEADERS without END_STREAM
				// and without peeking a byte from req.Body (required for bidi streams).
				req.ContentLength = -1
			}
		}
		return req, nil
	}

	req, err := buildReq()
	if err != nil {
		drainAndWriteJSON(call.w, call.r, http.StatusBadGateway, map[string]any{"error": "bad upstream request"})
		call.exchange.Settle(http.StatusBadGateway)
		return
	}

	resp, err := primary.RoundTrip(req)
	if err != nil && fresh != nil && IsReplayable(call.r) && call.r.Context().Err() == nil {
		if retryReq, rerr := buildReq(); rerr == nil {
			resp, err = fresh.RoundTrip(retryReq)
		}
	}
	if retry != nil {
		// Released before the answer is streamed: a kept body must not live as long as a stream.
		if err == nil && resp.StatusCode == http.StatusUnauthorized && retry.renew(call.r.Context()) {
			// Nothing of this first answer has been written to the client.
			_, _ = io.CopyN(io.Discard, resp.Body, 64*1024)
			resp.Body.Close()
			outHeaders, scrubber = retry.headers, retry.scrubber
			if retry.body != nil {
				body = retry.body.replay
			}
			if req, err = buildReq(); err == nil {
				resp, err = primary.RoundTrip(req)
			}
		}
		retry.release()
	}
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		drainAndWriteJSON(call.w, call.r, status, map[string]any{"error": "upstream unreachable"})
		call.exchange.Settle(status)
		return
	}
	defer resp.Body.Close()
	call.audit.UpstreamAnswered()
	if onResp != nil {
		onResp(resp)
	}

	if scrubber != nil {
		ce := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
		if ce != "" && !strings.EqualFold(ce, "identity") {
			call.audit.Reason("upstream-encoded")
			writeProxyJSON(call.w, http.StatusBadGateway, map[string]any{
				"error": "the upstream answered with a content encoding",
			})
			call.exchange.Settle(http.StatusBadGateway)
			return
		}
	}

	respHeaders := resp.Header.Clone()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		StripHopByHop(respHeaders)
	}
	if dropCookies {
		respHeaders.Del("Set-Cookie")
	}
	if scrubber != nil {
		scrubber.ScrubHeaders(respHeaders)
	}

	hasBody := carriesBody(call.r.Method, resp.StatusCode)
	if hasBody && (scrubber != nil || len(resp.Trailer) > 0) {
		respHeaders.Del("Content-Length")
	}

	copyHeaders(call.w.Header(), respHeaders)
	call.w.WriteHeader(resp.StatusCode)

	if hasBody {
		// A long poll or bidi stream answers its headers before the first byte of its body.
		if flusher, ok := call.w.(http.Flusher); ok && resp.ContentLength < 0 {
			flusher.Flush()
		}
		if scrubber != nil {
			_, _ = ScrubCopy(call.w, resp.Body, scrubber)
		} else {
			_, _ = copyFlush(call.w, resp.Body)
		}
		// Forward HTTP/2 (and chunked HTTP/1.1) trailing headers such as Grpc-Status / Grpc-Message.
		for k, vals := range resp.Trailer {
			for _, v := range vals {
				call.w.Header().Add(http.TrailerPrefix+k, scrubber.ScrubString(v))
			}
		}
	}
	call.exchange.Settle(resp.StatusCode)
}

func (p *EgressProxy) currentTable() *grants.Table {
	if p.opts.Grants == nil {
		return nil
	}
	return p.opts.Grants.Current()
}

func (p *EgressProxy) secretStore() *SecretStore {
	s, ok := p.opts.Secrets.Get()
	if !ok {
		return nil
	}
	return s
}

func (p *EgressProxy) claudeCreds() *claude.Credentials {
	c, ok := p.opts.ClaudeCreds.Get()
	if !ok {
		return nil
	}
	return c
}

func (p *EgressProxy) agyCreds() *agy.Credentials {
	c, ok := p.opts.AgyCreds.Get()
	if !ok {
		return nil
	}
	return c
}

func hijackAndSpliceConnect(call *callContext, upConn net.Conn, onRelease func()) {
	hj, ok := call.w.(http.Hijacker)
	if !ok {
		if onRelease != nil {
			onRelease()
		}
		upConn.Close()
		writeProxyJSON(call.w, http.StatusBadGateway, map[string]any{"error": "the tunnel cannot be opened"})
		call.exchange.Settle(http.StatusBadGateway)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		if onRelease != nil {
			onRelease()
		}
		upConn.Close()
		call.exchange.Settle(http.StatusBadGateway)
		return
	}
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		if onRelease != nil {
			onRelease()
		}
		clientConn.Close()
		upConn.Close()
		call.exchange.Settle(http.StatusOK)
		return
	}
	spliceConns(clientConn, clientRW.Reader, upConn, bufio.NewReader(upConn), func() {
		if onRelease != nil {
			onRelease()
		}
		call.exchange.Settle(http.StatusOK)
	})
}

func verifyClientCertAnchorsOnly(peerCerts []*x509.Certificate, anchorsPEM []byte) error {
	if len(peerCerts) == 0 {
		return nil
	}
	roots := x509.NewCertPool()
	if len(anchorsPEM) == 0 || !roots.AppendCertsFromPEM(anchorsPEM) {
		return errors.New("no platform anchors held for client certificate verification")
	}
	inter := x509.NewCertPool()
	for _, c := range peerCerts[1:] {
		inter.AddCert(c)
	}
	_, err := peerCerts[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

func requestRawTarget(r *http.Request) string {
	if IsAbsoluteURI(r.RequestURI) {
		return r.RequestURI
	}
	if r.URL != nil && r.URL.Scheme != "" {
		return r.URL.String()
	}
	return r.RequestURI
}

func carriesBody(method string, status int) bool {
	if method == http.MethodHead {
		return false
	}
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func preserveHTTP2TE(dst http.Header, r *http.Request) {
	if r == nil || r.ProtoMajor < 2 {
		return
	}
	for _, v := range r.Header.Values("TE") {
		if strings.EqualFold(strings.TrimSpace(v), "trailers") {
			dst.Set("TE", "trailers")
			return
		}
	}
}

func drainAndWriteJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	if r != nil && r.Body != nil && r.ProtoMajor < 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	}
	raw, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func closeUnanswered(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusServiceUnavailable)
}

type drainingListener struct {
	net.Listener
	inFlight *InFlight
}

func (l *drainingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.inFlight.Draining() {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

// Package testkit boots qits-egress-goservice in tests: embedded Postgres with
// an isolated schema, fake RSA IdP (discovery, JWKS, client_credentials, token
// introspection, RFC 8693 token exchange), fake Claude token endpoint, fake CA
// leaf issuer, management API wrapped in ingress, and the proxy listeners.
package testkit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/api"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/config"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/ingress"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/tlsleaf"
	"qits.wohlben.eu/qits-egress-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

// Main runs the test package with pgtest's embedded Postgres.
func Main(m *testing.M) {
	os.Exit(pgtest.Run(m))
}

// Idp is a fake qits-idp supporting discovery, JWKS, client_credentials, introspection, and token exchange.
type Idp struct {
	URL string
	key *rsa.PrivateKey

	mu            sync.Mutex
	opaqueTokens  map[string]string // opaque token -> JWT
	refuseExch    bool
	exchangeCalls atomic.Int32
}

// NewIdp starts a fake IdP server for t.
func NewIdp(t testing.TB) *Idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &Idp{
		key:          key,
		opaqueTokens: make(map[string]string),
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	idp.URL = srv.URL + "/idp"

	mux.HandleFunc("GET /idp/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":         idp.URL,
			"jwks_uri":       idp.URL + "/jwks",
			"token_endpoint": idp.URL + "/token",
		})
	})
	mux.HandleFunc("GET /idp/jwks", func(w http.ResponseWriter, r *http.Request) {
		e := big.NewInt(int64(key.E)).Bytes()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}}})
	})
	mux.HandleFunc("POST /idp/api/tokens/introspect", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		idp.mu.Lock()
		jwtTok, ok := idp.opaqueTokens[body.Token]
		idp.mu.Unlock()
		if !ok {
			http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken": jwtTok,
			"expiresIn":   3600,
		})
	})
	mux.HandleFunc("POST /idp/token", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(raw))
		grantType := vals.Get("grant_type")
		switch grantType {
		case "client_credentials":
			tok := idp.Mint(t, []string{"qits:system", "clients/dev-qits-egress-goservice"}, map[string]any{
				"sub": "dev-qits-egress-goservice",
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": tok,
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case "urn:ietf:params:oauth:grant-type:token-exchange":
			idp.exchangeCalls.Add(1)
			idp.mu.Lock()
			refuse := idp.refuseExch
			idp.mu.Unlock()
			if refuse {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			subj := vals.Get("subject_token")
			if subj == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			exTok := idp.Mint(t, []string{"qits:agent"}, map[string]any{
				"sub": "exchanged-subject",
				"act": map[string]any{"sub": "dev-qits-egress-goservice"},
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": exTok,
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	return idp
}

// Mint signs a real RS256 bearer with roles and optional claim overrides.
func (i *Idp) Mint(t testing.TB, roles []string, claims map[string]any) string {
	t.Helper()
	c := jwt.MapClaims{
		"iss":    i.URL,
		"aud":    auth.Audience,
		"sub":    "dev-qits-deployments",
		"exp":    time.Now().Add(time.Hour).Unix(),
		"iat":    time.Now().Unix(),
		"groups": roles,
	}
	for k, v := range claims {
		c[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// RegisterOpaque maps an opaque qits_tok_ value to a minted JWT.
func (i *Idp) RegisterOpaque(opaque, jwtStr string) {
	i.mu.Lock()
	i.opaqueTokens[opaque] = jwtStr
	i.mu.Unlock()
}

// SetRefuseExchange toggles whether token exchanges return 400.
func (i *Idp) SetRefuseExchange(refuse bool) {
	i.mu.Lock()
	i.refuseExch = refuse
	i.mu.Unlock()
}

// ExchangeCalls returns how many token exchanges were requested.
func (i *Idp) ExchangeCalls() int32 { return i.exchangeCalls.Load() }

// TestCA is an in-process ECDSA CA for leaf and workload certificates in tests.
type TestCA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	Key     *ecdsa.PrivateKey
	Pool    *x509.CertPool
	serial  atomic.Int64
}

// NewTestCA creates a self-signed EC P-256 CA certificate.
func NewTestCA(t testing.TB) *TestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "qits-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ca := &TestCA{Cert: cert, CertPEM: certPEM, Key: key, Pool: pool}
	ca.serial.Store(100)
	return ca
}

// Issue implements tlsleaf.Issuer by signing a real EC P-256 leaf for host.
func (ca *TestCA) Issue(_ context.Context, host string) (*tlsleaf.Leaf, error) {
	key, _, err := tlsleaf.GenerateCSR(host)
	if err != nil {
		return nil, err
	}
	ser := ca.serial.Add(1)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ser),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chainPEM := string(leafPEM) + string(ca.CertPEM)
	return tlsleaf.ParseAndCheck(host, key, chainPEM, big.NewInt(ser).Text(16))
}

// Database creates an isolated schema in pgtest's embedded Postgres and runs migrations.Apply on it.
func Database(t testing.TB) *db.Pool {
	t.Helper()
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := db.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

// Options customises Start.
type Options struct {
	Secrets         map[string]string
	AgyClientID     string
	AgyClientSecret string
	PlatformOrigin  string
	AllowPlainHTTP  bool
	ClaudeTokenURL  string
	AgyTokenURL     string
	PassthroughNet  proxy.PassthroughNetwork
	UpstreamTLS     *tls.Config
	ClaudeDialer    proxy.ClaudeDialer
	AgyDialer       proxy.ClaudeDialer
	VoiceMediaHub   *proxy.VoiceMediaHub
	WorkloadTLS     proxy.WorkloadCertProvider
	ProbeTransport  http.RoundTripper
	IssueDesk       secrets.IssueDesk
	IssuesEnabled   bool
	Domain          string
	Now             func() time.Time
	// CredentialWriter is the client that may write the model logins; "dev-qits-workspaces" when empty.
	CredentialWriter string
	// Log takes everything the service logs, in place of stderr or nothing.
	Log *slog.Logger
}

// Env is a running in-process test instance of qits-egress-goservice.
type Env struct {
	URL            string
	Pool           *db.Pool
	Repo           *store.Repository
	Idp            *Idp
	CA             *TestCA
	Grants         *grants.Index
	ClaudeCreds    *claude.Credentials
	ClaudeQuotas   *claude.QuotaTracker
	AgyCreds       *agy.Credentials
	AgyClientCreds *agy.ClientCredentials
	Secrets        *secrets.Manager
	SecretRegistry *secretreg.Registry
	Leaves         *tlsleaf.Manager
	Proxy          *proxy.EgressProxy
	VoiceMediaHub  *proxy.VoiceMediaHub
	Handler        api.Handler
}

// Start boots the full server (Postgres, fake IdP, CA, management API + ingress, proxy 8081 + 8443).
func Start(t testing.TB, opts Options) *Env {
	t.Helper()
	pool := Database(t)
	repo := store.NewRepository(pool)
	idp := NewIdp(t)
	ca := NewTestCA(t)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if opts.Log != nil {
		log = opts.Log
	}
	credentialWriter := opts.CredentialWriter
	if credentialWriter == "" {
		credentialWriter = "dev-qits-workspaces"
	}

	platformOrigin := opts.PlatformOrigin
	if platformOrigin == "" {
		platformOrigin = "https://{label}.qits.example.test"
	}
	grantIdx := grants.NewIndex(grants.Options{
		Repo:           repo,
		PlatformOrigin: platformOrigin,
		AllowPlainHTTP: opts.AllowPlainHTTP,
		RefreshEvery:   time.Hour,
		Log:            log,
	})

	secretRegistry := secretreg.NewRegistry()

	claudeHosts := proxy.NewClaudeHosts([]string{"api.anthropic.com", "platform.claude.com", "claude.ai"})
	claudeURL := opts.ClaudeTokenURL
	if claudeURL == "" {
		claudeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "rotated-access-token",
				"refresh_token": "rotated-refresh-token",
				"expires_in":    7200,
				"scope":         "user:inference",
			})
		}))
		t.Cleanup(claudeSrv.Close)
		claudeURL = claudeSrv.URL + "/v1/oauth/token"
	}
	claudeCreds := claude.NewCredentials(claude.Options{
		Repo: repo,
		Endpoint: &claude.TokenEndpoint{
			URL:      claudeURL,
			ClientID: "test-claude-client",
			Timeout:  5 * time.Second,
		},
		RefreshCheck:  time.Hour,
		RefreshMargin: 60 * time.Minute,
		RereadEvery:   time.Hour,
		Now:           opts.Now,
		Log:           log,
	})
	claudeCredsHandle := secretreg.Register(
		secretRegistry,
		claudeCreds,
		claude.NewSecretProvider(claudeCreds, claudeHosts.Hosts(), 168*time.Hour),
	)
	claudeQuotas := claude.NewQuotaTracker(claude.QuotaOptions{
		Creds: claudeCredsHandle,
		Now:   opts.Now,
		Log:   log,
	})

	agyHosts := proxy.NewAgyHosts(strings.Split(config.DefaultAgyHosts, ","))
	agyURL := opts.AgyTokenURL
	if agyURL == "" {
		agySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "rotated-agy-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		}))
		t.Cleanup(agySrv.Close)
		agyURL = agySrv.URL + "/token"
	}
	agyClientID := opts.AgyClientID
	if agyClientID == "" {
		agyClientID = "test-agy-client"
	}
	agyClientSecret := opts.AgyClientSecret
	if agyClientSecret == "" {
		agyClientSecret = "test-agy-secret"
	}
	agyClientCreds := agy.NewClientCredentials(agyClientID, agyClientSecret)
	agyClientHandle := secretreg.Register(
		secretRegistry,
		agyClientCreds,
		agy.NewClientSecretProvider(agyClientCreds, "qits-egress-goservice", "dev"),
	)
	agyCreds := agy.NewCredentials(agy.Options{
		Repo: repo,
		Endpoint: &agy.TokenEndpoint{
			URL:         agyURL,
			Credentials: agyClientHandle,
			Timeout:     5 * time.Second,
		},
		RefreshCheck:  time.Hour,
		RefreshMargin: 10 * time.Minute,
		RereadEvery:   time.Hour,
		Now:           opts.Now,
		Log:           log,
	})
	agyCredsHandle := secretreg.Register(
		secretRegistry,
		agyCreds,
		agy.NewSecretProvider(agyCreds, agyHosts.Hosts()),
	)

	leafMgr := tlsleaf.NewManager(tlsleaf.ManagerOptions{
		Issuer:        ca,
		InlineTimeout: 5 * time.Second,
		Log:           log,
	})

	validator := &auth.Validator{IdpURL: idp.URL}
	client := &auth.ClientCredentials{
		TokenURL:     idp.URL + "/token",
		ClientID:     "dev-qits-egress-goservice",
		ClientSecret: "test-secret",
	}
	normalizer := &auth.Normalizer{
		Validator: validator,
		Client:    client,
		IdpURL:    idp.URL,
		Domain:    "example.test",
		Log:       log,
	}
	callerID := identity.NewCallerIdentity(normalizer, "dev")
	platformBearers := identity.NewPlatformBearers(identity.PlatformBearersOptions{
		IdpURL:       idp.URL,
		ClientID:     "dev-qits-egress-goservice",
		ClientSecret: "test-secret",
		Timeout:      5 * time.Second,
	})
	forwards := proxy.NewForwardedCallers()
	voiceMediaHub := opts.VoiceMediaHub
	if voiceMediaHub == nil {
		voiceMediaHub = &proxy.VoiceMediaHub{}
	}
	if voiceMediaHub.Repo == nil {
		voiceMediaHub.Repo = repo
	}
	pt := proxy.NewPassthrough(true, []int{443}, []int{80}, "qits.example.test", opts.PassthroughNet)
	secretStore := proxy.NewSecretStore(opts.Secrets)
	domain := opts.Domain
	if domain == "" {
		domain = "example.test"
	}
	secretMgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:          repo,
		Grants:        grantIdx,
		Secrets:       secretStore,
		Prober:        secrets.NewProber(opts.ProbeTransport),
		Desk:          opts.IssueDesk,
		Domain:        domain,
		IssuesEnabled: opts.IssuesEnabled,
		FlushInterval: 50 * time.Millisecond,
		Now:           opts.Now,
		Log:           log,
	})
	secretsHandle := secretreg.Register(secretRegistry, secretStore, secretMgr)

	egressProxy := proxy.New(proxy.Options{
		Grants:           grantIdx,
		Identity:         callerID,
		PlatformBearers:  platformBearers,
		Secrets:          secretsHandle,
		SecretObserver:   secretMgr.Observer(),
		Leaves:           leafMgr,
		ClaudeHosts:      claudeHosts,
		ClaudeCreds:      claudeCredsHandle,
		ClaudeQuotas:     claudeQuotas,
		AgyHosts:         agyHosts,
		AgyCreds:         agyCredsHandle,
		Passthrough:      pt,
		Forwards:         forwards,
		VoiceMedia:       voiceMediaHub,
		ProxyAddr:        "127.0.0.1:0",
		InterceptionAddr: "127.0.0.1:0",
		TLSProxyEnabled:  opts.WorkloadTLS != nil,
		TLSProxyAddr:     "127.0.0.1:0",
		TLSProxyCheck:    50 * time.Millisecond,
		WorkloadTLS:      opts.WorkloadTLS,
		UpstreamTLS:      opts.UpstreamTLS,
		ClaudeDialer:     opts.ClaudeDialer,
		AgyDialer:        opts.AgyDialer,
		AuditLogger:      log,
		Log:              log,
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := egressProxy.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(egressProxy.Close)

	forwardDoor := &proxy.ForwardDoor{
		Identity:    callerID,
		Forwards:    forwards,
		InFlight:    egressProxy.InFlight(),
		ProxyPort:   egressProxy.ProxyPort,
		AuditLogger: log,
	}
	voiceMediaDoor := &proxy.VoiceMediaDoor{
		Identity:    callerID,
		Hub:         voiceMediaHub,
		InFlight:    egressProxy.InFlight(),
		AuditLogger: log,
		Log:         log,
	}

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)

	h := api.Handler{
		Repo:             repo,
		Grants:           grantIdx,
		ClaudeCreds:      claudeCreds,
		ClaudeQuotas:     claudeQuotas,
		AgyCreds:         agyCreds,
		Secrets:          secretMgr,
		SecretRegistry:   secretRegistry,
		ForwardDoor:      forwardDoor,
		VoiceMediaDoor:   voiceMediaDoor,
		Validator:        validator,
		Probes:           &probes,
		Publisher:        "dev-qits-deployments",
		CredentialWriter: credentialWriter,
		Environment:      "dev",
		Log:              log,
	}
	wrapped := ingress.Wrap(api.New(h), ingress.Options{
		Gate:   normalizer,
		CORS:   true,
		Domain: "example.test",
	})
	srv := httptest.NewServer(wrapped)
	t.Cleanup(srv.Close)

	return &Env{
		URL:            srv.URL,
		Pool:           pool,
		Repo:           repo,
		Idp:            idp,
		CA:             ca,
		Grants:         grantIdx,
		ClaudeCreds:    claudeCreds,
		ClaudeQuotas:   claudeQuotas,
		AgyCreds:       agyCreds,
		AgyClientCreds: agyClientCreds,
		Secrets:        secretMgr,
		SecretRegistry: secretRegistry,
		Leaves:         leafMgr,
		Proxy:          egressProxy,
		VoiceMediaHub:  voiceMediaHub,
		Handler:        h,
	}
}

// Request sends an HTTP request to the management test server and returns response + body.
func (e *Env) Request(t testing.TB, method, path, bearer, body string) (*http.Response, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res, string(raw)
}

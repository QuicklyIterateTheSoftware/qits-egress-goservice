// Package config loads and validates qits-egress-goservice's runtime configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultAgyHosts are the hosts Antigravity sends its login to. jetski-webchannel is its Remote
// Control (qits-5327); businessaicode.googleapis.com carries Gemini Live voice for Google
// Workspace / Team / Enterprise accounts (qits-6044).
const DefaultAgyHosts = "oauth2.googleapis.com,daily-cloudcode-pa.googleapis.com,cloudcode-pa.googleapis.com," +
	"aicode.googleapis.com,businessaicode.googleapis.com,www.googleapis.com,jetski-webchannel.googleapis.com"

// Config holds every runtime setting of qits-egress-goservice.
type Config struct {
	Domain          string
	Environment     string
	ApplicationName string

	// Management HTTP/HTTPS listeners (8080 / 443)
	Addr        string
	TLSAddr     string
	IngressTLS  bool
	IngressCORS bool

	// Proxy listeners (8081 plain, 8082 mTLS, 8443 loopback interception)
	ProxyAddr            string
	TLSProxyEnabled      bool
	TLSProxyAddr         string
	TLSProxyOpenCheck    time.Duration
	TLSProxySelfCheck    bool
	TLSProxySelfInterval time.Duration
	TLSProxySelfRetry    time.Duration
	InterceptionAddr     string

	// Database
	DBRetryDeadline time.Duration

	// IdP
	IdpURL              string
	IdpClientID         string
	IdpClientSecret     string
	IdpTimeout          time.Duration
	TokenCacheTTL       time.Duration
	JWKSRefreshCooldown time.Duration
	ClockSkew           time.Duration

	// Grant table & platform routes
	GrantTablePublisher string
	// CredentialWriter is the service client that may write the model logins.
	CredentialWriter string
	GrantsRefresh    time.Duration
	PlatformOrigin   string
	AllowPlainHTTP   bool

	// Certificates & leaves
	CertificatesURL          string
	LeafRenewFraction        float64
	LeafConcurrency          int
	LeafBackoffMin           time.Duration
	LeafBackoffMax           time.Duration
	LeafTimeout              time.Duration
	LeafCheckInterval        time.Duration
	TLSSelfCheckEnabled      bool
	TLSSelfCheckAnchorsEvery time.Duration
	WorkloadCertEnabled      bool

	// Passthrough
	PassthroughEnabled      bool
	PassthroughConnectPorts []int
	PassthroughHTTPPorts    []int
	PassthroughPlatformDom  string
	PassthroughPublicDom    string // empty switches the public-ingress rule off
	PassthroughPublicPorts  []int

	// Claude hosts & credential refresh
	ClaudeHosts         []string
	ClaudeTokenURL      string
	ClaudeClientID      string
	ClaudeRefreshCheck  time.Duration
	ClaudeRefreshMargin time.Duration
	ClaudeReread        time.Duration
	ClaudeTimeout       time.Duration
	VoiceMediaPort      int

	// Antigravity (AGY) hosts & credential refresh (qits-5265)
	AgyHosts         []string
	AgyTokenURL      string
	AgyClientID      string
	AgyClientSecret  string
	AgyRefreshCheck  time.Duration
	AgyRefreshMargin time.Duration
	AgyReread        time.Duration
	AgyTimeout       time.Duration

	// Secret observation, probing & issue filing (qits-5777)
	ProjectsURL            string
	SecretIssuesEnabled    bool
	SecretIssuesProject    string
	SecretRefusedThreshold int
	SecretIssueConfirm     time.Duration
	SecretExpiryWarning    time.Duration
	SecretIssuesSweep      time.Duration
	SecretOpenIssueProbe   time.Duration

	// Shutdown
	ShutdownDelay   time.Duration
	ShutdownTimeout time.Duration
	ShutdownLinger  time.Duration
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	var missing []string
	req := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}
	domain := req("QITS_DOMAIN")
	req("QITS_RESOURCE_DB_URL")
	clientID := req("QITS_RESOURCE_IDP_CLIENT_ID")
	clientSecret := req("QITS_RESOURCE_IDP_CLIENT_SECRET")
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("config: missing required environment variables: %s", strings.Join(missing, ", "))
	}

	env := getEnv("QITS_ENVIRONMENT", "dev")
	appName := getEnv("QITS_EGRESS_APPLICATION", "qits-egress-goservice")

	idpURL := getEnv("QITS_RESOURCE_IDP_URL", "https://idp.qits."+domain+"/idp")
	if v := strings.TrimSpace(os.Getenv("QITS_EGRESS_IDP_URL")); v != "" {
		idpURL = v
	}

	var errs []error
	dur := func(key string, def time.Duration) time.Duration {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return def
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", key, raw, err))
			return def
		}
		return d
	}
	boolEnv := func(key string, def bool) bool {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return def
		}
		b, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", key, raw, err))
			return def
		}
		return b
	}
	intEnv := func(key string, def int) int {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return def
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", key, raw, err))
			return def
		}
		return n
	}
	floatEnv := func(key string, def float64) float64 {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return def
		}
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", key, raw, err))
			return def
		}
		return f
	}
	portsEnv := func(key string, def []int) []int {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return def
		}
		var out []int
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				errs = append(errs, fmt.Errorf("%s: invalid port %q", key, part))
				continue
			}
			out = append(out, p)
		}
		return out
	}

	// Set but empty switches the rule off, so getEnv's fallback must not apply.
	publicDomain, ok := os.LookupEnv("QITS_EGRESS_PASSTHROUGH_PUBLIC_DOMAIN")
	if !ok {
		publicDomain = "public." + domain
	}

	hostsRaw := getEnv("QITS_EGRESS_CLAUDE_HOSTS", "api.anthropic.com,platform.claude.com,claude.ai")
	var claudeHosts []string
	for _, h := range strings.Split(hostsRaw, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			claudeHosts = append(claudeHosts, h)
		}
	}

	agyHostsRaw := getEnv("QITS_EGRESS_AGY_HOSTS", DefaultAgyHosts)
	var agyHosts []string
	for _, h := range strings.Split(agyHostsRaw, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			agyHosts = append(agyHosts, h)
		}
	}
	agyClientID := getEnv("QITS_EGRESS_AGY_CLIENT_ID", os.Getenv("QITS_EGRESS_SECRET_AGY_CLIENT_ID"))
	agyClientSecret := getEnv("QITS_EGRESS_AGY_CLIENT_SECRET", os.Getenv("QITS_EGRESS_SECRET_AGY_CLIENT_SECRET"))

	voiceMediaPort := intEnv("QITS_EGRESS_VOICE_MEDIA_PORT", 3129)
	if voiceMediaPort < 1 || voiceMediaPort > 65535 {
		errs = append(errs, fmt.Errorf("QITS_EGRESS_VOICE_MEDIA_PORT: invalid port %d", voiceMediaPort))
	}

	cfg := Config{
		Domain:          domain,
		Environment:     env,
		ApplicationName: appName,

		Addr:        getEnv("QITS_HTTP_ADDR", ":8080"),
		TLSAddr:     getEnv("QITS_HTTPS_ADDR", ":443"),
		IngressTLS:  boolEnv("QITS_INGRESS_TLS_ENABLED", true),
		IngressCORS: boolEnv("QITS_INGRESS_CORS_ENABLED", true),

		ProxyAddr:            getEnv("QITS_EGRESS_PROXY_ADDR", ":8081"),
		TLSProxyEnabled:      boolEnv("QITS_EGRESS_TLS_PROXY_ENABLED", true),
		TLSProxyAddr:         getEnv("QITS_EGRESS_TLS_PROXY_ADDR", ":8082"),
		TLSProxyOpenCheck:    dur("QITS_EGRESS_TLS_PROXY_OPEN_CHECK", 5*time.Second),
		TLSProxySelfCheck:    boolEnv("QITS_EGRESS_TLS_PROXY_SELF_CHECK_ENABLED", true),
		TLSProxySelfInterval: dur("QITS_EGRESS_TLS_PROXY_SELF_CHECK_INTERVAL", time.Hour),
		TLSProxySelfRetry:    dur("QITS_EGRESS_TLS_PROXY_SELF_CHECK_RETRY", time.Minute),
		InterceptionAddr:     getEnv("QITS_EGRESS_TLS_ADDR", "127.0.0.1:8443"),

		DBRetryDeadline: dur("QITS_DB_RETRY_DEADLINE", 15*time.Second),

		IdpURL:              strings.TrimRight(idpURL, "/"),
		IdpClientID:         clientID,
		IdpClientSecret:     clientSecret,
		IdpTimeout:          dur("QITS_EGRESS_IDP_TIMEOUT", 5*time.Second),
		TokenCacheTTL:       dur("QITS_EGRESS_IDP_TOKEN_CACHE_TTL", 15*time.Second),
		JWKSRefreshCooldown: dur("QITS_EGRESS_IDP_JWKS_REFRESH_COOLDOWN", 10*time.Second),
		ClockSkew:           dur("QITS_EGRESS_IDP_CLOCK_SKEW", 30*time.Second),

		GrantTablePublisher: getEnv("QITS_EGRESS_GRANT_TABLE_PUBLISHER", env+"-qits-deployments-goservice"),
		CredentialWriter:    getEnv("QITS_EGRESS_CREDENTIAL_WRITER", env+"-qits-workspaces-goservice"),
		GrantsRefresh:       dur("QITS_EGRESS_GRANTS_REFRESH", 5*time.Second),
		PlatformOrigin:      getEnv("QITS_EGRESS_PLATFORM_ORIGIN", "https://{label}.qits."+domain),
		AllowPlainHTTP:      boolEnv("QITS_EGRESS_ALLOW_PLAIN_HTTP", false),

		CertificatesURL:          strings.TrimRight(getEnv("QITS_EGRESS_CERTIFICATES_URL", "https://certificates.qits."+domain+"/certificates"), "/"),
		LeafRenewFraction:        floatEnv("QITS_EGRESS_LEAVES_RENEW_FRACTION", 0.6667),
		LeafConcurrency:          intEnv("QITS_EGRESS_LEAVES_CONCURRENCY", 4),
		LeafBackoffMin:           dur("QITS_EGRESS_LEAVES_BACKOFF_MIN", 30*time.Second),
		LeafBackoffMax:           dur("QITS_EGRESS_LEAVES_BACKOFF_MAX", 10*time.Minute),
		LeafTimeout:              dur("QITS_EGRESS_LEAVES_TIMEOUT", 10*time.Second),
		LeafCheckInterval:        dur("QITS_EGRESS_LEAVES_CHECK_INTERVAL", 5*time.Second),
		TLSSelfCheckEnabled:      boolEnv("QITS_EGRESS_TLS_SELF_CHECK_ENABLED", true),
		TLSSelfCheckAnchorsEvery: dur("QITS_EGRESS_TLS_SELF_CHECK_ANCHORS_INTERVAL", 10*time.Minute),
		WorkloadCertEnabled:      boolEnv("QITS_WORKLOAD_CERTIFICATE_ENABLED", true),

		PassthroughEnabled:      boolEnv("QITS_EGRESS_PASSTHROUGH_ENABLED", true),
		PassthroughConnectPorts: portsEnv("QITS_EGRESS_PASSTHROUGH_CONNECT_PORTS", []int{443}),
		PassthroughHTTPPorts:    portsEnv("QITS_EGRESS_PASSTHROUGH_HTTP_PORTS", []int{80}),
		PassthroughPlatformDom:  strings.ToLower(strings.TrimSpace(getEnv("QITS_EGRESS_PASSTHROUGH_PLATFORM_DOMAIN", "qits."+domain))),
		PassthroughPublicDom:    strings.ToLower(strings.TrimSpace(publicDomain)),
		PassthroughPublicPorts:  portsEnv("QITS_EGRESS_PASSTHROUGH_PUBLIC_PORTS", []int{8443}),

		ClaudeHosts:         claudeHosts,
		ClaudeTokenURL:      getEnv("QITS_EGRESS_CLAUDE_TOKEN_URL", "https://platform.claude.com/v1/oauth/token"),
		ClaudeClientID:      getEnv("QITS_EGRESS_CLAUDE_CLIENT_ID", "9d1c250a-e61b-44d9-88ed-5944d1962f5e"),
		ClaudeRefreshCheck:  dur("QITS_EGRESS_CLAUDE_REFRESH_CHECK", 5*time.Minute),
		ClaudeRefreshMargin: dur("QITS_EGRESS_CLAUDE_REFRESH_MARGIN", 60*time.Minute),
		ClaudeReread:        dur("QITS_EGRESS_CLAUDE_REREAD", 30*time.Second),
		ClaudeTimeout:       dur("QITS_EGRESS_CLAUDE_TIMEOUT", 30*time.Second),
		VoiceMediaPort:      voiceMediaPort,

		AgyHosts:         agyHosts,
		AgyTokenURL:      getEnv("QITS_EGRESS_AGY_TOKEN_URL", "https://oauth2.googleapis.com/token"),
		AgyClientID:      strings.TrimSpace(agyClientID),
		AgyClientSecret:  strings.TrimSpace(agyClientSecret),
		AgyRefreshCheck:  dur("QITS_EGRESS_AGY_REFRESH_CHECK", 2*time.Minute),
		AgyRefreshMargin: dur("QITS_EGRESS_AGY_REFRESH_MARGIN", 10*time.Minute),
		AgyReread:        dur("QITS_EGRESS_AGY_REREAD", 30*time.Second),
		AgyTimeout:       dur("QITS_EGRESS_AGY_TIMEOUT", 30*time.Second),

		ProjectsURL:            strings.TrimRight(getEnv("QITS_EGRESS_PROJECTS_URL", "https://projects.qits."+domain+"/projects"), "/"),
		SecretIssuesEnabled:    boolEnv("QITS_EGRESS_SECRET_ISSUES_ENABLED", true),
		SecretIssuesProject:    getEnv("QITS_EGRESS_SECRET_ISSUES_PROJECT", "qits"),
		SecretRefusedThreshold: intEnv("QITS_EGRESS_SECRET_REFUSED_THRESHOLD", 3),
		SecretIssueConfirm:     dur("QITS_EGRESS_SECRET_ISSUE_CONFIRM", 5*time.Minute),
		SecretExpiryWarning:    dur("QITS_EGRESS_SECRET_EXPIRY_WARNING", 168*time.Hour),
		SecretIssuesSweep:      dur("QITS_EGRESS_SECRET_ISSUES_SWEEP", 5*time.Minute),
		SecretOpenIssueProbe:   dur("QITS_EGRESS_SECRET_OPEN_ISSUE_PROBE", 15*time.Minute),

		ShutdownDelay:   dur("QITS_EGRESS_SHUTDOWN_DELAY", 10*time.Second),
		ShutdownTimeout: dur("QITS_EGRESS_SHUTDOWN_TIMEOUT", 5*time.Minute),
		ShutdownLinger:  dur("QITS_EGRESS_SHUTDOWN_LINGER", 10*time.Second),
	}

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func getEnv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

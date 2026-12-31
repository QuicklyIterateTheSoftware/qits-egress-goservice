package config

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func configEnvRequired(t *testing.T) {
	t.Helper()
	t.Setenv("QITS_DOMAIN", "wohlben.eu")
	t.Setenv("QITS_RESOURCE_DB_URL", "jdbc:postgresql://localhost:5432/egress")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-egress-goservice")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "secret")
	for _, k := range []string{
		"QITS_ENVIRONMENT", "QITS_RESOURCE_IDP_URL", "QITS_EGRESS_IDP_URL", "QITS_EGRESS_CLAUDE_HOSTS",
		"QITS_INGRESS_TLS_ENABLED", "QITS_EGRESS_LEAVES_CONCURRENCY", "QITS_EGRESS_LEAVES_RENEW_FRACTION",
		"QITS_EGRESS_PASSTHROUGH_CONNECT_PORTS", "QITS_EGRESS_PASSTHROUGH_HTTP_PORTS",
		"QITS_EGRESS_PASSTHROUGH_PUBLIC_PORTS", "QITS_EGRESS_SECRET_ISSUES_ENABLED",
		"QITS_EGRESS_CREDENTIAL_WRITER", "QITS_EGRESS_VOICE_MEDIA_PORT",
	} {
		t.Setenv(k, "")
	}
	// Empty means off for this one, so it has to be unset; Setenv first restores it afterwards.
	t.Setenv("QITS_EGRESS_PASSTHROUGH_PUBLIC_DOMAIN", "")
	os.Unsetenv("QITS_EGRESS_PASSTHROUGH_PUBLIC_DOMAIN")
}

// The deployer's environment (NativeConfigResolutionTest's DEPLOYER) resolves to the defaults
// the service relies on: the direct-ingress TLS listener on 443, CORS on, the platform URLs
// derived from QITS_DOMAIN.
func TestConfigDeployerDefaults(t *testing.T) {
	configEnvRequired(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string][2]any{
		"Domain":                 {cfg.Domain, "wohlben.eu"},
		"Environment":            {cfg.Environment, "dev"},
		"ApplicationName":        {cfg.ApplicationName, "qits-egress-goservice"},
		"IngressTLS":             {cfg.IngressTLS, true},
		"IngressCORS":            {cfg.IngressCORS, true},
		"IdpURL":                 {cfg.IdpURL, "https://idp.qits.wohlben.eu/idp"},
		"PlatformOrigin":         {cfg.PlatformOrigin, "https://{label}.qits.wohlben.eu"},
		"CertificatesURL":        {cfg.CertificatesURL, "https://certificates.qits.wohlben.eu/certificates"},
		"PassthroughPlatformDom": {cfg.PassthroughPlatformDom, "qits.wohlben.eu"},
		"PassthroughPublicDom":   {cfg.PassthroughPublicDom, "public.wohlben.eu"},
		"PassthroughPublicPorts": {slices.Equal(cfg.PassthroughPublicPorts, []int{8443}), true},
		"LeafConcurrency":        {cfg.LeafConcurrency, 4},
		"LeafRenewFraction":      {cfg.LeafRenewFraction, 0.6667},
		"ClaudeRefreshMargin":    {cfg.ClaudeRefreshMargin, 60 * time.Minute},
		"AllowPlainHTTP":         {cfg.AllowPlainHTTP, false},
		"SecretIssuesEnabled":    {cfg.SecretIssuesEnabled, true},
		"ClaudeHosts":            {strings.Join(cfg.ClaudeHosts, ","), "api.anthropic.com,platform.claude.com,claude.ai"},
		"VoiceMediaPort":         {cfg.VoiceMediaPort, 3129},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %v, want %v", name, c[0], c[1])
		}
	}
}

func TestConfigOverrides(t *testing.T) {
	configEnvRequired(t)
	t.Setenv("QITS_RESOURCE_IDP_URL", "http://dev-qits-idp:8080/idp/")
	t.Setenv("QITS_EGRESS_IDP_URL", "http://127.0.0.1:9/idp/")
	t.Setenv("QITS_EGRESS_CLAUDE_HOSTS", " API.Anthropic.com , ,claude.ai ")
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "false")
	t.Setenv("QITS_EGRESS_LEAVES_CONCURRENCY", "8")
	t.Setenv("QITS_EGRESS_LEAVES_RENEW_FRACTION", "0.5")
	t.Setenv("QITS_EGRESS_PASSTHROUGH_CONNECT_PORTS", "443, ,8443,")
	t.Setenv("QITS_EGRESS_PASSTHROUGH_PUBLIC_DOMAIN", " Open.Example.Test ")
	t.Setenv("QITS_EGRESS_PASSTHROUGH_PUBLIC_PORTS", "8443,9443")
	t.Setenv("QITS_EGRESS_GRANTS_REFRESH", "1500ms")
	t.Setenv("QITS_EGRESS_SECRET_ISSUES_ENABLED", "false")
	t.Setenv("QITS_EGRESS_CREDENTIAL_WRITER", " dev-other-client ")
	t.Setenv("QITS_EGRESS_VOICE_MEDIA_PORT", "4129")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IdpURL != "http://127.0.0.1:9/idp" {
		t.Errorf("QITS_EGRESS_IDP_URL wins and loses its trailing slash: %q", cfg.IdpURL)
	}
	if strings.Join(cfg.ClaudeHosts, ",") != "api.anthropic.com,claude.ai" {
		t.Errorf("claude hosts are lower-cased and blanks dropped: %v", cfg.ClaudeHosts)
	}
	if cfg.GrantsRefresh != 1500*time.Millisecond {
		t.Errorf("duration override: %v", cfg.GrantsRefresh)
	}
	if cfg.CredentialWriter != "dev-other-client" {
		t.Errorf("credential writer override: %q", cfg.CredentialWriter)
	}
	if cfg.IngressTLS {
		t.Error("the setting turns direct ingress off")
	}
	if cfg.LeafConcurrency != 8 || cfg.LeafRenewFraction != 0.5 {
		t.Errorf("numeric overrides: %d %v", cfg.LeafConcurrency, cfg.LeafRenewFraction)
	}
	if len(cfg.PassthroughConnectPorts) != 2 || cfg.PassthroughConnectPorts[0] != 443 || cfg.PassthroughConnectPorts[1] != 8443 {
		t.Errorf("empty port entries are skipped: %v", cfg.PassthroughConnectPorts)
	}
	if cfg.PassthroughPublicDom != "open.example.test" || !slices.Equal(cfg.PassthroughPublicPorts, []int{8443, 9443}) {
		t.Errorf("public ingress override: %q %v", cfg.PassthroughPublicDom, cfg.PassthroughPublicPorts)
	}
	if cfg.SecretIssuesEnabled {
		t.Error("QITS_EGRESS_SECRET_ISSUES_ENABLED=false switches secret issue filing off")
	}
	if cfg.VoiceMediaPort != 4129 {
		t.Errorf("voice media port override: %d", cfg.VoiceMediaPort)
	}
}

func TestConfigEmptyPublicDomainSwitchesTheRuleOff(t *testing.T) {
	configEnvRequired(t)
	for _, v := range []string{"", "  "} {
		t.Setenv("QITS_EGRESS_PASSTHROUGH_PUBLIC_DOMAIN", v)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PassthroughPublicDom != "" {
			t.Errorf("%q: public domain %q, want none", v, cfg.PassthroughPublicDom)
		}
	}
}

func TestConfigInvalidValuesAreAllReported(t *testing.T) {
	configEnvRequired(t)
	bad := map[string]string{
		"QITS_INGRESS_TLS_ENABLED":              "maybe",
		"QITS_EGRESS_LEAVES_CONCURRENCY":        "four",
		"QITS_EGRESS_LEAVES_RENEW_FRACTION":     "two thirds",
		"QITS_EGRESS_PASSTHROUGH_CONNECT_PORTS": "443,https",
		"QITS_EGRESS_PASSTHROUGH_HTTP_PORTS":    "0",
		"QITS_EGRESS_PASSTHROUGH_PUBLIC_PORTS":  "65536",
	}
	for k, v := range bad {
		t.Setenv(k, v)
	}
	_, err := Load()
	if err == nil {
		t.Fatal("invalid values must fail Load")
	}
	for k := range bad {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error does not name %s: %v", k, err)
		}
	}
}

func TestConfigMissingRequiredNamesEveryKey(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "wohlben.eu")
	t.Setenv("QITS_RESOURCE_DB_URL", "")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", " ")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "x")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "QITS_RESOURCE_DB_URL, QITS_RESOURCE_IDP_CLIENT_ID") || strings.Contains(err.Error(), "QITS_DOMAIN") {
		t.Fatalf("expected exactly the missing keys, got %v", err)
	}
}

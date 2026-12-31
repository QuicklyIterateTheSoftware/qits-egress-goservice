package agy

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
)

const (
	ClientSecretProviderID = "agy-oauth-client"
	OAuthSecretProviderID  = "agy-oauth"

	SettingKeyClientID     = "QITS_EGRESS_AGY_CLIENT_ID"
	SettingKeyClientSecret = "QITS_EGRESS_AGY_CLIENT_SECRET"

	agyOAuthTokenHost   = "oauth2.googleapis.com"
	agyManagePath       = "/agent-configuration"
	agyProviderName     = "google"
	agyOAuthDescription = "Managed Antigravity OAuth login held in PostgreSQL and injected on Google Antigravity API requests"
)

// ClientSecretProvider reports the configuration status of QITS_EGRESS_AGY_CLIENT_ID
// and QITS_EGRESS_AGY_CLIENT_SECRET without ever exposing their values.
type ClientSecretProvider struct {
	creds       *ClientCredentials
	application string
	environment string
}

var _ secretreg.SecretProvider = (*ClientSecretProvider)(nil)

// NewClientSecretProvider constructs a SecretProvider for the AGY OAuth2 client credentials.
func NewClientSecretProvider(creds *ClientCredentials, application, environment string) *ClientSecretProvider {
	if strings.TrimSpace(application) == "" {
		application = "qits-egress-goservice"
	}
	if strings.TrimSpace(environment) == "" {
		environment = "dev"
	}
	return &ClientSecretProvider{
		creds:       creds,
		application: strings.TrimSpace(application),
		environment: strings.TrimSpace(environment),
	}
}

func (p *ClientSecretProvider) ProviderID() string { return ClientSecretProviderID }
func (p *ClientSecretProvider) Kind() secretreg.Kind {
	return secretreg.KindOAuthClientSecret
}

func (p *ClientSecretProvider) Inventory(_ context.Context, projectFilter string) ([]secretreg.Entry, error) {
	if strings.TrimSpace(projectFilter) != "" {
		return nil, nil
	}
	clientID, clientSecret := p.creds.Pair()
	return []secretreg.Entry{
		p.buildEntry("AGY_CLIENT_ID", SettingKeyClientID, clientID != "",
			"Google OAuth2 client ID used to refresh the held Antigravity login"),
		p.buildEntry("AGY_CLIENT_SECRET", SettingKeyClientSecret, clientSecret != "",
			"Google OAuth2 client secret used to refresh the held Antigravity login"),
	}, nil
}

func (p *ClientSecretProvider) buildEntry(name, settingKey string, configured bool, description string) secretreg.Entry {
	status := secretreg.StatusMissing
	if configured {
		status = secretreg.StatusOK
	}
	prov := agyProviderName
	desc := description
	return secretreg.Entry{
		Name:        name,
		ShortName:   name,
		Kind:        secretreg.KindOAuthClientSecret,
		Testable:    false,
		SettingKey:  settingKey,
		Command:     fmt.Sprintf("qits deployments settings set --application %s --environment %s --key %s --secret", p.application, p.environment, settingKey),
		Configured:  configured,
		Status:      status,
		Routes:      []secretreg.Route{},
		Hosts:       []string{agyOAuthTokenHost},
		Provider:    &prov,
		Description: &desc,
		Permissions: []string{},
	}
}

// SecretProvider reports value-free status and metadata of the PostgreSQL-held
// Antigravity OAuth login (egress_agy_credential, singleton id=1).
type SecretProvider struct {
	creds *Credentials
	hosts []string
}

var _ secretreg.SecretProvider = (*SecretProvider)(nil)

// NewSecretProvider constructs a SecretProvider for the managed Antigravity OAuth login.
func NewSecretProvider(creds *Credentials, hosts []string) *SecretProvider {
	cleaned := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			cleaned = append(cleaned, h)
		}
	}
	sort.Strings(cleaned)
	return &SecretProvider{
		creds: creds,
		hosts: cleaned,
	}
}

func (p *SecretProvider) ProviderID() string   { return OAuthSecretProviderID }
func (p *SecretProvider) Kind() secretreg.Kind { return secretreg.KindHarnessOAuth }

func (p *SecretProvider) Inventory(ctx context.Context, projectFilter string) ([]secretreg.Entry, error) {
	if strings.TrimSpace(projectFilter) != "" {
		return nil, nil
	}
	managePath := agyManagePath
	prov := agyProviderName
	desc := agyOAuthDescription
	hosts := append([]string(nil), p.hosts...)
	if hosts == nil {
		hosts = []string{}
	}
	entry := secretreg.Entry{
		Name:        "AGY_OAUTH",
		ShortName:   "agy",
		Kind:        secretreg.KindHarnessOAuth,
		Testable:    false,
		ManagePath:  &managePath,
		Configured:  false,
		Status:      secretreg.StatusMissing,
		Routes:      []secretreg.Route{},
		Hosts:       hosts,
		Provider:    &prov,
		Description: &desc,
		Permissions: []string{},
	}
	if p.creds == nil || p.creds.repo == nil {
		return []secretreg.Entry{entry}, nil
	}
	held, err := p.creds.repo.HeldAgyCredential(ctx)
	if err != nil {
		return nil, err
	}
	if held == nil {
		return []secretreg.Entry{entry}, nil
	}

	now := p.creds.Now()
	exp := held.ExpiresAt.UTC()
	entry.Configured = true
	entry.ExpiresAt = &exp
	if held.LastRefreshAt != nil {
		t := held.LastRefreshAt.UTC()
		entry.LastRefreshAt = &t
	}
	if held.LastRefreshError != nil {
		e := *held.LastRefreshError
		entry.LastRefreshError = &e
	}
	if held.IDTokenEmail != nil && strings.TrimSpace(*held.IDTokenEmail) != "" {
		lbl := strings.TrimSpace(*held.IDTokenEmail)
		entry.AccountLabel = &lbl
	} else if held.AuthMethod != nil && strings.TrimSpace(*held.AuthMethod) != "" {
		lbl := strings.TrimSpace(*held.AuthMethod)
		entry.AccountLabel = &lbl
	}

	switch {
	case !Usable(&exp, held.LastRefreshError, now):
		entry.Status = secretreg.StatusRefused
	case held.LastRefreshError != nil && strings.TrimSpace(*held.LastRefreshError) != "":
		entry.Status = secretreg.StatusExpiring
	default:
		entry.Status = secretreg.StatusOK
	}
	return []secretreg.Entry{entry}, nil
}

// Keep time imported cleanly even if helpers evolve.
var _ time.Time

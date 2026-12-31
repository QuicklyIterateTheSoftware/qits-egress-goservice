package claude

import (
	"context"
	"sort"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
)

const (
	OAuthSecretProviderID  = "claude-oauth"
	claudeManagePath       = "/agent-configuration"
	claudeProviderName     = "anthropic"
	claudeOAuthDescription = "Managed Claude Code OAuth login held in PostgreSQL and injected on Anthropic API requests"
	defaultExpiryWarning   = 168 * time.Hour
)

// SecretProvider reports value-free status and metadata of the PostgreSQL-held
// Claude OAuth login (egress_claude_credential, singleton id=1).
type SecretProvider struct {
	creds         *Credentials
	hosts         []string
	expiryWarning time.Duration
}

var _ secretreg.SecretProvider = (*SecretProvider)(nil)

// NewSecretProvider constructs a SecretProvider for the managed Claude OAuth login.
func NewSecretProvider(creds *Credentials, hosts []string, expiryWarning time.Duration) *SecretProvider {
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
	if expiryWarning <= 0 {
		expiryWarning = defaultExpiryWarning
	}
	return &SecretProvider{
		creds:         creds,
		hosts:         cleaned,
		expiryWarning: expiryWarning,
	}
}

func (p *SecretProvider) ProviderID() string   { return OAuthSecretProviderID }
func (p *SecretProvider) Kind() secretreg.Kind { return secretreg.KindHarnessOAuth }

func (p *SecretProvider) Inventory(ctx context.Context, projectFilter string) ([]secretreg.Entry, error) {
	if strings.TrimSpace(projectFilter) != "" {
		return nil, nil
	}
	managePath := claudeManagePath
	prov := claudeProviderName
	desc := claudeOAuthDescription
	hosts := append([]string(nil), p.hosts...)
	if hosts == nil {
		hosts = []string{}
	}
	entry := secretreg.Entry{
		Name:        "CLAUDE_OAUTH",
		ShortName:   "claude",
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
	held, err := p.creds.repo.HeldClaudeCredential(ctx)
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
	if held.RefreshExpiresAt != nil {
		t := held.RefreshExpiresAt.UTC()
		entry.RefreshExpiresAt = &t
	}
	if held.LastRefreshAt != nil {
		t := held.LastRefreshAt.UTC()
		entry.LastRefreshAt = &t
	}
	if held.LastRefreshError != nil {
		e := *held.LastRefreshError
		entry.LastRefreshError = &e
	}
	if held.SubscriptionType != nil && strings.TrimSpace(*held.SubscriptionType) != "" {
		lbl := strings.TrimSpace(*held.SubscriptionType)
		entry.AccountLabel = &lbl
	}
	if scopes := strings.Fields(held.Scopes); len(scopes) > 0 {
		entry.Permissions = scopes
	}

	switch {
	case !Usable(&exp, held.LastRefreshError, now):
		entry.Status = secretreg.StatusRefused
	case held.LastRefreshError != nil && strings.TrimSpace(*held.LastRefreshError) != "":
		entry.Status = secretreg.StatusExpiring
	case held.RefreshExpiresAt != nil && held.RefreshExpiresAt.Sub(now) <= p.expiryWarning:
		entry.Status = secretreg.StatusExpiring
	default:
		entry.Status = secretreg.StatusOK
	}
	return []secretreg.Entry{entry}, nil
}

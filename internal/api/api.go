// Package api serves the qits-egress management HTTP surface on 8080/443:
//   - PUT/GET /egress/api/grant-table
//   - PUT/GET /egress/api/claude-credential
//   - PUT/GET /egress/api/agy-credential
//   - GET /egress/api/forward (WebSocket forward door)
//   - /egress/q/health/* and /egress/q/openapi
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/docs"
	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/apigen"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/apicall"
	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// RouteMux is satisfied by both *http.ServeMux and contracts.Mux without pulling
// CGO test dependencies into the production binary.
type RouteMux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

const (
	RoleSystem       = auth.RoleSystem
	RoleAdmin        = auth.RoleAdmin
	RoleAdminAgent   = "qits:admin-agent"
	RoleDeskAdmin    = "qits:desk-admin"
	RoleAgent        = auth.RoleAgent
	RoleTargetRunner = "qits:target-runner"
)

// Handler holds dependencies for the management HTTP API.
type Handler struct {
	Repo           *store.Repository
	Grants         *grants.Index
	ClaudeCreds    *claude.Credentials
	ClaudeQuotas   *claude.QuotaTracker
	AgyCreds       *agy.Credentials
	Secrets        *secrets.Manager
	SecretRegistry *secretreg.Registry
	ForwardDoor    http.Handler
	VoiceMediaDoor http.Handler
	Validator      *auth.Validator
	Probes         *health.Registry
	Publisher      string // expected sub of qits-deployments client, e.g. "dev-qits-deployments"
	// CredentialWriter is the sub of the one service client that may write the model logins,
	// e.g. "dev-qits-workspaces-goservice". Empty admits none.
	CredentialWriter string
	Environment      string
	Log              *slog.Logger
}

// New builds the complete management HTTP handler wrapped in httpx.Middleware.
func New(h Handler) http.Handler {
	mux := http.NewServeMux()
	h.Register(mux)
	return httpx.Middleware(mux)
}

// Register mounts every management route: the API, the forward door, health
// and the OpenAPI document. contracts.CheckOpenAPI holds docs/openapi.yml to them.
func (h Handler) Register(mux RouteMux) {
	apigen.RegisterGrantTableResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterClaudeCredentialResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterAgyCredentialResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterEgressSecretsResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterForwardResource(mux, h, h.gate, h.failed, wire)
	q := http.NewServeMux()
	if h.Probes != nil {
		h.Probes.Register(q)
	}
	q.Handle("GET /q/openapi", apidocs.Handler(docs.OpenAPI))
	q.HandleFunc("GET /q/health/started", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": health.Up, "checks": []any{}})
	})
	mux.Handle("/egress/q/", http.StripPrefix("/egress", q))
}

// wire is how callers know this service: an answer ends with its JSON.
var wire = apicall.Options{NoNewline: true}

// roles are who may call an operation. The forward door asks the identity itself: it takes every
// caller the proxy knows.
var roles = map[apicall.Operation][]string{
	apigen.OpPutGrantTable:       {RoleSystem},
	apigen.OpGetGrantTable:       {RoleSystem, RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleAgent},
	apigen.OpPutClaudeCredential: {RoleSystem},
	apigen.OpGetClaudeCredential: {RoleAgent, RoleSystem, RoleAdmin, RoleTargetRunner},
	apigen.OpGetClaudeQuota:      {RoleSystem, RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleAgent, RoleTargetRunner},
	apigen.OpPutAgyCredential:    {RoleSystem},
	apigen.OpGetAgyCredential:    {RoleAgent, RoleSystem, RoleAdmin, RoleTargetRunner},
	apigen.OpListEgressSecrets:   {RoleSystem, RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleAgent},
	apigen.OpTestEgressSecret:    {RoleAdmin, RoleAdminAgent, RoleSystem},
}

func (h Handler) gate(op apicall.Operation, next http.Handler) http.Handler {
	if op == apigen.OpOpenForward || op == apigen.OpOpenVoiceMedia {
		return next
	}
	return apicall.Roles(h.requireRoles, roles)(op, next)
}

// failure is an error whose 500 says text; the log says message.
type failure struct {
	message, text string
	err           error
}

func (f *failure) Error() string { return f.message + ": " + f.err.Error() }

func (f *failure) Unwrap() error { return f.err }

// failed is the body of a 500.
func (h Handler) failed(r *http.Request, err error) any {
	var f *failure
	if !errors.As(err, &f) {
		f = &failure{"an answer could not be written", "could not answer", err}
	}
	h.logFailure(r, f.message, f.err)
	return apigen.Error{Error: f.text}
}

// OpenForward is the forward door.
func (h Handler) OpenForward(w http.ResponseWriter, r *http.Request) {
	if h.ForwardDoor == nil {
		http.NotFound(w, r)
		return
	}
	h.ForwardDoor.ServeHTTP(w, r)
}

// OpenVoiceMedia is the scoped WebRTC media relay door.
func (h Handler) OpenVoiceMedia(w http.ResponseWriter, r *http.Request) {
	if h.VoiceMediaDoor == nil {
		http.NotFound(w, r)
		return
	}
	h.VoiceMediaDoor.ServeHTTP(w, r)
}

func (h Handler) requireRoles(roles ...string) func(http.Handler) http.Handler {
	if h.Validator == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return h.Validator.Middleware(roles...)
}

func (h Handler) isPublisher(c *auth.Claims) bool { return isServiceClient(c, h.Publisher) }

func (h Handler) isCredentialWriter(c *auth.Claims) bool {
	return isServiceClient(c, h.CredentialWriter)
}

// isServiceClient says whether c is the service client sub's own token. An empty sub is nobody.
func isServiceClient(c *auth.Claims, sub string) bool {
	return c != nil && sub != "" && c.Subject == sub && c.HasRole("clients/"+sub) && c.HasRole(RoleSystem)
}

// mayWriteCredentials says whether the caller may write a model login: the credential writer
// only. auth.Validator.Middleware admits every qits:system client, so the handlers ask this
// too. Without a Validator there are no claims, and nobody is refused.
func (h Handler) mayWriteCredentials(ctx context.Context) bool {
	c := auth.ClaimsFrom(ctx)
	return c == nil || h.isCredentialWriter(c)
}

func (h Handler) publisherPrincipal() string {
	prefix := h.Environment + "-"
	if h.Environment != "" && strings.HasPrefix(h.Publisher, prefix) && len(h.Publisher) > len(prefix) {
		return "application:" + h.Publisher[len(prefix):]
	}
	return "subject:" + h.Publisher
}

const (
	publisherOnly = "the grant table is pushed and read back by qits-deployments' own client only"
	noVersion     = "a grant table carries a positive version"
)

// PutGrantTable stores the grant table in force.
func (h Handler) PutGrantTable(ctx context.Context, call apigen.PutGrantTableCall) (none apigen.PutGrantTableAnswer, _ error) {
	if !h.isPublisher(auth.ClaimsFrom(ctx)) {
		return apigen.PutGrantTable403(apigen.Error{Error: publisherOnly}), nil
	}
	sent, err := call.Body(4 << 20)
	if err != nil || sent.Version <= 0 {
		return apigen.PutGrantTable400(apigen.Error{Error: noVersion}), nil
	}
	table := tableOf(sent)
	table.Normalize()
	canonical, err := json.Marshal(table)
	if err != nil {
		return none, &failure{"failed to encode grant table", "could not encode grant table", err}
	}
	stored, err := h.Repo.StoreGrantTable(ctx, table.Version, canonical, h.publisherPrincipal())
	if err != nil {
		return none, &failure{"failed to store grant table", "could not store grant table", err}
	}
	if stored.Outcome == store.OutcomeOlder {
		return apigen.PutGrantTable409(apigen.OlderTable{Error: "the table is older than the one held", Held: stored.Held}), nil
	}
	if stored.Outcome == store.OutcomeStored && h.Grants != nil {
		h.Grants.Adopt(table)
	}
	return apigen.PutGrantTable204(), nil
}

// tableOf is a pushed table as grants holds and stores it.
func tableOf(sent apigen.GrantTable) grants.GrantTable {
	table := grants.GrantTable{Version: sent.Version}
	for _, r := range sent.Routes {
		table.Routes = append(table.Routes, routeFromAPI(r))
	}
	for _, r := range sent.Refused {
		table.Refused = append(table.Refused, grants.Refused(r))
	}
	return table
}

func routeFromAPI(r apigen.Route) grants.Route {
	var tm *grants.TokenMetadata
	if r.Token != nil {
		tm = &grants.TokenMetadata{
			Provider:    r.Token.Provider,
			Owner:       r.Token.Owner,
			Name:        r.Token.Name,
			Description: r.Token.Description,
			ExpiresIn:   r.Token.ExpiresIn,
			Permissions: append([]string(nil), r.Token.Permissions...),
			URL:         r.Token.URL,
			Note:        r.Token.Note,
		}
	}
	return grants.Route{
		Principal:       r.Principal,
		Application:     r.Application,
		Environment:     r.Environment,
		DeployedVersion: r.DeployedVersion,
		Name:            r.Name,
		Target:          r.Target,
		Secret:          r.Secret,
		Inject:          r.Inject,
		Methods:         r.Methods,
		ProjectSlug:     r.ProjectSlug,
		Probe:           r.Probe,
		Token:           tm,
	}
}

func heldRouteFromGrants(r grants.Route) apigen.HeldRoute {
	var tm *apigen.TokenMetadata
	if r.Token != nil {
		tm = &apigen.TokenMetadata{
			Provider:    r.Token.Provider,
			Owner:       r.Token.Owner,
			Name:        r.Token.Name,
			Description: r.Token.Description,
			ExpiresIn:   r.Token.ExpiresIn,
			Permissions: append([]string(nil), r.Token.Permissions...),
			URL:         r.Token.URL,
			Note:        r.Token.Note,
		}
	}
	return apigen.HeldRoute{
		Principal:       r.Principal,
		Application:     r.Application,
		Environment:     r.Environment,
		DeployedVersion: r.DeployedVersion,
		Name:            r.Name,
		Target:          r.Target,
		Secret:          r.Secret,
		Inject:          r.Inject,
		Methods:         r.Methods,
		ProjectSlug:     r.ProjectSlug,
		Probe:           r.Probe,
		Token:           tm,
	}
}

// GetGrantTable answers the grant table held.
func (h Handler) GetGrantTable(ctx context.Context, _ apigen.GetGrantTableCall) (none apigen.GetGrantTableAnswer, _ error) {
	claims := auth.ClaimsFrom(ctx)
	if claims == nil {
		return apigen.GetGrantTable401(), nil
	}
	isReader := claims.HasRole(RoleAdmin) || claims.HasRole(RoleAdminAgent) ||
		claims.HasRole(RoleDeskAdmin) || claims.HasRole(RoleAgent)
	if !isReader && !h.isPublisher(claims) {
		return apigen.GetGrantTable403(apigen.Error{Error: publisherOnly}), nil
	}
	held, err := h.Repo.HeldGrantTable(ctx)
	if err != nil {
		return none, &failure{"failed to read grant table", "could not read grant table", err}
	}
	if held == nil {
		return apigen.GetGrantTable404(apigen.Error{Error: "no grant table is held"}), nil
	}
	var table grants.GrantTable
	if err := json.Unmarshal([]byte(held.Body), &table); err != nil {
		return none, &failure{"corrupt grant table in database", "corrupt grant table", err}
	}
	table.Normalize()
	out := apigen.HeldGrantTable{
		Version: held.Version, ReceivedAt: held.ReceivedAt.UTC(),
		Routes: make([]apigen.HeldRoute, len(table.Routes)), Refused: make([]apigen.HeldRefused, len(table.Refused)),
	}
	for i, r := range table.Routes {
		out.Routes[i] = heldRouteFromGrants(r)
	}
	for i, r := range table.Refused {
		out.Refused[i] = apigen.HeldRefused(r)
	}
	return apigen.GetGrantTable200(out), nil
}

// PutClaudeCredential stores the Claude login the credential writer hands over,
// refreshed first when it is about to expire.
func (h Handler) PutClaudeCredential(ctx context.Context, call apigen.PutClaudeCredentialCall) (none apigen.PutClaudeCredentialAnswer, _ error) {
	refuse := func(text string) (apigen.PutClaudeCredentialAnswer, error) {
		return apigen.PutClaudeCredential400(apigen.Error{Error: text}), nil
	}
	if !h.mayWriteCredentials(ctx) {
		return apigen.PutClaudeCredential403(apigen.Error{Error: "only the credential writer writes the claude credential"}), nil
	}
	mode, err := call.Mode()
	if err != nil {
		return refuse("mode is adopt or replace")
	}
	login, err := call.Body(1 << 20)
	if err != nil {
		return refuse("the body is the claudeAiOauth object")
	}
	accessTok := strings.TrimSpace(login.AccessToken)
	refreshTok := strings.TrimSpace(login.RefreshToken)
	if accessTok == "" || refreshTok == "" {
		return refuse("accessToken and refreshToken are required")
	}
	if accessTok == claude.Placeholder || refreshTok == claude.Placeholder {
		return refuse("the placeholder is not a login")
	}

	writer := "-"
	if c := auth.ClaimsFrom(ctx); c != nil && strings.TrimSpace(c.Subject) != "" {
		writer = c.Subject
	}

	now := time.Now().UTC()
	margin := 60 * time.Minute
	if h.ClaudeCreds != nil {
		now = h.ClaudeCreds.Now()
		margin = h.ClaudeCreds.RefreshMargin()
	}

	// Conflict check BEFORE any unstored refresh (adopt mode only).
	overUnusable := false
	if mode == apigen.PutClaudeCredentialModeAdopt {
		existing, err := h.Repo.HeldClaudeCredential(ctx)
		if err != nil {
			return none, &failure{"failed to check held claude credential", "could not check claude credential", err}
		}
		if existing != nil {
			exp := existing.ExpiresAt
			if claude.Usable(&exp, existing.LastRefreshError, now) {
				return apigen.PutClaudeCredential409(apigen.CredentialHeld{Held: true}), nil
			}
			overUnusable = true
		}
	}

	var expiresAt *time.Time
	if login.ExpiresAt != nil && *login.ExpiresAt > 0 {
		t := time.UnixMilli(*login.ExpiresAt).UTC()
		expiresAt = &t
	}
	var refreshExpiresAt *time.Time
	if login.RefreshTokenExpiresAt != nil && *login.RefreshTokenExpiresAt > 0 {
		t := time.UnixMilli(*login.RefreshTokenExpiresAt).UTC()
		refreshExpiresAt = &t
	}
	scopesStr := strings.Join(login.Scopes, " ")

	// Refresh-before-store if expiresAt is missing, past, or within refresh-margin.
	spent := expiresAt == nil || expiresAt.Sub(now) < margin
	if spent {
		if h.ClaudeCreds == nil {
			return apigen.PutClaudeCredential422(apigen.RefreshFailed{Error: "login cannot be refreshed", Status: nil}), nil
		}
		outcome := h.ClaudeCreds.RefreshUnstored(ctx, refreshTok)
		if !outcome.Rotation.Succeeded() {
			var status *int32
			if outcome.Status != nil {
				status = new(int32(*outcome.Status))
			}
			return apigen.PutClaudeCredential422(apigen.RefreshFailed{Error: "login cannot be refreshed", Status: status}), nil
		}
		accessTok = outcome.Rotation.AccessToken
		if outcome.Rotation.RefreshToken != nil && *outcome.Rotation.RefreshToken != "" {
			refreshTok = *outcome.Rotation.RefreshToken
		}
		t := outcome.Rotation.ExpiresAt.UTC()
		expiresAt = &t
		if outcome.Rotation.RefreshExpiresAt != nil {
			refreshExpiresAt = outcome.Rotation.RefreshExpiresAt
		}
		if outcome.Rotation.Scopes != nil {
			scopesStr = *outcome.Rotation.Scopes
		}
	}

	sourcePrefix := "sign-in "
	if mode == apigen.PutClaudeCredentialModeAdopt {
		sourcePrefix = "hand-over "
	}
	toStore := store.ClaudeLogin{
		AccessToken:      accessTok,
		RefreshToken:     refreshTok,
		ExpiresAt:        *expiresAt,
		RefreshExpiresAt: refreshExpiresAt,
		Scopes:           scopesStr,
		SubscriptionType: login.SubscriptionType,
		RateLimitTier:    login.RateLimitTier,
		Source:           sourcePrefix + writer,
	}

	if overUnusable || mode == apigen.PutClaudeCredentialModeReplace {
		if err := h.Repo.ReplaceClaudeCredential(ctx, toStore); err != nil {
			return none, &failure{"failed to store claude credential", "could not store claude credential", err}
		}
	} else {
		adopted, err := h.Repo.AdoptClaudeCredential(ctx, toStore)
		if err != nil {
			return none, &failure{"failed to adopt claude credential", "could not store claude credential", err}
		}
		if !adopted {
			return apigen.PutClaudeCredential409(apigen.CredentialHeld{Held: true}), nil
		}
	}

	if h.ClaudeCreds != nil {
		_ = h.ClaudeCreds.Reload(ctx)
	}
	return apigen.PutClaudeCredential204(), nil
}

// logFailure logs err, why r failed: at debug when r's own caller went away
// and err is that cancellation, else at error (qits-4800).
func (h Handler) logFailure(r *http.Request, msg string, err error) {
	level := slog.LevelError
	if httpx.CallerGone(r, err) {
		level = slog.LevelDebug
	}
	h.logger().Log(r.Context(), level, msg, "error", err)
}

// GetClaudeCredential says whether a login is held, and its state; never a token.
func (h Handler) GetClaudeCredential(ctx context.Context, _ apigen.GetClaudeCredentialCall) (none apigen.GetClaudeCredentialAnswer, _ error) {
	held, err := h.Repo.HeldClaudeCredential(ctx)
	if err != nil {
		return none, &failure{"failed to read claude credential", "could not read claude credential", err}
	}
	if held == nil {
		return apigen.GetClaudeCredential200(apigen.ClaudeCredentialStatus{Held: false, Usable: false, ExpiresAt: nil, RefreshExpiresAt: nil, Scopes: nil, SubscriptionType: nil, RateLimitTier: nil, Source: nil, UpdatedAt: nil, LastRefreshAt: nil, LastRefreshError: nil}), nil
	}

	now := time.Now().UTC()
	if h.ClaudeCreds != nil {
		now = h.ClaudeCreds.Now()
	}
	exp := held.ExpiresAt.UTC()
	upd := held.UpdatedAt.UTC()
	src := held.Source
	scopes := strings.Fields(held.Scopes)
	if scopes == nil {
		scopes = []string{}
	}
	return apigen.GetClaudeCredential200(apigen.ClaudeCredentialStatus{
		Held:             true,
		Usable:           claude.Usable(&exp, held.LastRefreshError, now),
		ExpiresAt:        &exp,
		RefreshExpiresAt: held.RefreshExpiresAt,
		Scopes:           scopes,
		SubscriptionType: held.SubscriptionType,
		RateLimitTier:    held.RateLimitTier,
		Source:           &src,
		UpdatedAt:        &upd,
		LastRefreshAt:    held.LastRefreshAt,
		LastRefreshError: held.LastRefreshError,
	}), nil
}

// GetClaudeQuota returns the latest observed Claude usage limits, optionally refreshing them from
// Anthropic's OAuth usage endpoint when refresh=true (qits-6026).
func (h Handler) GetClaudeQuota(ctx context.Context, call apigen.GetClaudeQuotaCall) (apigen.GetClaudeQuotaAnswer, error) {
	if h.ClaudeQuotas == nil {
		return apigen.GetClaudeQuota200(apigen.ClaudeQuotaStatus{
			Limits:           []apigen.ClaudeQuotaLimit{},
			RateLimitedUntil: nil,
			RefreshError:     nil,
		}), nil
	}
	refresh, _ := call.Refresh()
	var snap claude.QuotaSnapshot
	if refresh != nil && *refresh {
		snap = h.ClaudeQuotas.Refresh(ctx)
	} else {
		snap = h.ClaudeQuotas.Snapshot()
	}
	limits := make([]apigen.ClaudeQuotaLimit, 0, len(snap.Limits))
	for _, l := range snap.Limits {
		win, err := apigen.ParseClaudeQuotaLimitWindow(l.Window)
		if err != nil {
			continue
		}
		limits = append(limits, apigen.ClaudeQuotaLimit{
			Window:      win,
			UsedPercent: l.UsedPercent,
			ResetsAt:    l.ResetsAt,
			ObservedAt:  l.ObservedAt,
		})
	}
	return apigen.GetClaudeQuota200(apigen.ClaudeQuotaStatus{
		Limits:           limits,
		RateLimitedUntil: snap.RateLimitedUntil,
		RefreshError:     snap.RefreshError,
	}), nil
}

// PutAgyCredential stores the Antigravity (AGY) login the credential writer hands over,
// refreshed first when it is about to expire (qits-5265).
func (h Handler) PutAgyCredential(ctx context.Context, call apigen.PutAgyCredentialCall) (none apigen.PutAgyCredentialAnswer, _ error) {
	refuse := func(text string) (apigen.PutAgyCredentialAnswer, error) {
		return apigen.PutAgyCredential400(apigen.Error{Error: text}), nil
	}
	if !h.mayWriteCredentials(ctx) {
		return apigen.PutAgyCredential403(apigen.Error{Error: "only the credential writer writes the agy credential"}), nil
	}
	mode, err := call.Mode()
	if err != nil {
		return refuse("mode is adopt or replace")
	}
	login, err := call.Body(1 << 20)
	if err != nil {
		return refuse("the body is the agyOauth object")
	}
	accessTok := strings.TrimSpace(login.AccessToken)
	refreshTok := strings.TrimSpace(login.RefreshToken)
	if accessTok == "" || refreshTok == "" {
		return refuse("accessToken and refreshToken are required")
	}
	if accessTok == agy.Placeholder || refreshTok == agy.Placeholder {
		return refuse("the placeholder is not a login")
	}

	writer := "-"
	if c := auth.ClaimsFrom(ctx); c != nil && strings.TrimSpace(c.Subject) != "" {
		writer = c.Subject
	}

	now := time.Now().UTC()
	margin := 10 * time.Minute
	if h.AgyCreds != nil {
		now = h.AgyCreds.Now()
		margin = h.AgyCreds.RefreshMargin()
	}

	overUnusable := false
	if mode == apigen.PutAgyCredentialModeAdopt {
		existing, err := h.Repo.HeldAgyCredential(ctx)
		if err != nil {
			return none, &failure{"failed to check held agy credential", "could not check agy credential", err}
		}
		if existing != nil {
			exp := existing.ExpiresAt
			if agy.Usable(&exp, existing.LastRefreshError, now) {
				return apigen.PutAgyCredential409(apigen.CredentialHeld{Held: true}), nil
			}
			overUnusable = true
		}
	}

	var expiresAt *time.Time
	if login.ExpiresAt != nil && *login.ExpiresAt > 0 {
		t := time.UnixMilli(*login.ExpiresAt).UTC()
		expiresAt = &t
	}

	spent := expiresAt == nil || expiresAt.Sub(now) < margin
	if spent {
		if h.AgyCreds == nil {
			return apigen.PutAgyCredential422(apigen.RefreshFailed{Error: "login cannot be refreshed", Status: nil}), nil
		}
		outcome := h.AgyCreds.RefreshUnstored(ctx, refreshTok)
		if !outcome.Rotation.Succeeded() {
			var status *int32
			if outcome.Status != nil {
				status = new(int32(*outcome.Status))
			}
			return apigen.PutAgyCredential422(apigen.RefreshFailed{Error: "login cannot be refreshed", Status: status}), nil
		}
		accessTok = outcome.Rotation.AccessToken
		if outcome.Rotation.RefreshToken != nil && *outcome.Rotation.RefreshToken != "" {
			refreshTok = *outcome.Rotation.RefreshToken
		}
		t := outcome.Rotation.ExpiresAt.UTC()
		expiresAt = &t
	}

	sourcePrefix := "sign-in "
	if mode == apigen.PutAgyCredentialModeAdopt {
		sourcePrefix = "hand-over "
	}
	toStore := store.AgyLogin{
		AccessToken:  accessTok,
		RefreshToken: refreshTok,
		ExpiresAt:    *expiresAt,
		AuthMethod:   login.AuthMethod,
		IDTokenEmail: login.IDTokenEmail,
		Source:       sourcePrefix + writer,
	}

	if overUnusable || mode == apigen.PutAgyCredentialModeReplace {
		if err := h.Repo.ReplaceAgyCredential(ctx, toStore); err != nil {
			return none, &failure{"failed to store agy credential", "could not store agy credential", err}
		}
	} else {
		adopted, err := h.Repo.AdoptAgyCredential(ctx, toStore)
		if err != nil {
			return none, &failure{"failed to adopt agy credential", "could not store agy credential", err}
		}
		if !adopted {
			return apigen.PutAgyCredential409(apigen.CredentialHeld{Held: true}), nil
		}
	}

	if h.AgyCreds != nil {
		_ = h.AgyCreds.Reload(ctx)
	}
	return apigen.PutAgyCredential204(), nil
}

// GetAgyCredential says whether an Antigravity login is held, and its state; never a token.
func (h Handler) GetAgyCredential(ctx context.Context, _ apigen.GetAgyCredentialCall) (none apigen.GetAgyCredentialAnswer, _ error) {
	held, err := h.Repo.HeldAgyCredential(ctx)
	if err != nil {
		return none, &failure{"failed to read agy credential", "could not read agy credential", err}
	}
	if held == nil {
		return apigen.GetAgyCredential200(apigen.AgyCredentialStatus{Held: false, Usable: false, ExpiresAt: nil, AuthMethod: nil, IDTokenEmail: nil, Source: nil, UpdatedAt: nil, LastRefreshAt: nil, LastRefreshError: nil}), nil
	}
	now := time.Now().UTC()
	if h.AgyCreds != nil {
		now = h.AgyCreds.Now()
	}
	exp := held.ExpiresAt.UTC()
	upd := held.UpdatedAt.UTC()
	src := held.Source
	return apigen.GetAgyCredential200(apigen.AgyCredentialStatus{
		Held:             true,
		Usable:           agy.Usable(&exp, held.LastRefreshError, now),
		ExpiresAt:        &exp,
		AuthMethod:       held.AuthMethod,
		IDTokenEmail:     held.IDTokenEmail,
		Source:           &src,
		UpdatedAt:        &upd,
		LastRefreshAt:    held.LastRefreshAt,
		LastRefreshError: held.LastRefreshError,
	}), nil
}

// ListEgressSecrets returns declared egress secrets (secrets[], grant-only for backward
// compatibility) and the unified inventory (inventory[], all registered SecretProviders)
// with their health/issue metadata — never a secret value, token, client secret, or hash.
func (h Handler) ListEgressSecrets(ctx context.Context, call apigen.ListEgressSecretsCall) (none apigen.ListEgressSecretsAnswer, _ error) {
	var entries []secretreg.Entry
	var err error
	switch {
	case h.SecretRegistry != nil:
		entries, err = h.SecretRegistry.Inventory(ctx, call.Project())
	case h.Secrets != nil:
		entries, err = h.Secrets.Inventory(ctx, call.Project())
	default:
		return apigen.ListEgressSecrets200(apigen.EgressSecretList{
			Secrets:   []apigen.EgressSecretDto{},
			Inventory: []apigen.EgressSecretDto{},
		}), nil
	}
	if err != nil {
		return none, &failure{"failed to list egress secrets", "could not list egress secrets", err}
	}
	inventory := make([]apigen.EgressSecretDto, len(entries))
	grantSecrets := make([]apigen.EgressSecretDto, 0, len(entries))
	for i, e := range entries {
		dto := entryToSecretDTO(e)
		inventory[i] = dto
		if e.Kind == secretreg.KindGrantSecret {
			grantSecrets = append(grantSecrets, dto)
		}
	}
	return apigen.ListEgressSecrets200(apigen.EgressSecretList{
		Secrets:   grantSecrets,
		Inventory: inventory,
	}), nil
}

func entryToSecretDTO(e secretreg.Entry) apigen.EgressSecretDto {
	st, err := apigen.ParseEgressSecretDtoStatus(e.Status)
	if err != nil {
		st = apigen.EgressSecretDtoStatusUnknown
	}
	kind, err := apigen.ParseEgressSecretDtoKind(string(e.Kind))
	if err != nil {
		kind = apigen.EgressSecretDtoKindGrantSecret
	}
	routes := make([]apigen.EgressSecretRouteDto, len(e.Routes))
	for j, r := range e.Routes {
		methods := r.Methods
		if methods == nil {
			methods = []string{}
		}
		routes[j] = apigen.EgressSecretRouteDto{
			Principal: r.Principal,
			Name:      r.Name,
			Target:    r.Target,
			Inject:    r.Inject,
			Methods:   methods,
		}
	}
	hosts := e.Hosts
	if hosts == nil {
		hosts = []string{}
	}
	perms := e.Permissions
	if perms == nil {
		perms = []string{}
	}
	return apigen.EgressSecretDto{
		Name:             e.Name,
		ShortName:        e.ShortName,
		Kind:             kind,
		Testable:         e.Testable,
		ProjectSlug:      e.ProjectSlug,
		SettingKey:       e.SettingKey,
		Command:          e.Command,
		ManagePath:       e.ManagePath,
		Configured:       e.Configured,
		Status:           st,
		Consecutive401:   e.Consecutive401,
		First401At:       e.First401At,
		Last401At:        e.Last401At,
		LastAcceptedAt:   e.LastAcceptedAt,
		ExpiresAt:        e.ExpiresAt,
		RefreshExpiresAt: e.RefreshExpiresAt,
		LastRefreshAt:    e.LastRefreshAt,
		LastRefreshError: e.LastRefreshError,
		LastProbeAt:      e.LastProbeAt,
		LastProbeStatus:  e.LastProbeStatus,
		OpenIssue:        e.OpenIssue,
		AccountLabel:     e.AccountLabel,
		Routes:           routes,
		Hosts:            hosts,
		Provider:         e.Provider,
		Description:      e.Description,
		CreateTokenURL:   e.CreateTokenURL,
		CreateTokenNote:  e.CreateTokenNote,
		Permissions:      perms,
	}
}

// TestEgressSecret probes the adopted target of {secret} with either a candidate value or the stored secret.
// Strictly restricted to qits:admin, qits:admin-agent, and qits:system.
func (h Handler) TestEgressSecret(ctx context.Context, call apigen.TestEgressSecretCall) (none apigen.TestEgressSecretAnswer, _ error) {
	if c := auth.ClaimsFrom(ctx); c != nil {
		if !c.HasRole(RoleAdmin) && !c.HasRole(RoleAdminAgent) && !c.HasRole(RoleSystem) {
			return apigen.TestEgressSecret403(apigen.Error{Error: "only admins and platform services may test egress secrets"}), nil
		}
	}
	secretName := strings.TrimSpace(call.Secret())
	if secretName == "" {
		return apigen.TestEgressSecret400(apigen.Error{Error: "secret name is required"}), nil
	}
	req, err := call.Body(64 << 10)
	if err != nil {
		return apigen.TestEgressSecret400(apigen.Error{Error: "invalid request body"}), nil
	}
	hasValue := req.Value != nil && strings.TrimSpace(*req.Value) != ""
	useStored := req.Stored != nil && *req.Stored
	if hasValue == useStored {
		return apigen.TestEgressSecret400(apigen.Error{Error: "provide either a non-empty value or stored: true, not both"}), nil
	}
	if h.Secrets == nil {
		return apigen.TestEgressSecret404(apigen.Error{Error: "secret not found in adopted grant table"}), nil
	}

	var res secrets.ProbeResult
	if useStored {
		res, err = h.Secrets.TestStored(ctx, secretName)
	} else {
		res, err = h.Secrets.TestCandidate(ctx, secretName, *req.Value)
	}
	if err != nil {
		switch {
		case errors.Is(err, secrets.ErrNoProbeRoute):
			return apigen.TestEgressSecret404(apigen.Error{Error: "secret not found in adopted grant table"}), nil
		case errors.Is(err, secrets.ErrSecretUnconfigured):
			return apigen.TestEgressSecret422(apigen.Error{Error: "secret is not configured"}), nil
		default:
			return apigen.TestEgressSecret502(apigen.Error{Error: err.Error()}), nil
		}
	}
	return apigen.TestEgressSecret200(apigen.TestEgressSecretResponse{
		Accepted:  res.Accepted,
		Status:    int32(res.Status),
		Target:    res.Target,
		Detail:    res.Detail,
		ExpiresAt: res.ExpiresAt,
	}), nil
}

func (h Handler) logger() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	raw, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// Package api serves the qits-egress management HTTP surface on 8080/443:
//   - PUT/GET /egress/api/grant-table
//   - PUT/GET /egress/api/claude-credential
//   - GET /egress/api/forward (WebSocket forward door)
//   - /egress/q/health/* and /egress/q/openapi
package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/docs"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/upstream"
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
	Repo         *store.Repository
	Grants       *grants.Index
	ClaudeCreds  *claude.Credentials
	ForwardDoor  http.Handler
	JavaUpstream *upstream.Client
	Validator    *auth.Validator
	Probes       *health.Registry
	Publisher    string // expected sub of qits-deployments client, e.g. "dev-qits-deployments"
	Environment  string
	Log          *slog.Logger
}

// New builds the complete management HTTP handler wrapped in httpx.Middleware.
func New(h Handler) http.Handler {
	mux := http.NewServeMux()
	h.Register(mux)
	return httpx.Middleware(mux)
}

// Register mounts all management routes including health, openapi, and forward door.
func (h Handler) Register(mux *http.ServeMux) {
	h.RegisterDocumented(mux)
	if h.ForwardDoor != nil {
		mux.Handle("GET /egress/api/forward", h.ForwardDoor)
	}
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

// RegisterDocumented mounts only the REST routes documented in docs/openapi.yml
// (used by contracts.CheckOpenAPI).
func (h Handler) RegisterDocumented(mux RouteMux) {
	mw := h.requireRoles
	mux.Handle("PUT /egress/api/grant-table", mw(RoleSystem)(http.HandlerFunc(h.putGrantTable)))
	mux.Handle("GET /egress/api/grant-table", mw(RoleSystem, RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleAgent)(http.HandlerFunc(h.getGrantTable)))
	mux.Handle("PUT /egress/api/claude-credential", mw(RoleTargetRunner)(http.HandlerFunc(h.putClaudeCredential)))
	mux.Handle("GET /egress/api/claude-credential", mw(RoleAgent, RoleSystem, RoleAdmin, RoleTargetRunner)(http.HandlerFunc(h.getClaudeCredential)))
}

func (h Handler) requireRoles(roles ...string) func(http.Handler) http.Handler {
	if h.Validator == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return h.Validator.Middleware(roles...)
}

func (h Handler) isPublisher(c *auth.Claims) bool {
	if c == nil || h.Publisher == "" {
		return false
	}
	sub := c.Subject
	return sub != "" && sub == h.Publisher && c.HasRole("clients/"+sub) && c.HasRole(RoleSystem)
}

func (h Handler) publisherPrincipal() string {
	prefix := h.Environment + "-"
	if h.Environment != "" && strings.HasPrefix(h.Publisher, prefix) && len(h.Publisher) > len(prefix) {
		return "application:" + h.Publisher[len(prefix):]
	}
	return "subject:" + h.Publisher
}

func (h Handler) putGrantTable(w http.ResponseWriter, r *http.Request) {
	claims := auth.ClaimsFrom(r.Context())
	if !h.isPublisher(claims) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "the grant table is pushed and read back by qits-deployments' own client only",
		})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a grant table carries a positive version"})
		return
	}
	var table grants.GrantTable
	if err := json.Unmarshal(raw, &table); err != nil || table.Version <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a grant table carries a positive version"})
		return
	}
	table.Normalize()
	canonical, err := json.Marshal(table)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not encode grant table"})
		return
	}
	stored, err := h.Repo.StoreGrantTable(r.Context(), table.Version, canonical, h.publisherPrincipal())
	if err != nil {
		h.logger().Error("failed to store grant table", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not store grant table"})
		return
	}
	switch stored.Outcome {
	case store.OutcomeStored:
		if h.Grants != nil {
			h.Grants.Adopt(table)
		}
		h.mirrorGrantTableToJava(r, canonical)
		w.WriteHeader(http.StatusNoContent)
	case store.OutcomeUnchanged:
		w.WriteHeader(http.StatusNoContent)
	case store.OutcomeOlder:
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "the table is older than the one held",
			"held":  stored.Held,
		})
	}
}

func (h Handler) mirrorGrantTableToJava(r *http.Request, canonical []byte) {
	if h.JavaUpstream == nil || !h.JavaUpstream.HasManagement() {
		return
	}
	authHeader := r.Header.Get("Authorization")
	if status, err := h.JavaUpstream.MirrorGrantTable(r.Context(), authHeader, canonical); err != nil {
		h.logger().Warn("best-effort grant-table mirror to Java qits-egress failed", "error", err)
	} else if status >= 400 && status != http.StatusConflict {
		h.logger().Warn("best-effort grant-table mirror to Java qits-egress returned non-2xx", "status", status)
	}
}

func (h Handler) getGrantTable(w http.ResponseWriter, r *http.Request) {
	claims := auth.ClaimsFrom(r.Context())
	if claims == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	isReader := claims.HasRole(RoleAdmin) || claims.HasRole(RoleAdminAgent) ||
		claims.HasRole(RoleDeskAdmin) || claims.HasRole(RoleAgent)
	if !isReader && !h.isPublisher(claims) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "the grant table is pushed and read back by qits-deployments' own client only",
		})
		return
	}
	held, err := h.Repo.HeldGrantTable(r.Context())
	if err != nil {
		h.logger().Error("failed to read grant table", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read grant table"})
		return
	}
	if held == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no grant table is held"})
		return
	}
	var table grants.GrantTable
	if err := json.Unmarshal([]byte(held.Body), &table); err != nil {
		h.logger().Error("corrupt grant table in database", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "corrupt grant table"})
		return
	}
	table.Normalize()
	writeJSON(w, http.StatusOK, grants.HeldTable{
		Version:    held.Version,
		ReceivedAt: held.ReceivedAt.UTC(),
		Routes:     table.Routes,
		Refused:    table.Refused,
	})
}

type claudeAiOauthWire struct {
	AccessToken           string   `json:"accessToken"`
	RefreshToken          string   `json:"refreshToken"`
	ExpiresAt             *int64   `json:"expiresAt"`
	RefreshTokenExpiresAt *int64   `json:"refreshTokenExpiresAt"`
	Scopes                []string `json:"scopes"`
	SubscriptionType      *string  `json:"subscriptionType"`
	RateLimitTier         *string  `json:"rateLimitTier"`
}

type claudeCredentialStatusWire struct {
	Held             bool       `json:"held"`
	Usable           bool       `json:"usable"`
	ExpiresAt        *time.Time `json:"expiresAt"`
	RefreshExpiresAt *time.Time `json:"refreshExpiresAt"`
	Scopes           []string   `json:"scopes"`
	SubscriptionType *string    `json:"subscriptionType"`
	RateLimitTier    *string    `json:"rateLimitTier"`
	Source           *string    `json:"source"`
	UpdatedAt        *time.Time `json:"updatedAt"`
	LastRefreshAt    *time.Time `json:"lastRefreshAt"`
	LastRefreshError *string    `json:"lastRefreshError"`
}

func (h Handler) putClaudeCredential(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode")
	if mode != "adopt" && mode != "replace" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mode is adopt or replace"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the body is the claudeAiOauth object"})
		return
	}
	var login claudeAiOauthWire
	if err := json.Unmarshal(raw, &login); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the body is the claudeAiOauth object"})
		return
	}
	accessTok := strings.TrimSpace(login.AccessToken)
	refreshTok := strings.TrimSpace(login.RefreshToken)
	if accessTok == "" || refreshTok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "accessToken and refreshToken are required"})
		return
	}
	if accessTok == claude.Placeholder || refreshTok == claude.Placeholder {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the placeholder is not a login"})
		return
	}

	runner := "-"
	if c := auth.ClaimsFrom(r.Context()); c != nil && strings.TrimSpace(c.Subject) != "" {
		runner = c.Subject
	}

	now := time.Now().UTC()
	margin := 60 * time.Minute
	if h.ClaudeCreds != nil {
		now = h.ClaudeCreds.Now()
		margin = h.ClaudeCreds.RefreshMargin()
	}

	// Conflict check BEFORE any unstored refresh (adopt mode only).
	overUnusable := false
	if mode == "adopt" {
		existing, err := h.Repo.HeldClaudeCredential(r.Context())
		if err != nil {
			h.logger().Error("failed to check held claude credential", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not check claude credential"})
			return
		}
		if existing != nil {
			exp := existing.ExpiresAt
			if claude.Usable(&exp, existing.LastRefreshError, now) {
				writeJSON(w, http.StatusConflict, map[string]any{"held": true})
				return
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
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":  "login cannot be refreshed",
				"status": nil,
			})
			return
		}
		outcome := h.ClaudeCreds.RefreshUnstored(r.Context(), refreshTok)
		if !outcome.Rotation.Succeeded() {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":  "login cannot be refreshed",
				"status": outcome.Status,
			})
			return
		}
		accessTok = outcome.Rotation.AccessToken
		if outcome.Rotation.RefreshToken != nil && *outcome.Rotation.RefreshToken != "" {
			refreshTok = *outcome.Rotation.RefreshToken
		}
		t := outcome.Rotation.ExpiresAt.UTC()
		expiresAt = &t
		if outcome.Rotation.Scopes != nil {
			scopesStr = *outcome.Rotation.Scopes
		}
	}

	sourcePrefix := "sign-in "
	if mode == "adopt" {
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
		Source:           sourcePrefix + runner,
	}

	if overUnusable || mode == "replace" {
		if err := h.Repo.ReplaceClaudeCredential(r.Context(), toStore); err != nil {
			h.logger().Error("failed to store claude credential", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not store claude credential"})
			return
		}
	} else {
		adopted, err := h.Repo.AdoptClaudeCredential(r.Context(), toStore)
		if err != nil {
			h.logger().Error("failed to adopt claude credential", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not store claude credential"})
			return
		}
		if !adopted {
			writeJSON(w, http.StatusConflict, map[string]any{"held": true})
			return
		}
	}

	if h.ClaudeCreds != nil {
		_ = h.ClaudeCreds.Reload(r.Context())
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h Handler) getClaudeCredential(w http.ResponseWriter, r *http.Request) {
	held, err := h.Repo.HeldClaudeCredential(r.Context())
	if err != nil {
		h.logger().Error("failed to read claude credential", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read claude credential"})
		return
	}
	if held == nil {
		// During cutover, if Go holds no Claude login yet, fall back to Java :8080 so
		// qits-system-runner-daemon continues seeing PRESENT without flapping.
		if h.JavaUpstream != nil && h.JavaUpstream.HasManagement() {
			status, body, uerr := h.JavaUpstream.GetClaudeCredential(r.Context(), r.Header.Get("Authorization"))
			if uerr == nil && status == http.StatusOK && len(body) > 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
				return
			}
		}
		writeJSON(w, http.StatusOK, claudeCredentialStatusWire{
			Held:   false,
			Usable: false,
		})
		return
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
	writeJSON(w, http.StatusOK, claudeCredentialStatusWire{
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
	})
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

package secrets

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

// GrantSecretsProviderID is the SecretProvider ID for grant-declared secrets.
const GrantSecretsProviderID = "grant-secrets"

var _ secretreg.SecretProvider = (*Manager)(nil)

// Status constants matching docs/openapi.yml EgressSecretDto.status.
const (
	StatusOK       = "OK"
	StatusExpiring = "EXPIRING"
	StatusRefused  = "REFUSED"
	StatusMissing  = "MISSING"
	StatusUnknown  = "UNKNOWN"
)

// RouteView is a route entry returned inside SecretView.
type RouteView struct {
	Principal string
	Name      string
	Target    string
	Inject    string
	Methods   []string
}

// SecretView is the safe, external view of one declared egress secret (never carries secret value or hash).
type SecretView struct {
	Name            string
	ShortName       string
	ProjectSlug     *string
	SettingKey      string
	Command         string
	Configured      bool
	Status          string
	Consecutive401  int32
	First401At      *time.Time
	Last401At       *time.Time
	LastAcceptedAt  *time.Time
	ExpiresAt       *time.Time
	LastProbeAt     *time.Time
	LastProbeStatus *int32
	OpenIssue       *string
	Routes          []RouteView
	Hosts           []string
	Provider        *string
	Description     *string
	CreateTokenURL  *string
	CreateTokenNote *string
	Permissions     []string
}

// ManagerOptions configures Manager.
type ManagerOptions struct {
	Repo                   *store.Repository
	Grants                 *grants.Index
	Secrets                *proxy.SecretStore
	Prober                 *Prober
	Desk                   IssueDesk
	Domain                 string
	DefaultProject         string
	IssuesEnabled          bool
	RefusedThreshold       int
	ConfirmWindow          time.Duration
	ExpiryWarning          time.Duration
	SweepInterval          time.Duration
	OpenIssueProbeInterval time.Duration
	FlushInterval          time.Duration
	Now                    func() time.Time
	Log                    *slog.Logger
}

type acceptedMeta struct {
	host   string
	status int
	at     time.Time
}

// Manager coordinates secret observation, rotation detection, safe probing, listing,
// and automated issue filing/resolution.
type Manager struct {
	opts       ManagerOptions
	observer   *Observer
	log        *slog.Logger
	wakeCh     chan struct{}
	sweepCount atomic.Int64

	mu           sync.Mutex
	lastAccepted map[string]acceptedMeta
}

// NewManager creates a Manager and its non-blocking Observer.
func NewManager(opts ManagerOptions) *Manager {
	if opts.DefaultProject == "" {
		opts.DefaultProject = "qits"
	}
	if opts.RefusedThreshold <= 0 {
		opts.RefusedThreshold = 3
	}
	if opts.ConfirmWindow <= 0 {
		opts.ConfirmWindow = 5 * time.Minute
	}
	if opts.ExpiryWarning <= 0 {
		opts.ExpiryWarning = 168 * time.Hour
	}
	if opts.SweepInterval <= 0 {
		opts.SweepInterval = 5 * time.Minute
	}
	if opts.OpenIssueProbeInterval <= 0 {
		opts.OpenIssueProbeInterval = 15 * time.Minute
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = time.Second
	}
	if opts.Prober == nil {
		opts.Prober = NewProber(nil)
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	m := &Manager{
		opts:         opts,
		log:          opts.Log,
		wakeCh:       make(chan struct{}, 1),
		lastAccepted: make(map[string]acceptedMeta),
	}
	m.observer = NewObserver(ObserverOptions{
		Repo:          opts.Repo,
		FlushInterval: opts.FlushInterval,
		Now:           opts.Now,
		Log:           opts.Log,
		OnFlushed:     m.handleFlushed,
	})
	return m
}

// Observer returns the non-blocking proxy.SecretResponseObserver.
func (m *Manager) Observer() *Observer { return m.observer }

// Prober returns the underlying Prober (useful for test transport injection).
func (m *Manager) Prober() *Prober { return m.opts.Prober }

// SweepCount reports how many times Sweep executed (useful in tests verifying wake throttling).
func (m *Manager) SweepCount() int64 { return m.sweepCount.Load() }

// SetSecrets replaces the SecretStore (used in tests/contract states).
func (m *Manager) SetSecrets(s *proxy.SecretStore) {
	m.mu.Lock()
	m.opts.Secrets = s
	m.mu.Unlock()
}

func (m *Manager) secretStore() *proxy.SecretStore {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.opts.Secrets
}

func (m *Manager) now() time.Time { return m.opts.Now().UTC() }

func (m *Manager) wakeSweep() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *Manager) rememberAccepted(secretName, host string, status int, at time.Time) {
	if host == "" && status == 0 {
		return
	}
	m.mu.Lock()
	m.lastAccepted[secretName] = acceptedMeta{host: host, status: status, at: at.UTC()}
	m.mu.Unlock()
}

func (m *Manager) lastAcceptedMeta(secretName string, routes []*grants.CompiledRoute, st store.SecretState) (string, int, time.Time) {
	m.mu.Lock()
	meta, ok := m.lastAccepted[secretName]
	m.mu.Unlock()
	if ok && meta.status > 0 {
		return meta.host, meta.status, meta.at
	}
	host := "upstream"
	if plan, err := ResolveProbePlan(routes); err == nil && plan.TargetHost != "" {
		host = plan.TargetHost
	} else if len(routes) > 0 && routes[0].Host != "" {
		host = routes[0].Host
	}
	status := http.StatusOK
	if st.LastProbeStatus != nil && *st.LastProbeStatus >= 200 && *st.LastProbeStatus <= 299 {
		status = int(*st.LastProbeStatus)
	}
	at := m.now()
	if st.LastAcceptedAt != nil {
		at = st.LastAcceptedAt.UTC()
	}
	return host, status, at
}

func (m *Manager) handleFlushed(ev FlushedEvent) {
	if ev.Accepted {
		m.rememberAccepted(ev.SecretName, ev.TargetHost, ev.StatusCode, ev.At)
	}
	if m.shouldWakeSweep(ev) {
		m.wakeSweep()
	}
}

func (m *Manager) shouldWakeSweep(ev FlushedEvent) bool {
	if !m.opts.IssuesEnabled {
		return false
	}
	if ev.Count401 > 0 {
		return true
	}
	expiring := ev.ExpiresAt != nil && ev.ExpiresAt.Sub(ev.At) <= m.opts.ExpiryWarning
	switch ev.OpenIssueReason {
	case ReasonRefused:
		// Secret was accepted while a REFUSED issue is open: wake to auto-resolve (or transition to EXPIRING).
		return true
	case ReasonExpiring:
		// Only wake if the secret is no longer within the expiring window so steady traffic
		// with an expiring token does not wake sweeps every second.
		return !expiring
	default:
		// No open issue: wake only when expiration enters the warning window.
		return expiring
	}
}

// Run starts the observer flush loop and background issue sweep loop until ctx is canceled.
func (m *Manager) Run(ctx context.Context) {
	go m.observer.Run(ctx)

	// Sync any already-loaded secrets at startup.
	if m.opts.Grants != nil {
		m.SyncTable(ctx, m.opts.Grants.Current())
	} else {
		m.SyncTable(ctx, nil)
	}

	ticker := time.NewTicker(m.opts.SweepInterval)
	defer ticker.Stop()

	runSweep := func() {
		if err := m.Sweep(ctx); err != nil && ctx.Err() == nil {
			m.log.Warn("egress secret issue sweep failed", "error", err)
		}
	}

	runSweep()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runSweep()
		case <-m.wakeCh:
			runSweep()
		}
	}
}

// SyncTable synchronizes loaded QITS_EGRESS_SECRET_* values and declared secrets against PostgreSQL.
// If a secret's SHA-256 hash changed (rotation across redeploy), clears stale 401/expiry state
// and triggers an immediate verification probe if an open issue exists for that secret.
func (m *Manager) SyncTable(ctx context.Context, table *grants.Table) {
	if m.opts.Repo == nil {
		return
	}
	ss := m.secretStore()
	namesSet := map[string]struct{}{}
	for _, n := range ss.Names() {
		namesSet[n] = struct{}{}
	}
	secretRoutes := map[string][]*grants.CompiledRoute{}
	if table != nil {
		secretRoutes = table.SecretRoutes()
		for n := range secretRoutes {
			namesSet[n] = struct{}{}
		}
	}
	names := make([]string, 0, len(namesSet))
	for n := range namesSet {
		names = append(names, n)
	}
	sort.Strings(names)

	now := m.now()
	var rotated []string
	for _, name := range names {
		var shaPtr *string
		configured := false
		if hash, ok := ss.SHA256Hex(name); ok {
			configured = true
			h := hash
			shaPtr = &h
		}
		wasRotated, err := m.opts.Repo.SyncSecretConfig(ctx, name, configured, shaPtr, now)
		if err != nil {
			m.log.Warn("failed syncing egress secret state", "secret", name, "error", err)
			continue
		}
		if wasRotated {
			rotated = append(rotated, name)
		}
	}

	// For any rotated secret with an open issue, immediately probe it to verify & auto-resolve.
	for _, name := range rotated {
		routes := secretRoutes[name]
		if len(routes) == 0 {
			continue
		}
		iss, err := m.opts.Repo.GetOpenSecretIssue(ctx, name)
		if err != nil || iss == nil {
			continue
		}
		val, ok := ss.Get(name)
		if !ok {
			continue
		}
		res, err := m.opts.Prober.Probe(ctx, routes, val)
		if err != nil {
			m.log.Warn("post-rotation secret probe failed", "secret", name, "error", err)
			continue
		}
		probeTime := m.now()
		if err := m.opts.Repo.RecordSecretProbe(ctx, name, probeTime, int32(res.Status), res.Accepted, res.ExpiresAt); err != nil {
			m.log.Warn("failed recording post-rotation probe result", "secret", name, "error", err)
			continue
		}
		if res.Accepted {
			m.TryResolveImmediate(ctx, name, res.TargetHost, res.Status, probeTime, res.ExpiresAt)
		}
	}

	if table != nil && m.opts.IssuesEnabled {
		m.wakeSweep()
	}
}

// List returns the state and replacement metadata for every declared egress secret in the
// adopted grant table (optionally filtered by projectSlug). Never includes secret values or hashes.
func (m *Manager) List(ctx context.Context, projectFilter string) ([]SecretView, error) {
	projectFilter = strings.TrimSpace(projectFilter)
	var table *grants.Table
	if m.opts.Grants != nil {
		table = m.opts.Grants.Current()
	}
	if table == nil {
		return []SecretView{}, nil
	}
	secretRoutes := table.SecretRoutes()
	if len(secretRoutes) == 0 {
		return []SecretView{}, nil
	}

	stateByName := map[string]store.SecretState{}
	openByName := map[string]store.SecretIssue{}
	if m.opts.Repo != nil {
		states, err := m.opts.Repo.ListSecretStates(ctx)
		if err != nil {
			return nil, err
		}
		for _, s := range states {
			stateByName[s.SecretName] = s
		}
		issues, err := m.opts.Repo.ListOpenSecretIssues(ctx)
		if err != nil {
			return nil, err
		}
		for _, iss := range issues {
			openByName[iss.SecretName] = iss
		}
	}

	names := make([]string, 0, len(secretRoutes))
	for name := range secretRoutes {
		names = append(names, name)
	}
	sort.Strings(names)

	now := m.now()
	out := make([]SecretView, 0, len(names))
	for _, name := range names {
		routes := secretRoutes[name]
		id := ResolveIdentity(name, routes)
		if projectFilter != "" && id.ProjectSlug != projectFilter {
			continue
		}
		info := MergeTokenMetadata(id, routes)
		st, hasState := stateByName[name]
		var stPtr *store.SecretState
		if hasState {
			sCopy := st
			stPtr = &sCopy
		}
		iss, hasOpen := openByName[name]
		var openPtr *store.SecretIssue
		if hasOpen {
			iCopy := iss
			openPtr = &iCopy
		}

		configured := m.isConfigured(name, stPtr)
		status := m.computeStatus(configured, stPtr, openPtr, now)

		routeViews := make([]RouteView, 0, len(routes))
		hostSet := map[string]struct{}{}
		for _, r := range routes {
			methods := append([]string(nil), r.MethodsList...)
			if methods == nil {
				methods = []string{}
			}
			target := r.TargetRaw
			if target == "" {
				target = fmtTarget(r)
			}
			if h := strings.ToLower(strings.TrimSpace(r.Host)); h != "" {
				hostSet[h] = struct{}{}
			}
			routeViews = append(routeViews, RouteView{
				Principal: r.Principal,
				Name:      r.Name,
				Target:    target,
				Inject:    r.InjectRaw,
				Methods:   methods,
			})
		}
		hosts := make([]string, 0, len(hostSet))
		for h := range hostSet {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)

		perms := info.Permissions
		if perms == nil {
			perms = []string{}
		}

		v := SecretView{
			Name:            id.Name,
			ShortName:       id.ShortName,
			ProjectSlug:     strPtrOrNil(id.ProjectSlug),
			SettingKey:      id.SettingKey,
			Command:         id.Command,
			Configured:      configured,
			Status:          status,
			Routes:          routeViews,
			Hosts:           hosts,
			Provider:        strPtrOrNil(info.Provider),
			Description:     strPtrOrNil(info.Description),
			CreateTokenURL:  strPtrOrNil(info.CreateTokenURL),
			CreateTokenNote: strPtrOrNil(info.CreateTokenNote),
			Permissions:     perms,
		}
		if hasState {
			v.Consecutive401 = st.Consecutive401
			v.First401At = st.First401At
			v.Last401At = st.Last401At
			v.LastAcceptedAt = st.LastAcceptedAt
			v.ExpiresAt = st.ExpiresAt
			v.LastProbeAt = st.LastProbeAt
			v.LastProbeStatus = st.LastProbeStatus
		}
		if hasOpen {
			qid := iss.Issue
			v.OpenIssue = &qid
		}
		out = append(out, v)
	}
	return out, nil
}

// ProviderID implements secretreg.SecretProvider.
func (m *Manager) ProviderID() string { return GrantSecretsProviderID }

// Kind implements secretreg.SecretProvider.
func (m *Manager) Kind() secretreg.Kind { return secretreg.KindGrantSecret }

// Inventory implements secretreg.SecretProvider for grant-declared secrets.
func (m *Manager) Inventory(ctx context.Context, projectFilter string) ([]secretreg.Entry, error) {
	views, err := m.List(ctx, projectFilter)
	if err != nil {
		return nil, err
	}
	entries := make([]secretreg.Entry, len(views))
	for i, v := range views {
		routes := make([]secretreg.Route, len(v.Routes))
		for j, r := range v.Routes {
			routes[j] = secretreg.Route{
				Principal: r.Principal,
				Name:      r.Name,
				Target:    r.Target,
				Inject:    r.Inject,
				Methods:   r.Methods,
			}
		}
		hosts := v.Hosts
		if hosts == nil {
			hosts = []string{}
		}
		perms := v.Permissions
		if perms == nil {
			perms = []string{}
		}
		entries[i] = secretreg.Entry{
			Name:            v.Name,
			ShortName:       v.ShortName,
			Kind:            secretreg.KindGrantSecret,
			Testable:        true,
			ProjectSlug:     v.ProjectSlug,
			SettingKey:      v.SettingKey,
			Command:         v.Command,
			Configured:      v.Configured,
			Status:          v.Status,
			Consecutive401:  v.Consecutive401,
			First401At:      v.First401At,
			Last401At:       v.Last401At,
			LastAcceptedAt:  v.LastAcceptedAt,
			ExpiresAt:       v.ExpiresAt,
			LastProbeAt:     v.LastProbeAt,
			LastProbeStatus: v.LastProbeStatus,
			OpenIssue:       v.OpenIssue,
			Routes:          routes,
			Hosts:           hosts,
			Provider:        v.Provider,
			Description:     v.Description,
			CreateTokenURL:  v.CreateTokenURL,
			CreateTokenNote: v.CreateTokenNote,
			Permissions:     perms,
		}
	}
	return entries, nil
}

func (m *Manager) isConfigured(secretName string, st *store.SecretState) bool {
	if ss := m.secretStore(); ss != nil {
		return ss.Has(secretName)
	}
	return st != nil && st.Configured
}

func (m *Manager) computeStatus(configured bool, st *store.SecretState, openIss *store.SecretIssue, now time.Time) string {
	if !configured {
		return StatusMissing
	}
	if st != nil {
		if m.isRefused(*st, now) {
			return StatusRefused
		}
		if st.LastProbeStatus != nil && *st.LastProbeStatus == http.StatusUnauthorized {
			if st.LastAcceptedAt == nil || (st.LastProbeAt != nil && !st.LastAcceptedAt.After(*st.LastProbeAt)) {
				return StatusRefused
			}
		}
	}
	// An open REFUSED issue keeps status REFUSED only until the secret is accepted again.
	// Once accepted again, fall through so an expiring token reports EXPIRING and a healthy one OK.
	if openIss != nil && openIss.ReasonKind == ReasonRefused {
		if st == nil || !m.isAcceptedSince(*st, openIss.OpenedAt) {
			return StatusRefused
		}
	}
	if st != nil {
		if m.isExpiring(*st, now) {
			return StatusExpiring
		}
		if st.LastAcceptedAt != nil {
			return StatusOK
		}
	}
	if openIss != nil && openIss.ReasonKind == ReasonExpiring {
		return StatusExpiring
	}
	return StatusUnknown
}

// TestStored probes the currently configured secret value for secretName, persists probe state,
// and auto-resolves any open issue when accepted (and not expiring within warning window).
func (m *Manager) TestStored(ctx context.Context, secretName string) (ProbeResult, error) {
	routes, err := m.routesForSecret(secretName)
	if err != nil {
		return ProbeResult{}, err
	}
	val, ok := m.secretStore().Get(secretName)
	if !ok {
		return ProbeResult{}, ErrSecretUnconfigured
	}
	res, err := m.opts.Prober.Probe(ctx, routes, val)
	if err != nil {
		return ProbeResult{}, err
	}
	now := m.now()
	if m.opts.Repo != nil {
		if err := m.opts.Repo.RecordSecretProbe(ctx, secretName, now, int32(res.Status), res.Accepted, res.ExpiresAt); err != nil {
			m.log.Warn("failed recording stored secret probe result", "secret", secretName, "error", err)
		}
	}
	if res.Accepted {
		m.TryResolveImmediate(ctx, secretName, res.TargetHost, res.Status, now, res.ExpiresAt)
	}
	return res, nil
}

// TestCandidate probes a candidate secret value against the adopted target for secretName
// without storing, logging, or mutating persisted state.
func (m *Manager) TestCandidate(ctx context.Context, secretName, candidateValue string) (ProbeResult, error) {
	routes, err := m.routesForSecret(secretName)
	if err != nil {
		return ProbeResult{}, err
	}
	return m.opts.Prober.Probe(ctx, routes, candidateValue)
}

// ErrSecretUnconfigured is returned when stored=true is requested for an unconfigured secret.
var ErrSecretUnconfigured = errSentinel("secret is not configured")

type errSentinel string

func (e errSentinel) Error() string { return string(e) }

func (m *Manager) routesForSecret(secretName string) ([]*grants.CompiledRoute, error) {
	if m.opts.Grants == nil {
		return nil, ErrNoProbeRoute
	}
	table := m.opts.Grants.Current()
	if table == nil {
		return nil, ErrNoProbeRoute
	}
	routes := table.SecretRoutes()[secretName]
	if len(routes) == 0 {
		return nil, ErrNoProbeRoute
	}
	return routes, nil
}

func fmtTarget(r *grants.CompiledRoute) string {
	return r.Scheme() + "://" + r.Authority() + r.BasePath
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

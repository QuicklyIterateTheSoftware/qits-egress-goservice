package grants

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

var (
	platformLabelRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	headerNameRe    = regexp.MustCompile(`^[!#$%&'*+.^_` + "`" + `|~0-9A-Za-z-]+$`)
	cookieNameRe    = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]{1,64}$`)
	basicUserRe     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	secretNameRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,135}$`)
)

// PrincipalKey is the minimal caller view needed for grant lookups.
type PrincipalKey interface {
	Kind() string
	Project() string
	// AllProjects reports an agent that has the grants of every project.
	AllProjects() bool
	String() string
}

// CompiledRoute is a validated, indexed egress grant route.
type CompiledRoute struct {
	Principal       string
	Name            string
	Methods         map[string]struct{}
	MethodsList     []string
	Platform        string // non-empty for platform:<label> routes
	SSL             bool
	Host            string
	Port            int // -1 when default port
	BasePath        string
	TargetRaw       string
	Secret          string
	InjectRaw       string
	InjectHeader    string
	InjectPrefix    string
	InjectBasicUser string
	ProjectSlug     string
	Probe           string
	Token           *TokenMetadata
	Problem         string
	TargetProblem   string
}

// IsPlatform reports whether this route targets a platform service.
func (r *CompiledRoute) IsPlatform() bool { return r.Platform != "" }

// Scheme returns "https" or "http".
func (r *CompiledRoute) Scheme() string {
	if r.SSL {
		return "https"
	}
	return "http"
}

// Authority returns host or host:port when an explicit port was declared.
func (r *CompiledRoute) Authority() string {
	if r.Port < 0 {
		return r.Host
	}
	if strings.Contains(r.Host, ":") {
		return fmt.Sprintf("[%s]:%d", r.Host, r.Port)
	}
	return fmt.Sprintf("%s:%d", r.Host, r.Port)
}

// DialPort returns the explicit port or the scheme default (443 / 80).
func (r *CompiledRoute) DialPort() int {
	if r.Port >= 0 {
		return r.Port
	}
	if r.SSL {
		return 443
	}
	return 80
}

// Allows reports whether method is granted on this route.
func (r *CompiledRoute) Allows(method string) bool {
	_, ok := r.Methods[strings.ToUpper(method)]
	return ok
}

// Compile compiles a wire Route into a CompiledRoute, matching Java GrantRoute.
func Compile(r Route, platformOrigin string, allowPlainHTTP bool) *CompiledRoute {
	principal := ""
	if r.Principal != nil {
		principal = *r.Principal
	}
	methods := make(map[string]struct{}, len(r.Methods))
	var methodsList []string
	for _, m := range r.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" {
			if _, seen := methods[m]; !seen {
				methods[m] = struct{}{}
				methodsList = append(methodsList, m)
			}
		}
	}
	sort.Strings(methodsList)

	projectSlug := ""
	if r.ProjectSlug != nil {
		projectSlug = strings.TrimSpace(*r.ProjectSlug)
	}
	probe := ""
	if r.Probe != nil {
		probe = strings.TrimSpace(*r.Probe)
	}

	if strings.HasPrefix(r.Target, "platform:") {
		label := strings.TrimPrefix(r.Target, "platform:")
		if !platformLabelRe.MatchString(label) {
			prob := "the platform label is not [a-z][a-z0-9-]*"
			return &CompiledRoute{
				Principal:     principal,
				Name:          r.Name,
				Methods:       methods,
				Platform:      label,
				Port:          -1,
				Problem:       prob,
				TargetProblem: prob,
			}
		}
		expanded := strings.ReplaceAll(platformOrigin, "{label}", label)
		parsed := parseTarget(expanded, allowPlainHTTP)
		return &CompiledRoute{
			Principal:     principal,
			Name:          r.Name,
			Methods:       methods,
			Platform:      label,
			SSL:           parsed.ssl,
			Host:          parsed.host,
			Port:          parsed.port,
			BasePath:      parsed.basePath,
			Problem:       parsed.problem,
			TargetProblem: parsed.problem,
		}
	}

	parsed := parseTarget(r.Target, allowPlainHTTP)
	problem := parsed.problem

	var injectHeader, injectPrefix, injectBasicUser string
	inject := ""
	if r.Inject != nil {
		inject = strings.TrimSpace(*r.Inject)
	}
	const badInjectProblem = "the injection is neither bearer, basic:<username>, header:<Name> nor cookie:<name>"
	switch {
	case inject == "bearer":
		injectHeader = "Authorization"
		injectPrefix = "Bearer "
	case strings.HasPrefix(inject, "basic:"):
		user := strings.TrimPrefix(inject, "basic:")
		if basicUserRe.MatchString(user) {
			injectHeader = "Authorization"
			injectPrefix = "Basic "
			injectBasicUser = user
		} else if problem == "" {
			problem = badInjectProblem
		}
	case strings.HasPrefix(inject, "header:"):
		name := strings.TrimPrefix(inject, "header:")
		if headerNameRe.MatchString(name) {
			injectHeader = name
			injectPrefix = ""
		} else if problem == "" {
			problem = badInjectProblem
		}
	case strings.HasPrefix(inject, "cookie:"):
		name := strings.TrimPrefix(inject, "cookie:")
		if cookieNameRe.MatchString(name) {
			injectHeader = "Cookie"
			injectPrefix = name + "="
		} else if problem == "" {
			problem = badInjectProblem
		}
	default:
		if problem == "" {
			problem = badInjectProblem
		}
	}

	secret := ""
	if r.Secret != nil {
		secret = strings.TrimSpace(*r.Secret)
	}
	if !secretNameRe.MatchString(secret) {
		if problem == "" {
			problem = "the secret name is not [A-Z][A-Z0-9_]*"
		}
	}

	return &CompiledRoute{
		Principal:       principal,
		Name:            r.Name,
		Methods:         methods,
		MethodsList:     methodsList,
		SSL:             parsed.ssl,
		Host:            parsed.host,
		Port:            parsed.port,
		BasePath:        parsed.basePath,
		TargetRaw:       r.Target,
		Secret:          secret,
		InjectRaw:       inject,
		InjectHeader:    injectHeader,
		InjectPrefix:    injectPrefix,
		InjectBasicUser: injectBasicUser,
		ProjectSlug:     projectSlug,
		Probe:           probe,
		Token:           r.Token.Clone(),
		Problem:         problem,
		TargetProblem:   parsed.problem,
	}
}

type parsedTarget struct {
	ssl      bool
	host     string
	port     int
	basePath string
	problem  string
}

func parseTarget(raw string, allowPlainHTTP bool) parsedTarget {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme == "" {
		return parsedTarget{port: -1, problem: "the target is not a URI"}
	}
	var problem string
	scheme := strings.ToLower(u.Scheme)
	var ssl bool
	switch scheme {
	case "https":
		ssl = true
	case "http":
		if !allowPlainHTTP {
			problem = "the target is not https"
		}
		ssl = false
	default:
		problem = "the target is not https"
	}

	host := u.Hostname()
	if host == "" || u.User != nil {
		problem = "the target names no plain host"
	}
	if u.RawQuery != "" || u.Fragment != "" {
		problem = "the target carries a query or a fragment"
	}

	port := -1
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			problem = "the target is not a URI"
		} else {
			port = p
		}
	}

	basePath := strings.TrimRight(u.EscapedPath(), "/")
	return parsedTarget{
		ssl:      ssl,
		host:     strings.ToLower(host),
		port:     port,
		basePath: basePath,
		problem:  problem,
	}
}

// Table is an immutable compiled grant index keyed by principal -> route name.
type Table struct {
	Version int64
	routes  map[string]map[string]*CompiledRoute
	// projects are the project:<id> holders in the table, sorted.
	projects []string
}

// Holders returns the grant holder keys for caller in lookup priority order: its own, then its
// project's, or for an agent of all projects those of every project in the table by id.
func (t *Table) Holders(caller PrincipalKey) []string {
	if caller == nil {
		return nil
	}
	own := caller.String()
	if caller.AllProjects() {
		if t == nil {
			return []string{own}
		}
		return append([]string{own}, t.projects...)
	}
	if caller.Kind() == "agent" && caller.Project() != "" {
		proj := "project:" + caller.Project()
		if proj != own {
			return []string{own, proj}
		}
	}
	return []string{own}
}

// Route looks up a single route by name for caller.
func (t *Table) Route(caller PrincipalKey, name string) *CompiledRoute {
	if t == nil || caller == nil {
		return nil
	}
	for _, h := range t.Holders(caller) {
		if byName, ok := t.routes[h]; ok {
			if r, ok := byName[name]; ok {
				return r
			}
		}
	}
	return nil
}

// Routes returns the union of routes granted to caller; of one name, the first holder's route counts.
func (t *Table) Routes(caller PrincipalKey) map[string]*CompiledRoute {
	out := map[string]*CompiledRoute{}
	if t == nil || caller == nil {
		return out
	}
	for _, h := range t.Holders(caller) {
		for name, r := range t.routes[h] {
			if _, exists := out[name]; !exists {
				out[name] = r
			}
		}
	}
	return out
}

// Views returns the sets of routes to look for a dialled host in, one after the other. It is one
// set, Routes, but for an agent of all projects: it has one set per holder, so that a project's
// route does not hide another project's route of the same name to another host.
func (t *Table) Views(caller PrincipalKey) []map[string]*CompiledRoute {
	if t == nil || caller == nil {
		return nil
	}
	if !caller.AllProjects() {
		return []map[string]*CompiledRoute{t.Routes(caller)}
	}
	var out []map[string]*CompiledRoute
	for _, h := range t.Holders(caller) {
		if byName := t.routes[h]; len(byName) > 0 {
			out = append(out, byName)
		}
	}
	return out
}

// HTTPSHosts returns all distinct external HTTPS hosts (problem-free) across the table.
func (t *Table) HTTPSHosts() []string {
	if t == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, byName := range t.routes {
		for _, r := range byName {
			if !r.IsPlatform() && r.SSL && r.TargetProblem == "" && r.Host != "" {
				h := strings.ToLower(r.Host)
				if _, ok := seen[h]; !ok {
					seen[h] = struct{}{}
					out = append(out, h)
				}
			}
		}
	}
	return out
}

// SecretRoutes returns all non-platform routes that declare a secret, grouped by secret name
// with deterministic ordering (principal, route name).
func (t *Table) SecretRoutes() map[string][]*CompiledRoute {
	out := make(map[string][]*CompiledRoute)
	if t == nil {
		return out
	}
	for _, byName := range t.routes {
		for _, r := range byName {
			if r.IsPlatform() || r.Secret == "" {
				continue
			}
			out[r.Secret] = append(out[r.Secret], r)
		}
	}
	for _, list := range out {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Principal != list[j].Principal {
				return list[i].Principal < list[j].Principal
			}
			return list[i].Name < list[j].Name
		})
	}
	return out
}

// SelfCheckTarget returns the tls-self-check route for application:<appName>, if granted with CONNECT.
func (t *Table) SelfCheckTarget(appName string) *CompiledRoute {
	if t == nil || appName == "" {
		return nil
	}
	byName := t.routes["application:"+appName]
	if byName == nil {
		return nil
	}
	r := byName["tls-self-check"]
	if r == nil || r.IsPlatform() || !r.SSL || r.TargetProblem != "" || !r.Allows("CONNECT") {
		return nil
	}
	return r
}

// Index holds the current compiled grant table and synchronizes it from Postgres.
type Index struct {
	repo           *store.Repository
	platformOrigin string
	allowPlainHTTP bool
	refreshEvery   time.Duration
	log            *slog.Logger

	mu        sync.Mutex
	current   atomic.Pointer[Table]
	observers []func(*Table)
}

// Options configures Index.
type Options struct {
	Repo           *store.Repository
	PlatformOrigin string
	AllowPlainHTTP bool
	RefreshEvery   time.Duration
	Log            *slog.Logger
}

// NewIndex creates a GrantIndex.
func NewIndex(opts Options) *Index {
	if opts.RefreshEvery <= 0 {
		opts.RefreshEvery = 5 * time.Second
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &Index{
		repo:           opts.Repo,
		platformOrigin: opts.PlatformOrigin,
		allowPlainHTTP: opts.AllowPlainHTTP,
		refreshEvery:   opts.RefreshEvery,
		log:            opts.Log,
	}
}

// Current returns the currently active Table, or nil if none has been adopted yet.
func (idx *Index) Current() *Table {
	return idx.current.Load()
}

// OnAdopted registers a callback invoked synchronously whenever a non-null table is adopted.
func (idx *Index) OnAdopted(fn func(*Table)) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.observers = append(idx.observers, fn)
}

// Adopt installs table immediately if it is newer than the current in-memory table.
func (idx *Index) Adopt(table GrantTable) {
	idx.mu.Lock()
	cur := idx.current.Load()
	if cur != nil && cur.Version >= table.Version {
		idx.mu.Unlock()
		return
	}
	compiled := idx.compileTable(table)
	idx.current.Store(compiled)
	obs := append([]func(*Table){}, idx.observers...)
	idx.mu.Unlock()
	idx.notify(obs, compiled)
}

// Clear drops the in-memory table (used in tests/provider states).
func (idx *Index) Clear() {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.current.Store(nil)
}

// Refresh checks Postgres for a newer or changed grant table and adopts it.
func (idx *Index) Refresh(ctx context.Context) error {
	if idx.repo == nil {
		return nil
	}
	v, ok, err := idx.repo.GrantTableVersion(ctx)
	if err != nil {
		return err
	}
	idx.mu.Lock()
	cur := idx.current.Load()
	if !ok {
		if cur != nil {
			idx.log.Warn("grant table vanished from database; clearing in-memory table")
		}
		idx.current.Store(nil)
		idx.mu.Unlock()
		return nil
	}
	if cur != nil && cur.Version == v {
		idx.mu.Unlock()
		return nil
	}
	idx.mu.Unlock()

	held, err := idx.repo.HeldGrantTable(ctx)
	if err != nil {
		return err
	}
	if held == nil {
		idx.Clear()
		return nil
	}
	var table GrantTable
	if err := json.Unmarshal([]byte(held.Body), &table); err != nil {
		return fmt.Errorf("grants: corrupt stored grant table: %w", err)
	}
	table.Version = held.Version
	table.Normalize()

	idx.mu.Lock()
	compiled := idx.compileTable(table)
	idx.current.Store(compiled)
	obs := append([]func(*Table){}, idx.observers...)
	idx.mu.Unlock()
	idx.notify(obs, compiled)
	return nil
}

// Run refreshes once immediately (logging errors without failing) and then polls until ctx is done.
func (idx *Index) Run(ctx context.Context) {
	if err := idx.Refresh(ctx); err != nil && ctx.Err() == nil {
		idx.log.Warn("initial grant table refresh failed", "error", err)
	}
	ticker := time.NewTicker(idx.refreshEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := idx.Refresh(ctx); err != nil && ctx.Err() == nil {
				idx.log.Warn("grant table refresh failed", "error", err)
			}
		}
	}
}

func (idx *Index) compileTable(table GrantTable) *Table {
	table.Normalize()
	byPrincipal := make(map[string]map[string]*CompiledRoute)
	for _, r := range table.Routes {
		if r.Principal == nil || strings.TrimSpace(*r.Principal) == "" || strings.TrimSpace(r.Name) == "" {
			continue
		}
		p := strings.TrimSpace(*r.Principal)
		compiled := Compile(r, idx.platformOrigin, idx.allowPlainHTTP)
		if compiled.Problem != "" {
			idx.log.Warn("egress grant route has a problem",
				"principal", p, "route", r.Name, "problem", compiled.Problem)
		}
		if byPrincipal[p] == nil {
			byPrincipal[p] = make(map[string]*CompiledRoute)
		}
		if _, dup := byPrincipal[p][r.Name]; dup {
			idx.log.Warn("duplicate egress grant route ignored (keeping first)",
				"principal", p, "route", r.Name)
			continue
		}
		byPrincipal[p][r.Name] = compiled
	}
	var projects []string
	for p := range byPrincipal {
		if strings.HasPrefix(p, "project:") {
			projects = append(projects, p)
		}
	}
	sort.Strings(projects)
	return &Table{Version: table.Version, routes: byPrincipal, projects: projects}
}

func (idx *Index) notify(obs []func(*Table), tbl *Table) {
	for _, fn := range obs {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					idx.log.Warn("grant table observer panicked", "panic", rec)
				}
			}()
			fn(tbl)
		}()
	}
}

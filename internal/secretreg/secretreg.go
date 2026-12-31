// Package secretreg enforces compile-time registration of every secret and
// credential injector in qits-egress-goservice so GET /egress/api/secrets can
// never silently omit a held secret.
//
// This package intentionally depends only on the Go standard library so any
// internal package can accept sealed Handle[T] values without import cycles.
package secretreg

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind classifies a secret held by qits-egress-goservice.
type Kind string

const (
	KindGrantSecret       Kind = "GRANT_SECRET"
	KindOAuthClientSecret Kind = "OAUTH_CLIENT_SECRET"
	KindHarnessOAuth      Kind = "HARNESS_OAUTH"
)

// Status constants matching docs/openapi.yml EgressSecretDto.status.
const (
	StatusOK       = "OK"
	StatusExpiring = "EXPIRING"
	StatusRefused  = "REFUSED"
	StatusMissing  = "MISSING"
	StatusUnknown  = "UNKNOWN"
)

// Route is one adopted egress grant route that injects a secret.
type Route struct {
	Principal string
	Name      string
	Target    string
	Inject    string
	Methods   []string
}

// Entry is the safe, value-free metadata and health view of one held secret.
// It must never carry raw secret values, OAuth tokens, client secrets, or hashes.
type Entry struct {
	Name             string
	ShortName        string
	Kind             Kind
	Testable         bool
	ProjectSlug      *string
	SettingKey       string
	Command          string
	ManagePath       *string
	Configured       bool
	Status           string
	Consecutive401   int32
	First401At       *time.Time
	Last401At        *time.Time
	LastAcceptedAt   *time.Time
	ExpiresAt        *time.Time
	RefreshExpiresAt *time.Time
	LastRefreshAt    *time.Time
	LastRefreshError *string
	LastProbeAt      *time.Time
	LastProbeStatus  *int32
	OpenIssue        *string
	AccountLabel     *string
	Routes           []Route
	Hosts            []string
	Provider         *string
	Description      *string
	CreateTokenURL   *string
	CreateTokenNote  *string
	Permissions      []string
}

// SecretProvider supplies value-free inventory entries for one class of secret.
type SecretProvider interface {
	ProviderID() string
	Kind() Kind
	Inventory(ctx context.Context, projectFilter string) ([]Entry, error)
}

// Handle is a sealed reference to a credential or secret store of type T.
// Its fields are unexported so Register is the only constructor; a zero-value
// Handle is invalid and cannot be dereferenced.
type Handle[T any] struct {
	value      T
	registered bool
}

// Valid reports whether this Handle was minted by Register.
func (h Handle[T]) Valid() bool { return h.registered }

// Value returns the wrapped credential source, panicking if h is a zero-value
// unregistered Handle.
func (h Handle[T]) Value() T {
	if !h.registered {
		panic("secretreg: use of unregistered Handle")
	}
	return h.value
}

// Get returns the wrapped credential source and true when h was minted by
// Register, or the zero value and false for an unregistered Handle.
func (h Handle[T]) Get() (T, bool) {
	if !h.registered {
		var zero T
		return zero, false
	}
	return h.value, true
}

// Registry tracks every registered SecretProvider and aggregates their unified
// inventory.
type Registry struct {
	mu        sync.RWMutex
	byID      map[string]SecretProvider
	providers []SecretProvider
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		byID: make(map[string]SecretProvider),
	}
}

// Register binds value to provider in reg and returns the sealed Handle[T]
// required by secret injectors. Panics on nil reg, nil provider, empty/invalid
// metadata, or duplicate ProviderID().
func Register[T any](reg *Registry, value T, provider SecretProvider) Handle[T] {
	if reg == nil {
		panic("secretreg: Register called with nil Registry")
	}
	if provider == nil {
		panic("secretreg: Register called with nil SecretProvider")
	}
	id := strings.TrimSpace(provider.ProviderID())
	if id == "" {
		panic("secretreg: Register called with empty ProviderID")
	}
	if !validKind(provider.Kind()) {
		panic(fmt.Sprintf("secretreg: provider %q declared invalid kind %q", id, provider.Kind()))
	}

	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.byID == nil {
		reg.byID = make(map[string]SecretProvider)
	}
	if _, exists := reg.byID[id]; exists {
		panic(fmt.Sprintf("secretreg: duplicate provider ID %q", id))
	}
	reg.byID[id] = provider
	reg.providers = append(reg.providers, provider)
	return Handle[T]{value: value, registered: true}
}

// ProviderIDs returns the sorted list of registered provider IDs.
func (r *Registry) ProviderIDs() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]string, 0, len(r.byID))
	for id := range r.byID {
		out = append(out, id)
	}
	r.mu.RUnlock()
	sort.Strings(out)
	return out
}

// Inventory collects value-free entries from every registered provider in
// deterministic order. When projectFilter is non-empty, only entries belonging
// to that project are returned; platform-wide secrets (ProjectSlug == nil) are
// omitted.
func (r *Registry) Inventory(ctx context.Context, projectFilter string) ([]Entry, error) {
	if r == nil {
		return []Entry{}, nil
	}
	projectFilter = strings.TrimSpace(projectFilter)

	r.mu.RLock()
	providers := append([]SecretProvider(nil), r.providers...)
	r.mu.RUnlock()

	out := make([]Entry, 0)
	for _, p := range providers {
		entries, err := p.Inventory(ctx, projectFilter)
		if err != nil {
			return nil, fmt.Errorf("secretreg: provider %q inventory: %w", p.ProviderID(), err)
		}
		for _, e := range entries {
			if projectFilter != "" {
				if e.ProjectSlug == nil || strings.TrimSpace(*e.ProjectSlug) != projectFilter {
					continue
				}
			}
			if e.Routes == nil {
				e.Routes = []Route{}
			}
			if e.Hosts == nil {
				e.Hosts = []string{}
			}
			if e.Permissions == nil {
				e.Permissions = []string{}
			}
			out = append(out, e)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := kindRank(out[i].Kind), kindRank(out[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func validKind(k Kind) bool {
	switch k {
	case KindGrantSecret, KindOAuthClientSecret, KindHarnessOAuth:
		return true
	default:
		return false
	}
}

func kindRank(k Kind) int {
	switch k {
	case KindGrantSecret:
		return 0
	case KindHarnessOAuth:
		return 1
	case KindOAuthClientSecret:
		return 2
	default:
		return 3
	}
}

// Package grants compiles, indexes and refreshes the egress grant table.
package grants

import (
	"strings"
)

// GrantTable is the wire payload pushed by qits-deployments (PUT /egress/api/grant-table).
type GrantTable struct {
	Version int64     `json:"version"`
	Routes  []Route   `json:"routes"`
	Refused []Refused `json:"refused"`
}

// Normalize ensures non-nil slices and applies legacy principal fallback.
func (t *GrantTable) Normalize() {
	if t.Routes == nil {
		t.Routes = []Route{}
	}
	for i := range t.Routes {
		t.Routes[i].Normalize()
	}
	if t.Refused == nil {
		t.Refused = []Refused{}
	}
	for i := range t.Refused {
		t.Refused[i].Normalize()
	}
}

// TokenMetadata is optional token-creation metadata declared alongside an egress route (qits-5777).
type TokenMetadata struct {
	Provider    *string  `json:"provider,omitempty"`
	Owner       *string  `json:"owner,omitempty"`
	Name        *string  `json:"name,omitempty"`
	Description *string  `json:"description,omitempty"`
	ExpiresIn   *int32   `json:"expiresIn,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	URL         *string  `json:"url,omitempty"`
	Note        *string  `json:"note,omitempty"`
}

// Clone returns a deep copy of TokenMetadata (or nil).
func (m *TokenMetadata) Clone() *TokenMetadata {
	if m == nil {
		return nil
	}
	cp := *m
	if m.Permissions != nil {
		cp.Permissions = append([]string(nil), m.Permissions...)
	}
	return &cp
}

// Route is one declared route in the pushed grant table.
type Route struct {
	Principal       *string        `json:"principal"`
	Application     *string        `json:"application"`
	Environment     *string        `json:"environment"`
	DeployedVersion *string        `json:"deployedVersion"`
	Name            string         `json:"name"`
	Target          string         `json:"target"`
	Secret          *string        `json:"secret"`
	Inject          *string        `json:"inject"`
	Methods         []string       `json:"methods"`
	ProjectSlug     *string        `json:"projectSlug,omitempty"`
	Probe           *string        `json:"probe,omitempty"`
	Token           *TokenMetadata `json:"token,omitempty"`
}

// Normalize applies principal fallback ("application:<app>") and non-nil methods.
func (r *Route) Normalize() {
	if r.Methods == nil {
		r.Methods = []string{}
	}
	if r.Principal == nil || strings.TrimSpace(*r.Principal) == "" {
		if r.Application != nil && strings.TrimSpace(*r.Application) != "" {
			p := "application:" + strings.TrimSpace(*r.Application)
			r.Principal = &p
		} else {
			r.Principal = nil
		}
	}
}

// Refused is a deployment whose egress.yml was rejected by qits-deployments.
type Refused struct {
	Principal       *string `json:"principal"`
	Application     *string `json:"application"`
	DeployedVersion *string `json:"deployedVersion"`
	Reason          string  `json:"reason"`
}

// Normalize applies principal fallback ("application:<app>").
func (r *Refused) Normalize() {
	if r.Principal == nil || strings.TrimSpace(*r.Principal) == "" {
		if r.Application != nil && strings.TrimSpace(*r.Application) != "" {
			p := "application:" + strings.TrimSpace(*r.Application)
			r.Principal = &p
		} else {
			r.Principal = nil
		}
	}
}

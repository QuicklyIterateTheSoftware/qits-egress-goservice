package secretreg

import (
	"context"
	"errors"
	"testing"
)

type stubProvider struct {
	id      string
	kind    Kind
	entries []Entry
	err     error
}

func (s *stubProvider) ProviderID() string { return s.id }
func (s *stubProvider) Kind() Kind         { return s.kind }
func (s *stubProvider) Inventory(context.Context, string) ([]Entry, error) {
	return s.entries, s.err
}

func strPtr(s string) *string { return &s }

func TestRegisterAndHandleSemantics(t *testing.T) {
	var zero Handle[string]
	if zero.Valid() {
		t.Fatal("zero-value handle must not be valid")
	}
	if v, ok := zero.Get(); ok || v != "" {
		t.Fatalf("zero-value Get = (%q, %v), want (\"\", false)", v, ok)
	}
	assertPanics(t, "unregistered Value()", func() { _ = zero.Value() })

	reg := NewRegistry()
	h := Register(reg, "wrapped-store", &stubProvider{id: "p1", kind: KindGrantSecret})
	if !h.Valid() {
		t.Fatal("registered handle must be valid")
	}
	if got := h.Value(); got != "wrapped-store" {
		t.Fatalf("Value() = %q, want wrapped-store", got)
	}
	if got, ok := h.Get(); !ok || got != "wrapped-store" {
		t.Fatalf("Get() = (%q, %v), want (wrapped-store, true)", got, ok)
	}
}

func TestRegisterPanicsOnInvalidInputs(t *testing.T) {
	reg := NewRegistry()
	valid := &stubProvider{id: "ok", kind: KindGrantSecret}

	assertPanics(t, "nil registry", func() { Register(nil, 1, valid) })
	assertPanics(t, "nil provider", func() { Register(reg, 1, nil) })
	assertPanics(t, "empty provider ID", func() { Register(reg, 1, &stubProvider{id: "  ", kind: KindGrantSecret}) })
	assertPanics(t, "invalid kind", func() { Register(reg, 1, &stubProvider{id: "bad-kind", kind: "OTHER"}) })

	_ = Register(reg, 1, valid)
	assertPanics(t, "duplicate provider ID", func() { Register(reg, 2, &stubProvider{id: "ok", kind: KindHarnessOAuth}) })
}

func TestRegistryInventoryOrderingAndProjectFilter(t *testing.T) {
	reg := NewRegistry()
	Register(reg, 1, &stubProvider{
		id:   "oauth-client",
		kind: KindOAuthClientSecret,
		entries: []Entry{
			{Name: "AGY_CLIENT_SECRET", Kind: KindOAuthClientSecret, Status: StatusOK},
			{Name: "AGY_CLIENT_ID", Kind: KindOAuthClientSecret, Status: StatusOK},
		},
	})
	Register(reg, 2, &stubProvider{
		id:   "harness",
		kind: KindHarnessOAuth,
		entries: []Entry{
			{Name: "CLAUDE_OAUTH", Kind: KindHarnessOAuth, Status: StatusOK},
			{Name: "AGY_OAUTH", Kind: KindHarnessOAuth, Status: StatusMissing},
		},
	})
	Register(reg, 3, &stubProvider{
		id:   "grants",
		kind: KindGrantSecret,
		entries: []Entry{
			{Name: "PROJECT_QITS_BACKUP", Kind: KindGrantSecret, ProjectSlug: strPtr("qits"), Status: StatusOK},
			{Name: "HETZNER_DNS", Kind: KindGrantSecret, Status: StatusOK},
		},
	})

	all, err := reg.Inventory(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{
		"HETZNER_DNS",
		"PROJECT_QITS_BACKUP",
		"AGY_OAUTH",
		"CLAUDE_OAUTH",
		"AGY_CLIENT_ID",
		"AGY_CLIENT_SECRET",
	}
	if len(all) != len(wantNames) {
		t.Fatalf("got %d entries, want %d", len(all), len(wantNames))
	}
	for i, want := range wantNames {
		if all[i].Name != want {
			t.Errorf("entry[%d].Name = %q, want %q", i, all[i].Name, want)
		}
		if all[i].Routes == nil || all[i].Hosts == nil || all[i].Permissions == nil {
			t.Errorf("entry[%d] slices must be non-nil", i)
		}
	}

	filtered, err := reg.Inventory(context.Background(), "qits")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].Name != "PROJECT_QITS_BACKUP" {
		t.Fatalf("project-filtered inventory = %+v, want only PROJECT_QITS_BACKUP", filtered)
	}
}

func TestRegistryInventoryPropagatesError(t *testing.T) {
	reg := NewRegistry()
	boom := errors.New("db down")
	Register(reg, 1, &stubProvider{id: "broken", kind: KindHarnessOAuth, err: boom})
	if _, err := reg.Inventory(context.Background(), ""); !errors.Is(err, boom) {
		t.Fatalf("expected error wrapping boom, got %v", err)
	}
}

func assertPanics(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: expected panic, did not panic", label)
		}
	}()
	fn()
}

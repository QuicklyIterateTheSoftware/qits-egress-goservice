package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

func TestGoldenMasters(t *testing.T) {
	env, s, _ := start(t)
	handlers := s.handlers()
	contracts.CheckGoldenMasters(t, contracts.GoldenOptions{
		BaseURL:        env.URL,
		VolatileParams: []string{"authorization"},
		Setup: func(t *testing.T, name string) map[string]any {
			t.Helper()
			s.reset()
			fn, ok := handlers[name]
			if !ok {
				t.Fatalf("unknown golden-master state %q", name)
			}
			return fn().params
		},
	})
}

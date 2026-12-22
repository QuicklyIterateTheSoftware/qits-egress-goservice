package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

func TestGoldenMasters(t *testing.T) {
	env, s, _ := start(t)
	contracts.CheckGoldenMasters(t, contracts.GoldenOptions{
		BaseURL:        env.URL,
		VolatileParams: []string{"authorization"},
		Setup:          s.setUp,
	})
}

// setUp empties the service and brings it into one state of the golden masters.
func (s *states) setUp(t *testing.T, name string) map[string]any {
	t.Helper()
	s.reset()
	fn, ok := s.handlers()[name]
	if !ok {
		t.Fatalf("unknown golden-master state %q", name)
	}
	return fn().params
}

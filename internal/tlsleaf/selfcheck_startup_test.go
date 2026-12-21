package tlsleaf

import (
	"testing"
	"time"
)

// TlsSelfCheckTest.theFirstTableWithTheRouteRunsTheCheckOnceAndLogsOk: a table adopted
// before Run subscribes must still trigger the first check, not wait for the anchors ticker.
func TestSelfCheckRunChecksATableAdoptedBeforeRunStarts(t *testing.T) {
	f := newSCFixture(t)
	o := f.opts()
	o.Grants = scGrants(t, 1, true) // adopted before Run starts
	o.Leaves = scLeaves(t)
	o.AnchorsInterval = time.Hour
	runSelfCheck(t, NewSelfCheck(o))

	ok := f.logs.next(t, "egress tls self-check ok")
	if ok.Attrs["host"] != scHost {
		t.Fatalf("ok host = %q, want %q", ok.Attrs["host"], scHost)
	}
	if connects, _, _ := f.proxy.seen(); len(connects) != 1 {
		t.Fatalf("probed %d times, want 1", len(connects))
	}
}

package proxy

import (
	"sync/atomic"
	"time"
)

// InFlight tracks active proxied requests, tunnels, WebSockets, and forwards for graceful drain.
type InFlight struct {
	count    atomic.Int64
	draining atomic.Bool
	closed   atomic.Bool
}

// Exchange represents one tracked exchange settled exactly once.
type Exchange struct {
	parent  *InFlight
	settled atomic.Bool
	onDone  func(status int)
}

// Draining reports whether new TCP connections should be refused.
func (f *InFlight) Draining() bool { return f.draining.Load() }

// Closed reports whether the drain timeout has expired and new requests on existing connections must close.
func (f *InFlight) Closed() bool { return f.closed.Load() }

// Count returns the number of currently active exchanges.
func (f *InFlight) Count() int64 { return f.count.Load() }

// Open registers a new exchange unless closed is already true.
func (f *InFlight) Open(onDone func(status int)) *Exchange {
	if f.closed.Load() {
		return nil
	}
	f.count.Add(1)
	return &Exchange{parent: f, onDone: onDone}
}

// Settle marks this exchange finished exactly once, writing its audit line via onDone.
func (e *Exchange) Settle(status int) {
	if e == nil || !e.settled.CompareAndSwap(false, true) {
		return
	}
	if e.onDone != nil {
		e.onDone(status)
	}
	e.parent.count.Add(-1)
}

// Drain stops accepting new connections and waits up to timeout for all active exchanges to settle.
func (f *InFlight) Drain(timeout time.Duration) int64 {
	f.draining.Store(true)
	deadline := time.Now().Add(timeout)
	for f.count.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	f.closed.Store(true)
	return f.count.Load()
}

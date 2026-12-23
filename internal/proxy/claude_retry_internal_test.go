package proxy

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

type closeCounter struct {
	io.Reader
	closed int
}

func (c *closeCounter) Close() error { c.closed++; return nil }

func TestKeptBodiesStayWithinTheBudget(t *testing.T) {
	var budget atomic.Int64
	var kept []*replayBody
	for {
		b := keepBody(strings.NewReader(""), claudeReplayMaxBody, &budget)
		if b == nil {
			break
		}
		kept = append(kept, b)
	}
	if len(kept) != claudeReplayBudget/claudeReplayMaxBody || budget.Load() != claudeReplayBudget {
		t.Fatalf("%d bodies, %d bytes", len(kept), budget.Load())
	}
	for _, b := range kept {
		b.release()
		b.release()
	}
	if budget.Load() != 0 {
		t.Fatalf("%d bytes were not given back", budget.Load())
	}
}

// The transport closes the body when it is done with it. Without a second attempt that close
// reaches the client's body; with one it must not.
func TestReplayBodyClose(t *testing.T) {
	var budget atomic.Int64
	src := &closeCounter{Reader: strings.NewReader("abcdef")}
	b := keepBody(src, 6, &budget)
	_ = b.Close()
	if src.closed != 0 {
		t.Fatal("closed while a second attempt was possible")
	}
	b.release()
	if src.closed != 1 {
		t.Fatalf("closed %d times after release", src.closed)
	}

	src = &closeCounter{Reader: strings.NewReader("abcdef")}
	b = keepBody(src, 6, &budget)
	if _, err := io.ReadFull(b, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if !b.rewind() {
		t.Fatal("not rewound")
	}
	if n, err := b.Read(make([]byte, 1)); n != 0 || err != errBodyReplayed {
		t.Fatalf("the first attempt still reads: %d %v", n, err)
	}
	_ = b.Close()
	b.release()
	if raw, err := io.ReadAll(b.replay); err != nil || string(raw) != "abcdef" || src.closed != 0 {
		t.Fatalf("%q %v, closed %d times", raw, err, src.closed)
	}
	if _ = b.replay.Close(); src.closed != 1 {
		t.Fatal("the second attempt's close did not reach the source")
	}
}

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

const forwardReadLimit = 16 * 1024 * 1024 // generous frame ceiling; bounded TCP copy provides backpressure

// ForwardDoor serves GET /egress/api/forward on the management listener (8080/443),
// splicing WebSocket frames to the local 8081 proxy with caller attribution.
type ForwardDoor struct {
	Identity    *identity.CallerIdentity
	Forwards    *ForwardedCallers
	InFlight    *InFlight
	ProxyPort   func() int
	AuditLogger *slog.Logger
	Dialer      *net.Dialer
}

// ServeHTTP handles GET /egress/api/forward.
func (d *ForwardDoor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	audit := NewAuditLine(d.AuditLogger, http.MethodGet, "/egress/api/forward").Forwarded()
	authHeader := r.Header.Get("Authorization")
	verdict := d.Identity.Identify(r.Context(), authHeader)
	if !verdict.Admitted {
		if verdict.Status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="qits-egress"`)
		}
		audit.Deny(verdict.Reason)
		writeProxyJSON(w, verdict.Status, map[string]any{"error": verdict.Message})
		audit.Write(verdict.Status)
		return
	}
	audit.Principal(verdict.Principal.String())

	if !IsWebSocketUpgrade(r) {
		audit.Deny("not-an-upgrade")
		writeProxyJSON(w, http.StatusBadRequest, map[string]any{"error": "a websocket upgrade is required"})
		audit.Write(http.StatusBadRequest)
		return
	}

	port := 0
	if d.ProxyPort != nil {
		port = d.ProxyPort()
	}
	dialer := d.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 60 * time.Second}
	}
	outbound, err := dialer.DialContext(r.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		audit.Deny("listener-unreachable")
		writeProxyJSON(w, http.StatusBadGateway, map[string]any{"error": "the proxy listener cannot be reached"})
		audit.Write(http.StatusBadGateway)
		return
	}

	localPort := outbound.LocalAddr().(*net.TCPAddr).Port
	fwd := &Forward{
		Verdict: verdict,
		Bearer:  RawBearer(authHeader),
	}
	d.Forwards.Register(localPort, fwd)

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			d.Forwards.Release(localPort, fwd)
			_ = outbound.Close()
		})
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin already gated by direct ingress / non-browser CLI callers
	})
	if err != nil {
		release()
		audit.Deny("bad-upgrade")
		audit.Write(http.StatusBadRequest)
		return
	}
	ws.SetReadLimit(forwardReadLimit)

	audit.Allow().Reason("forward").UpstreamAnswered()
	var exchange *Exchange
	if d.InFlight != nil {
		exchange = d.InFlight.Open(func(status int) {
			audit.Write(status)
		})
	}
	defer func() {
		release()
		_ = ws.CloseNow()
		if exchange != nil {
			exchange.Settle(http.StatusSwitchingProtocols)
		} else {
			audit.Write(http.StatusSwitchingProtocols)
		}
	}()

	// A close on either side closes the other (as in the Java ForwardDoor.splice).
	// Bidirectional splice: WS frames -> outbound TCP, outbound TCP -> WS binary frames.
	// Synchronous Read/Write in two goroutines naturally applies TCP/WebSocket backpressure
	// with a fixed 32 KiB buffer per direction (bounded memory even under TLS).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)

	// Client WS -> loopback 8081 TCP
	go func() {
		defer wg.Done()
		defer cancel()
		// The client side ended: close the loopback socket fully so the other
		// goroutine's blocked Read returns and the forward settles promptly.
		defer func() { _ = outbound.Close() }()
		buf := make([]byte, 32*1024)
		for {
			_, reader, err := ws.Reader(ctx)
			if err != nil {
				return
			}
			if _, err := io.CopyBuffer(outbound, reader, buf); err != nil {
				return
			}
		}
	}()

	// Loopback 8081 TCP -> Client WS (binary messages)
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := outbound.Read(buf)
			if n > 0 {
				if werr := ws.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				_ = ws.Close(websocket.StatusNormalClosure, "")
				return
			}
		}
	}()

	wg.Wait()
}

func writeProxyJSON(w http.ResponseWriter, status int, body any) {
	raw, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

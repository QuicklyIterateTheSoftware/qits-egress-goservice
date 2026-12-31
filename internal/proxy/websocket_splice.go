package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type wsSpliceOptions struct {
	Host        string
	Port        int
	SSL         bool
	Path        string // raw path + optional ?query
	Authority   string // Host header value
	Headers     http.Header
	DropCookies bool
	Scrubber    *Scrubber
	TLSConfig   *tls.Config
	Dial        func(ctx context.Context) (net.Conn, error)
	DialTimeout time.Duration
	Audit       *AuditLine
	Exchange    *Exchange
}

// serveWebSocketSplice dials the upstream directly, sends an HTTP/1.1 Upgrade request
// with rewritten/injected headers, scrubs the 101 response headers (never frames), and
// splices both raw TCP sockets bidirectionally until close.
func serveWebSocketSplice(w http.ResponseWriter, r *http.Request, opts wsSpliceOptions) {
	opts.Audit.Reason("websocket")

	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 60 * time.Second}
	addr := net.JoinHostPort(opts.Host, fmt.Sprintf("%d", opts.Port))

	var upConn net.Conn
	var err error
	if opts.Dial != nil {
		dialCtx, cancel := context.WithTimeout(r.Context(), timeout)
		upConn, err = opts.Dial(dialCtx)
		cancel()
	} else if opts.SSL {
		tlsCfg := &tls.Config{
			ServerName: opts.Host,
			NextProtos: []string{"http/1.1"},
		}
		if opts.TLSConfig != nil {
			tlsCfg = opts.TLSConfig.Clone()
			tlsCfg.ServerName = opts.Host
			tlsCfg.NextProtos = []string{"http/1.1"}
		}
		upConn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		upConn, err = dialer.DialContext(r.Context(), "tcp", addr)
	}
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusServiceUnavailable
		}
		writeProxyJSON(w, status, map[string]any{"error": "the WebSocket upgrade failed"})
		opts.Exchange.Settle(status)
		return
	}

	// Build raw HTTP/1.1 upgrade request
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", opts.Path)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", opts.Authority)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	for k, vals := range opts.Headers {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	_ = upConn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(upConn, reqBuf.String()); err != nil {
		upConn.Close()
		writeProxyJSON(w, http.StatusBadGateway, map[string]any{"error": "the WebSocket upgrade failed"})
		opts.Exchange.Settle(http.StatusBadGateway)
		return
	}

	upReader := bufio.NewReader(upConn)
	upResp, err := http.ReadResponse(upReader, r)
	if err != nil {
		upConn.Close()
		writeProxyJSON(w, http.StatusBadGateway, map[string]any{"error": "the WebSocket upgrade failed"})
		opts.Exchange.Settle(http.StatusBadGateway)
		return
	}
	_ = upConn.SetDeadline(time.Time{})
	opts.Audit.UpstreamAnswered()

	if upResp.StatusCode != http.StatusSwitchingProtocols {
		upResp.Body.Close()
		upConn.Close()
		writeProxyJSON(w, upResp.StatusCode, map[string]any{"error": "the WebSocket upgrade failed"})
		opts.Exchange.Settle(upResp.StatusCode)
		return
	}

	respHeaders := upResp.Header.Clone()
	if opts.DropCookies {
		respHeaders.Del("Set-Cookie")
	}
	if opts.Scrubber != nil {
		opts.Scrubber.ScrubHeaders(respHeaders)
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upConn.Close()
		writeProxyJSON(w, http.StatusBadGateway, map[string]any{"error": "the WebSocket upgrade failed"})
		opts.Exchange.Settle(http.StatusBadGateway)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		upConn.Close()
		opts.Exchange.Settle(http.StatusBadGateway)
		return
	}

	// Write 101 Switching Protocols response directly to hijacked client socket
	var respBuf strings.Builder
	respBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	for k, vals := range respHeaders {
		for _, v := range vals {
			fmt.Fprintf(&respBuf, "%s: %s\r\n", k, v)
		}
	}
	respBuf.WriteString("\r\n")
	if _, err := io.WriteString(clientConn, respBuf.String()); err != nil {
		clientConn.Close()
		upConn.Close()
		opts.Exchange.Settle(http.StatusSwitchingProtocols)
		return
	}

	spliceConns(clientConn, clientRW.Reader, upConn, upReader, func() {
		opts.Exchange.Settle(http.StatusSwitchingProtocols)
	})
}

// spliceConns copies bytes bidirectionally between client and upstream until both sides finish,
// closing both connections and invoking onDone exactly once.
func spliceConns(clientConn net.Conn, clientReader io.Reader, upConn net.Conn, upReader io.Reader, onDone func()) {
	defer func() {
		_ = clientConn.Close()
		_ = upConn.Close()
		if onDone != nil {
			onDone()
		}
	}()
	if clientReader == nil {
		clientReader = clientConn
	}
	if upReader == nil {
		upReader = upConn
	}

	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst net.Conn, src io.Reader) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copySide(upConn, clientReader)
	go copySide(clientConn, upReader)
	wg.Wait()
}

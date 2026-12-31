package proxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func buildSTUNBindingRequest(username string) []byte {
	userBytes := []byte(username)
	paddedLen := (len(userBytes) + 3) &^ 3
	// Include a dummy PRIORITY attribute (0x0024, 4 bytes) before USERNAME to test attribute walking.
	attrTotal := (4 + 4) + (4 + paddedLen)
	pkt := make([]byte, 20+attrTotal)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)          // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], uint16(attrTotal))
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442) // Magic Cookie
	copy(pkt[8:20], []byte("txid12345678"))
	// PRIORITY attribute
	binary.BigEndian.PutUint16(pkt[20:22], 0x0024)
	binary.BigEndian.PutUint16(pkt[22:24], 4)
	binary.BigEndian.PutUint32(pkt[24:28], 1853824767)
	// USERNAME attribute
	binary.BigEndian.PutUint16(pkt[28:30], 0x0006)
	binary.BigEndian.PutUint16(pkt[30:32], uint16(len(userBytes)))
	copy(pkt[32:32+len(userBytes)], userBytes)
	return pkt
}

func frameRFC4571(payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(payload)))
	copy(out[2:], payload)
	return out
}

func TestParseAndRewriteMediaAnswer(t *testing.T) {
	sdp := strings.Join([]string{
		"v=0",
		"o=- 42 2 IN IP4 127.0.0.1",
		"s=-",
		"t=0 0",
		"m=audio 9 UDP/TLS/RTP/SAVPF 111",
		"c=IN IP4 0.0.0.0",
		"a=ice-ufrag:ufragAnthropic1",
		"a=ice-pwd:supersecreticepassword1234",
		"a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF",
		"a=setup:active",
		"a=x-dtls13",
		"a=ice-options:goog-sped-v1",
		"a=rtpmap:111 opus/48000/2",
		"a=ssrc:99887766 cname:anthropic",
		// Private candidates must be ignored and stripped
		"a=candidate:99 1 udp 2130706431 10.0.0.5 40000 typ host",
		"a=candidate:98 1 udp 2130706430 127.0.0.1 40000 typ host",
		"a=candidate:97 1 udp 2130706429 169.254.169.254 40000 typ host",
		"a=candidate:96 1 udp 2130706428 100.64.0.1 40000 typ host",
		// Two public UDP candidates -> highest priority wins
		"a=candidate:1 1 udp 1000 198.51.100.11 40001 typ host",
		"a=candidate:2 1 udp 2000 198.51.100.10 40000 typ srflx raddr 10.0.0.1 rport 40000",
		// TCP active ignored; TCP passive selected
		"a=candidate:3 1 tcp 3000 198.51.100.12 40002 typ host tcptype active",
		"a=candidate:4 1 tcp 1500 198.51.100.10 40003 typ host tcptype passive",
		"a=end-of-candidates",
	}, "\r\n") + "\r\n"

	msg, _ := json.Marshal(map[string]any{
		"type":    "media_answer",
		"call_id": "call-123",
		"sdp":     sdp,
	})

	rewritten, info, matched, err := proxy.ParseAndRewriteMediaAnswer(msg, 3129)
	if err != nil || !matched || info == nil {
		t.Fatalf("unexpected result: matched=%v info=%+v err=%v", matched, info, err)
	}
	if info.IceUfrag != "ufragAnthropic1" {
		t.Fatalf("ice_ufrag=%q", info.IceUfrag)
	}
	if info.UDPTarget != "198.51.100.10:40000" {
		t.Fatalf("udp_target=%q, want 198.51.100.10:40000", info.UDPTarget)
	}
	if info.TCPTarget != "198.51.100.10:40003" {
		t.Fatalf("tcp_target=%q, want 198.51.100.10:40003", info.TCPTarget)
	}

	var parsed map[string]any
	if err := json.Unmarshal(rewritten, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["call_id"] != "call-123" {
		t.Fatalf("sibling field lost: %v", parsed)
	}
	outSDP, _ := parsed["sdp"].(string)
	for _, mustKeep := range []string{
		"a=ice-ufrag:ufragAnthropic1\r\n",
		"a=ice-pwd:supersecreticepassword1234\r\n",
		"a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF\r\n",
		"a=setup:active\r\n",
		"a=x-dtls13\r\n",
		"a=ice-options:goog-sped-v1\r\n",
		"a=rtpmap:111 opus/48000/2\r\n",
		"a=ssrc:99887766 cname:anthropic\r\n",
		"a=candidate:1 1 udp 2122260223 127.0.0.1 3129 typ host\r\n",
		"a=candidate:2 1 tcp 1518280447 127.0.0.1 3129 typ host tcptype passive\r\n",
		"a=end-of-candidates\r\n",
	} {
		if !strings.Contains(outSDP, mustKeep) {
			t.Errorf("rewritten SDP missing %q\nfull SDP:\n%s", mustKeep, outSDP)
		}
	}
	for _, mustStrip := range []string{"198.51.100.10", "198.51.100.11", "198.51.100.12", "10.0.0.5", "169.254.169.254", "100.64.0.1"} {
		if strings.Contains(outSDP, mustStrip) {
			t.Errorf("rewritten SDP still contains %q", mustStrip)
		}
	}
}

func TestParseAndRewriteMediaAnswerRejectionsAndPassthrough(t *testing.T) {
	t.Run("private-only candidates rejected", func(t *testing.T) {
		sdp := "v=0\r\na=ice-ufrag:u1\r\na=candidate:1 1 udp 2000 10.1.2.3 5000 typ host\r\na=candidate:2 1 udp 1999 127.0.0.1 5001 typ host\r\na=candidate:3 1 tcp 1998 192.168.1.1 5002 typ host tcptype passive\r\n"
		msg, _ := json.Marshal(map[string]any{"type": "media_answer", "sdp": sdp})
		_, _, matched, err := proxy.ParseAndRewriteMediaAnswer(msg, 3129)
		if !matched || err == nil {
			t.Fatalf("expected anti-SSRF error, got matched=%v err=%v", matched, err)
		}
	})

	t.Run("missing ice-ufrag rejected", func(t *testing.T) {
		sdp := "v=0\r\na=candidate:1 1 udp 2000 203.0.113.5 5000 typ host\r\n"
		msg, _ := json.Marshal(map[string]any{"type": "media_answer", "sdp": sdp})
		_, _, matched, err := proxy.ParseAndRewriteMediaAnswer(msg, 3129)
		if !matched || err == nil {
			t.Fatalf("expected missing ufrag error, got matched=%v err=%v", matched, err)
		}
	})

	t.Run("udp-only omits tcp candidate", func(t *testing.T) {
		sdp := "v=0\r\na=ice-ufrag:u2\r\na=candidate:1 1 udp 2000 203.0.113.5 5000 typ host\r\n"
		msg, _ := json.Marshal(map[string]any{"type": "media_answer", "sdp": sdp})
		rewritten, info, matched, err := proxy.ParseAndRewriteMediaAnswer(msg, 4129)
		if err != nil || !matched || info.UDPTarget != "203.0.113.5:5000" || info.TCPTarget != "" {
			t.Fatalf("got matched=%v info=%+v err=%v", matched, info, err)
		}
		if !strings.Contains(string(rewritten), "127.0.0.1 4129 typ host") || strings.Contains(string(rewritten), "tcptype passive") {
			t.Fatalf("unexpected rewritten SDP: %s", rewritten)
		}
	})

	t.Run("non-media_answer passes through untouched", func(t *testing.T) {
		raw := []byte(`{"type":"ping","seq":1}`)
		out, info, matched, err := proxy.ParseAndRewriteMediaAnswer(raw, 3129)
		if err != nil || matched || info != nil || !bytes.Equal(out, raw) {
			t.Fatalf("expected passthrough, got matched=%v info=%+v err=%v out=%s", matched, info, err, out)
		}
	})
}

func TestParseSTUNBindingUsername(t *testing.T) {
	pkt := buildSTUNBindingRequest("remoteUfrag1:localUfrag9")
	rem, loc, err := proxy.ParseSTUNBindingUsername(pkt)
	if err != nil || rem != "remoteUfrag1" || loc != "localUfrag9" {
		t.Fatalf("got (%q, %q, %v)", rem, loc, err)
	}

	// Non-Binding-Request rejected
	badType := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint16(badType[0:2], 0x0101)
	if _, _, err := proxy.ParseSTUNBindingUsername(badType); err == nil {
		t.Fatal("expected non-Binding-Request to fail")
	}

	// Bad magic cookie rejected
	badCookie := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint32(badCookie[4:8], 0xDEADBEEF)
	if _, _, err := proxy.ParseSTUNBindingUsername(badCookie); err == nil {
		t.Fatal("expected bad magic cookie to fail")
	}

	// Missing colon in USERNAME rejected
	if _, _, err := proxy.ParseSTUNBindingUsername(buildSTUNBindingRequest("nocolon")); err == nil {
		t.Fatal("expected USERNAME without colon to fail")
	}
}

func TestVoiceWebRTCSignalingAndMediaRelayEndToEnd(t *testing.T) {
	realAccess := "voice-real-" + "access-token"
	realRefresh := "voice-real-" + "refresh-token"
	const (
		publicUDP = "198.51.100.10:40000"
		publicTCP = "198.51.100.10:40001"
		ufrag     = "anthUfrag42"
	)

	// Start local UDP echo server standing in for Anthropic's public UDP media server.
	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(append([]byte("udp-echo:"), buf[:n]...), addr)
		}
	}()

	// Start local TCP echo server standing in for Anthropic's public TCP media server.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				for {
					if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
						return
					}
					n := binary.BigEndian.Uint16(lenBuf[:])
					body := make([]byte, n)
					if _, err := io.ReadFull(conn, body); err != nil {
						return
					}
					reply := frameRFC4571(append([]byte("tcp-echo:"), body...))
					if _, err := conn.Write(reply); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// Start fake Anthropic /api/ws/voice/webrtc signaling TLS server.
	var gotAuth atomic.Value
	signalingDone := make(chan struct{})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Set-Cookie", "anthropic_session=secret")
		w.Header().Set("X-Debug-Leak", "tok="+realAccess)
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		defer close(signalingDone)

		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()

		// Read client's media_offer
		typ, offer, err := c.Read(ctx)
		if err != nil || typ != websocket.MessageText || !strings.Contains(string(offer), "media_offer") {
			return
		}
		// Send media_answer containing public UDP/TCP + private candidate
		sdp := strings.Join([]string{
			"v=0",
			"m=audio 9 UDP/TLS/RTP/SAVPF 111",
			"a=ice-ufrag:" + ufrag,
			"a=ice-pwd:pwd1234567890",
			"a=fingerprint:sha-256 11:22:33",
			"a=setup:active",
			"a=x-dtls13",
			"a=candidate:9 1 udp 2130706431 10.0.0.9 40000 typ host",
			"a=candidate:1 1 udp 2122260223 198.51.100.10 40000 typ host",
			"a=candidate:2 1 tcp 1518280447 198.51.100.10 40001 typ host tcptype passive",
		}, "\r\n") + "\r\n"
		ans, _ := json.Marshal(map[string]any{"type": "media_answer", "sdp": sdp})
		if err := c.Write(ctx, websocket.MessageText, ans); err != nil {
			return
		}
		// Keep signaling open until client closes
		_, _, _ = c.Read(ctx)
	}))
	defer upstream.Close()

	hub := &proxy.VoiceMediaHub{
		MediaPort:          3129,
		AliveCheckInterval: 50 * time.Millisecond,
		IdleTimeout:        5 * time.Second,
		DialUDP: func(ctx context.Context, target string) (net.Conn, error) {
			if target != publicUDP {
				return nil, fmt.Errorf("unexpected UDP dial target %q", target)
			}
			return net.Dial("udp4", udpSrv.LocalAddr().String())
		},
		DialTCP: func(ctx context.Context, target string) (net.Conn, error) {
			if target != publicTCP {
				return nil, fmt.Errorf("unexpected TCP dial target %q", target)
			}
			return net.Dial("tcp4", tcpLn.Addr().String())
		},
	}

	env := testkit.Start(t, testkit.Options{
		VoiceMediaHub: hub,
		ClaudeDialer: func(ctx context.Context, host string, port int) (net.Conn, *tls.Config, bool) {
			if host != "api.anthropic.com" || port != 443 {
				return nil, nil, false
			}
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
			if err != nil {
				return nil, nil, false
			}
			return c, &tls.Config{InsecureSkipVerify: true}, true
		},
	})
	if err := env.Repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:  realAccess,
		RefreshToken: realRefresh,
		ExpiresAt:    time.Now().Add(8 * time.Hour),
		Scopes:       "user:inference user:voice",
		Source:       "voice webrtc test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.ClaudeCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	agentATok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-a", "agent": "agent-a", "project": "p1"})
	agentBTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-b", "agent": "agent-b", "project": "p1"})

	// Connect signaling WebSocket through proxy CONNECT + TLS interception.
	proxyURL := &url.URL{
		Scheme: "http",
		User:   url.UserPassword("qits", agentATok),
		Host:   fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()),
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    env.CA.Pool,
				NextProtos: []string{"http/1.1"},
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sigWS, sigResp, err := websocket.Dial(ctx, "wss://api.anthropic.com/api/ws/voice/webrtc", &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{"Authorization": {"Bearer " + claude.Placeholder}},
	})
	if err != nil {
		t.Fatalf("signaling dial: %v", err)
	}
	defer sigWS.CloseNow()

	if sigResp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie leaked on signaling 101: %q", sigResp.Header.Get("Set-Cookie"))
	}
	if strings.Contains(sigResp.Header.Get("X-Debug-Leak"), realAccess) {
		t.Fatalf("real token leaked on signaling 101: %q", sigResp.Header.Get("X-Debug-Leak"))
	}
	if got, _ := gotAuth.Load().(string); got != "Bearer "+realAccess {
		t.Fatalf("upstream saw Authorization=%q, want real Bearer", got)
	}

	if err := sigWS.Write(ctx, websocket.MessageText, []byte(`{"type":"media_offer","sdp":"v=0\r\n"}`)); err != nil {
		t.Fatal(err)
	}
	typ, ansRaw, err := sigWS.Read(ctx)
	if err != nil || typ != websocket.MessageText {
		t.Fatalf("read media_answer: typ=%v err=%v", typ, err)
	}
	var ansObj map[string]string
	if err := json.Unmarshal(ansRaw, &ansObj); err != nil {
		t.Fatal(err)
	}
	gotSDP := ansObj["sdp"]
	if !strings.Contains(gotSDP, "a=candidate:1 1 udp 2122260223 127.0.0.1 3129 typ host") ||
		!strings.Contains(gotSDP, "a=candidate:2 1 tcp 1518280447 127.0.0.1 3129 typ host tcptype passive") ||
		!strings.Contains(gotSDP, "a=x-dtls13") ||
		strings.Contains(gotSDP, "198.51.100.10") ||
		strings.Contains(gotSDP, "10.0.0.9") {
		t.Fatalf("unexpected rewritten SDP:\n%s", gotSDP)
	}

	mediaURL := "ws" + strings.TrimPrefix(env.URL, "http") + "/egress/api/voice-media"
	stunPkt := buildSTUNBindingRequest(ufrag + ":clientUfrag1")

	// 1. Wrong principal MUST be refused.
	t.Run("wrong principal refused", func(t *testing.T) {
		wsB, _, err := websocket.Dial(ctx, mediaURL+"?proto=udp", &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + agentBTok}},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer wsB.CloseNow()
		if err := wsB.Write(ctx, websocket.MessageBinary, stunPkt); err != nil {
			t.Fatal(err)
		}
		_, _, err = wsB.Read(ctx)
		if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
			t.Fatalf("expected StatusPolicyViolation for wrong principal, got %v", err)
		}
	})

	// 2. UDP media relay works bidirectionally.
	udpWS, _, err := websocket.Dial(ctx, mediaURL+"?proto=udp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentATok}},
	})
	if err != nil {
		t.Fatalf("media udp dial: %v", err)
	}
	defer udpWS.CloseNow()
	if err := udpWS.Write(ctx, websocket.MessageBinary, stunPkt); err != nil {
		t.Fatal(err)
	}
	_, echo1, err := udpWS.Read(ctx)
	if err != nil || !bytes.Equal(echo1, append([]byte("udp-echo:"), stunPkt...)) {
		t.Fatalf("UDP STUN echo mismatch: err=%v len=%d", err, len(echo1))
	}
	if err := udpWS.Write(ctx, websocket.MessageBinary, []byte("dtls-packet-1")); err != nil {
		t.Fatal(err)
	}
	_, echo2, err := udpWS.Read(ctx)
	if err != nil || string(echo2) != "udp-echo:dtls-packet-1" {
		t.Fatalf("UDP DTLS echo mismatch: %q %v", echo2, err)
	}

	// 3. TCP media relay works bidirectionally (even with split RFC 4571 frames).
	tcpWS, _, err := websocket.Dial(ctx, mediaURL+"?proto=tcp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentATok}},
	})
	if err != nil {
		t.Fatalf("media tcp dial: %v", err)
	}
	defer tcpWS.CloseNow()
	framedSTUN := frameRFC4571(stunPkt)
	// Split across two WS binary frames to test stream reassembly.
	if err := tcpWS.Write(ctx, websocket.MessageBinary, framedSTUN[:5]); err != nil {
		t.Fatal(err)
	}
	if err := tcpWS.Write(ctx, websocket.MessageBinary, framedSTUN[5:]); err != nil {
		t.Fatal(err)
	}
	_, tcpEcho, err := tcpWS.Read(ctx)
	wantTCPEcho := frameRFC4571(append([]byte("tcp-echo:"), stunPkt...))
	if err != nil || !bytes.Equal(tcpEcho, wantTCPEcho) {
		t.Fatalf("TCP STUN echo mismatch: err=%v got=%d want=%d", err, len(tcpEcho), len(wantTCPEcho))
	}

	// 4. Cross-replica media relay (Replica B shares ONLY Postgres with Replica A).
	replicaBHub := &proxy.VoiceMediaHub{
		Repo:               env.Repo,
		AliveCheckInterval: 40 * time.Millisecond,
		IdleTimeout:        5 * time.Second,
		DialUDP: func(ctx context.Context, target string) (net.Conn, error) {
			return net.Dial("udp4", udpSrv.LocalAddr().String())
		},
	}
	baseDoor := env.Handler.VoiceMediaDoor.(*proxy.VoiceMediaDoor)
	replicaBSrv := httptest.NewServer(&proxy.VoiceMediaDoor{
		Identity:    baseDoor.Identity,
		Hub:         replicaBHub,
		AuditLogger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	defer replicaBSrv.Close()

	replicaBWS, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(replicaBSrv.URL, "http")+"/egress/api/voice-media?proto=udp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentATok}},
	})
	if err != nil {
		t.Fatalf("replica B dial: %v", err)
	}
	defer replicaBWS.CloseNow()
	if err := replicaBWS.Write(ctx, websocket.MessageBinary, stunPkt); err != nil {
		t.Fatal(err)
	}
	if _, repEcho, err := replicaBWS.Read(ctx); err != nil || !bytes.HasPrefix(repEcho, []byte("udp-echo:")) {
		t.Fatalf("replica B UDP echo failed: %v %q", err, repEcho)
	}

	// 5. Socket cap (4 per session on Replica A): we already have 2 (udpWS, tcpWS); open 2 more, then 5th must be refused.
	var extraSockets []*websocket.Conn
	for i := 0; i < 2; i++ {
		w, _, err := websocket.Dial(ctx, mediaURL+"?proto=udp", &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + agentATok}},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer w.CloseNow()
		if err := w.Write(ctx, websocket.MessageBinary, stunPkt); err != nil {
			t.Fatal(err)
		}
		if _, _, err := w.Read(ctx); err != nil {
			t.Fatalf("socket %d failed: %v", i+3, err)
		}
		extraSockets = append(extraSockets, w)
	}
	ws5, _, err := websocket.Dial(ctx, mediaURL+"?proto=udp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentATok}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws5.CloseNow()
	if err := ws5.Write(ctx, websocket.MessageBinary, stunPkt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ws5.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("expected 5th socket to be refused with StatusPolicyViolation, got %v", err)
	}
	_ = extraSockets

	// 6. Close signaling on Replica A -> Postgres row deleted, Replica A relay closes immediately,
	//    AND Replica B relay tears down automatically via cross-replica session-alive check!
	_ = sigWS.Close(websocket.StatusNormalClosure, "hangup")
	select {
	case <-signalingDone:
	case <-time.After(3 * time.Second):
		t.Fatal("signaling did not close")
	}

	teardownCtx, teardownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer teardownCancel()
	if _, _, err := udpWS.Read(teardownCtx); err == nil {
		t.Fatal("expected Replica A UDP relay to close when signaling closed")
	}
	if _, _, err := replicaBWS.Read(teardownCtx); err == nil {
		t.Fatal("expected Replica B UDP relay to tear down after cross-replica session deletion")
	}

	// Subsequent media dial for the closed session must be refused.
	wsAfter, _, err := websocket.Dial(ctx, mediaURL+"?proto=udp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentATok}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wsAfter.CloseNow()
	if err := wsAfter.Write(ctx, websocket.MessageBinary, stunPkt); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wsAfter.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("expected closed session to be refused, got %v", err)
	}
}

func TestVoiceMediaDoorTCPToUDPTranslationAndValidation(t *testing.T) {
	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(append([]byte("xlate:"), buf[:n]...), addr)
		}
	}()

	hub := &proxy.VoiceMediaHub{
		AliveCheckInterval: 50 * time.Millisecond,
		IdleTimeout:        2 * time.Second,
		DialUDP: func(ctx context.Context, target string) (net.Conn, error) {
			return net.Dial("udp4", udpSrv.LocalAddr().String())
		},
	}
	env := testkit.Start(t, testkit.Options{VoiceMediaHub: hub})
	agentTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-x", "agent": "agent-x", "project": "p1"})

	// Insert UDP-only session directly in Postgres.
	udpTarget := "203.0.113.20:41000"
	var id [16]byte
	id[0] = 1
	now := time.Now().UTC()
	if err := env.Repo.UpsertVoiceMediaSession(context.Background(), store.VoiceMediaSession{
		ID:        id,
		IceUfrag:  "udpOnlyUfrag",
		Principal: "agent:agent-x",
		UDPTarget: &udpTarget,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}, now, 4); err != nil {
		t.Fatal(err)
	}

	// Bad proto query param -> 400
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/egress/api/voice-media?proto=sctp", nil)
	req.Header.Set("Authorization", "Bearer "+agentTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid proto, got %d", resp.StatusCode)
	}

	// Non-upgrade GET -> 400
	req2, _ := http.NewRequest(http.MethodGet, env.URL+"/egress/api/voice-media?proto=udp", nil)
	req2.Header.Set("Authorization", "Bearer "+agentTok)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-upgrade, got %d", resp2.StatusCode)
	}

	// Expired session is refused
	var expID [16]byte
	expID[0] = 2
	if err := env.Repo.UpsertVoiceMediaSession(context.Background(), store.VoiceMediaSession{
		ID:        expID,
		IceUfrag:  "expiredUfrag",
		Principal: "agent:agent-x",
		UDPTarget: &udpTarget,
		ExpiresAt: now.Add(-time.Minute),
		CreatedAt: now.Add(-2 * time.Hour),
	}, now.Add(-2*time.Hour), 4); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsExp, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(env.URL, "http")+"/egress/api/voice-media?proto=udp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentTok}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wsExp.CloseNow()
	if err := wsExp.Write(ctx, websocket.MessageBinary, buildSTUNBindingRequest("expiredUfrag:loc")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wsExp.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("expected expired session refused with StatusPolicyViolation, got %v", err)
	}

	// TCP client talking to UDP-only session -> RFC 4571 <-> UDP datagram translation
	wsTCP, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(env.URL, "http")+"/egress/api/voice-media?proto=tcp", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + agentTok}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wsTCP.CloseNow()
	stunPkt := buildSTUNBindingRequest("udpOnlyUfrag:loc")
	if err := wsTCP.Write(ctx, websocket.MessageBinary, frameRFC4571(stunPkt)); err != nil {
		t.Fatal(err)
	}
	_, got, err := wsTCP.Read(ctx)
	want := frameRFC4571(append([]byte("xlate:"), stunPkt...))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("TCP->UDP translation mismatch: err=%v got=%d want=%d", err, len(got), len(want))
	}
}

func TestVoiceWebRTCRejectsPrivateOnlyCandidatesEndToEnd(t *testing.T) {
	realAccess := "voice-ssrf-" + "access-token"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		sdp := "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=ice-ufrag:ssrfUfrag\r\na=candidate:1 1 udp 2122260223 169.254.169.254 40000 typ host\r\n"
		ans, _ := json.Marshal(map[string]any{"type": "media_answer", "sdp": sdp})
		_ = c.Write(ctx, websocket.MessageText, ans)
		_, _, _ = c.Read(ctx)
	}))
	defer upstream.Close()

	env := testkit.Start(t, testkit.Options{
		ClaudeDialer: func(ctx context.Context, host string, port int) (net.Conn, *tls.Config, bool) {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
			if err != nil {
				return nil, nil, false
			}
			return c, &tls.Config{InsecureSkipVerify: true}, true
		},
	})
	if err := env.Repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:  realAccess,
		RefreshToken: "voice-ssrf-" + "refresh-token",
		ExpiresAt:    time.Now().Add(8 * time.Hour),
		Scopes:       "user:inference user:voice",
		Source:       "ssrf test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.ClaudeCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	tok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-ssrf", "agent": "ag-ssrf", "project": "p1"})
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{
				Scheme: "http",
				User:   url.UserPassword("qits", tok),
				Host:   fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()),
			}),
			TLSClientConfig: &tls.Config{RootCAs: env.CA.Pool, NextProtos: []string{"http/1.1"}},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://api.anthropic.com/api/ws/voice/webrtc", &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{"Authorization": {"Bearer " + claude.Placeholder}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()

	_, _, err = ws.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("expected StatusPolicyViolation when only private candidates offered, got %v", err)
	}

	sess, err := env.Repo.LookupVoiceMediaSession(context.Background(), "ssrfUfrag", "agent:ag-ssrf", time.Now().UTC())
	if err != nil || sess != nil {
		t.Fatalf("expected no session persisted for private candidate, got sess=%+v err=%v", sess, err)
	}
}

func TestPlaceholderScopeUpgradeRefreshProxy(t *testing.T) {
	initialAccess := "claude-init-" + "access"
	initialRefresh := "claude-init-" + "refresh"
	rotatedAccess := "claude-rot-" + "access"
	rotatedRefresh := "claude-rot-" + "refresh"

	var mu sync.Mutex
	var upstreamCalls int
	var lastScope string
	var refuseNext atomic.Bool

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		upstreamCalls++
		lastScope = body["scope"]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if refuseNext.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_scope"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token_type":    "Bearer",
			"access_token":  rotatedAccess,
			"refresh_token": rotatedRefresh,
			"expires_in":    28800,
			"scope":         body["scope"],
		})
	}))
	defer tokenSrv.Close()

	env := testkit.Start(t, testkit.Options{
		ClaudeTokenURL: tokenSrv.URL + "/v1/oauth/token",
	})
	if err := env.Repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:  initialAccess,
		RefreshToken: initialRefresh,
		ExpiresAt:    time.Now().Add(8 * time.Hour),
		Scopes:       "user:inference user:profile",
		Source:       "scope upgrade test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.ClaudeCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	tok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-sc", "agent": "ag-sc", "project": "p1"})
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{
				Scheme: "http",
				User:   url.UserPassword("qits", tok),
				Host:   fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()),
			}),
			TLSClientConfig: &tls.Config{RootCAs: env.CA.Pool, NextProtos: []string{"http/1.1"}},
		},
	}

	doRefresh := func(contentType, body string) map[string]any {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "https://platform.claude.com/v1/oauth/token", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", contentType)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("refresh status=%d body=%s", resp.StatusCode, raw)
		}
		if strings.Contains(string(raw), initialAccess) || strings.Contains(string(raw), rotatedAccess) {
			t.Fatalf("real token leaked in synthetic refresh response: %s", raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Already-held scope -> answered locally without hitting Anthropic.
	res1 := doRefresh("application/json", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":"%s","scope":"user:inference"}`, claude.Placeholder))
	if res1["scope"] != "user:inference user:profile" || res1["access_token"] != claude.Placeholder {
		t.Fatalf("unexpected local synthetic answer: %v", res1)
	}
	mu.Lock()
	if upstreamCalls != 0 {
		t.Fatalf("expected 0 upstream calls for already-held scope, got %d", upstreamCalls)
	}
	mu.Unlock()

	// 2. Missing scope when upstream refuses (400 invalid_scope) -> fallback safely without corrupting held login.
	refuseNext.Store(true)
	res2 := doRefresh("application/x-www-form-urlencoded", "grant_type=refresh_token&refresh_token="+claude.Placeholder+"&scope=user:voice")
	if res2["scope"] != "user:inference user:profile" {
		t.Fatalf("expected fallback to held scopes on refusal, got %v", res2)
	}
	heldAfterRefusal, err := env.Repo.HeldClaudeCredential(context.Background())
	if err != nil || heldAfterRefusal == nil {
		t.Fatalf("held credential missing after refusal: %v", err)
	}
	if heldAfterRefusal.AccessToken != initialAccess || heldAfterRefusal.RefreshToken != initialRefresh || heldAfterRefusal.LastRefreshError != nil || !env.ClaudeCreds.Usable() {
		t.Fatalf("held credential corrupted after scope-upgrade refusal: %+v usable=%v", heldAfterRefusal, env.ClaudeCreds.Usable())
	}

	// 3. Missing scope when upstream succeeds (200 OK) -> rotates tokens, persists merged scopes, returns upgraded scope.
	refuseNext.Store(false)
	res3 := doRefresh("application/json", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":"%s","scope":"user:voice"}`, claude.Placeholder))
	if res3["scope"] != "user:inference user:profile user:voice" || res3["access_token"] != claude.Placeholder {
		t.Fatalf("expected upgraded scopes in synthetic answer, got %v", res3)
	}
	mu.Lock()
	if lastScope != "user:inference user:profile user:voice" {
		t.Fatalf("upstream requested scope=%q", lastScope)
	}
	mu.Unlock()
	heldAfterSuccess, err := env.Repo.HeldClaudeCredential(context.Background())
	if err != nil || heldAfterSuccess == nil {
		t.Fatal(err)
	}
	if heldAfterSuccess.AccessToken != rotatedAccess || heldAfterSuccess.RefreshToken != rotatedRefresh || heldAfterSuccess.Scopes != "user:inference user:profile user:voice" {
		t.Fatalf("unexpected persisted credential after scope upgrade: %+v", heldAfterSuccess)
	}
}

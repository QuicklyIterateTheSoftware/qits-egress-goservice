package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

const (
	claudeVoiceWebRTCHost = "api.anthropic.com"
	claudeVoiceWebRTCPath = "/api/ws/voice/webrtc"

	defaultVoiceMediaPort          = 3129
	defaultVoiceSessionTTL         = 2 * time.Hour
	defaultVoiceMaxSessionsPerUser = 4
	defaultVoiceMaxSocketsPerSess  = 4
	defaultVoiceIdleTimeout        = 60 * time.Second
	defaultVoiceAliveCheckInterval = 2 * time.Second
	defaultVoiceFirstPacketTimeout = 10 * time.Second
	voiceSignalingReadLimit        = 1 << 20 // 1 MiB ceiling for signaling JSON frames
	voiceMediaMaxDatagram          = 64 * 1024
)

var (
	errMissingIceUfrag        = errors.New("media_answer SDP missing a=ice-ufrag")
	errNoPublicMediaCandidate = errors.New("media_answer SDP contains no valid public ICE candidate")
)

// VoiceMediaHub coordinates ephemeral cross-replica WebRTC media sessions in PostgreSQL
// and local active media relays for immediate same-replica teardown.
type VoiceMediaHub struct {
	Repo                    *store.Repository
	MediaPort               int
	SessionTTL              time.Duration
	MaxSessionsPerPrincipal int
	MaxSocketsPerSession    int
	IdleTimeout             time.Duration
	AliveCheckInterval      time.Duration
	FirstPacketTimeout      time.Duration
	Now                     func() time.Time

	// Test seams for dialing upstream media without hitting the public internet.
	DialUDP func(ctx context.Context, target string) (net.Conn, error)
	DialTCP func(ctx context.Context, target string) (net.Conn, error)

	mu     sync.Mutex
	nextID atomic.Uint64
	relays map[[16]byte]map[uint64]context.CancelFunc
}

func (h *VoiceMediaHub) mediaPort() int {
	if h != nil && h.MediaPort > 0 && h.MediaPort <= 65535 {
		return h.MediaPort
	}
	return defaultVoiceMediaPort
}

func (h *VoiceMediaHub) sessionTTL() time.Duration {
	if h != nil && h.SessionTTL > 0 {
		return h.SessionTTL
	}
	return defaultVoiceSessionTTL
}

func (h *VoiceMediaHub) maxSessionsPerPrincipal() int {
	if h != nil && h.MaxSessionsPerPrincipal > 0 {
		return h.MaxSessionsPerPrincipal
	}
	return defaultVoiceMaxSessionsPerUser
}

func (h *VoiceMediaHub) maxSocketsPerSession() int {
	if h != nil && h.MaxSocketsPerSession > 0 {
		return h.MaxSocketsPerSession
	}
	return defaultVoiceMaxSocketsPerSess
}

func (h *VoiceMediaHub) idleTimeout() time.Duration {
	if h != nil && h.IdleTimeout > 0 {
		return h.IdleTimeout
	}
	return defaultVoiceIdleTimeout
}

func (h *VoiceMediaHub) aliveCheckInterval() time.Duration {
	if h != nil && h.AliveCheckInterval > 0 {
		return h.AliveCheckInterval
	}
	return defaultVoiceAliveCheckInterval
}

func (h *VoiceMediaHub) firstPacketTimeout() time.Duration {
	if h != nil && h.FirstPacketTimeout > 0 {
		return h.FirstPacketTimeout
	}
	return defaultVoiceFirstPacketTimeout
}

func (h *VoiceMediaHub) now() time.Time {
	if h != nil && h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *VoiceMediaHub) dialUDP(ctx context.Context, target string) (net.Conn, error) {
	if h != nil && h.DialUDP != nil {
		return h.DialUDP(ctx, target)
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, raddr)
}

func (h *VoiceMediaHub) dialTCP(ctx context.Context, target string) (net.Conn, error) {
	if h != nil && h.DialTCP != nil {
		return h.DialTCP(ctx, target)
	}
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", target)
}

// RegisterRelay registers a local media relay under sessionID unless the per-session socket
// cap has been reached. Returns an unregister callback and true on success.
func (h *VoiceMediaHub) RegisterRelay(sessionID [16]byte, cancel context.CancelFunc) (func(), bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.relays == nil {
		h.relays = make(map[[16]byte]map[uint64]context.CancelFunc)
	}
	m := h.relays[sessionID]
	if len(m) >= h.maxSocketsPerSession() {
		return nil, false
	}
	if m == nil {
		m = make(map[uint64]context.CancelFunc)
		h.relays[sessionID] = m
	}
	id := h.nextID.Add(1)
	m[id] = cancel
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if cur, ok := h.relays[sessionID]; ok {
			delete(cur, id)
			if len(cur) == 0 {
				delete(h.relays, sessionID)
			}
		}
	}, true
}

// CloseSessionRelays cancels every local media relay associated with sessionID.
func (h *VoiceMediaHub) CloseSessionRelays(sessionID [16]byte) {
	h.mu.Lock()
	m := h.relays[sessionID]
	delete(h.relays, sessionID)
	h.mu.Unlock()
	for _, cancel := range m {
		cancel()
	}
}

// IsClaudeVoiceWebRTC reports whether host and path identify Anthropic's WebRTC voice signaling endpoint.
func IsClaudeVoiceWebRTC(host, path string) bool {
	return strings.EqualFold(strings.TrimSpace(host), claudeVoiceWebRTCHost) && path == claudeVoiceWebRTCPath
}

// VoiceMediaAnswerInfo carries the extracted ICE ufrag and validated public upstream endpoints
// from a server->client media_answer SDP payload.
type VoiceMediaAnswerInfo struct {
	IceUfrag  string
	UDPTarget string
	TCPTarget string
}

// ParseAndRewriteMediaAnswer inspects a server->client signaling JSON frame. When the frame is a
// media_answer carrying an SDP, it extracts a=ice-ufrag and validates every a=candidate IP against
// IsPublicIP, selects the highest-priority valid public UDP and passive TCP targets, and rewrites
// a=candidate lines to loopback 127.0.0.1:<loopbackPort>.
// Returns matched=false when raw is not a media_answer SDP frame.
func ParseAndRewriteMediaAnswer(raw []byte, loopbackPort int) ([]byte, *VoiceMediaAnswerInfo, bool, error) {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") {
		return raw, nil, false, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return raw, nil, false, nil
	}

	var msgType string
	if rawType, ok := root["type"]; ok {
		_ = json.Unmarshal(rawType, &msgType)
	}

	// Locate the SDP string in flat or nested media_answer shapes while preserving all other fields.
	var sdp string
	var nestedKey string
	var nestedObj map[string]json.RawMessage

	if msgType == "media_answer" {
		if rawSDP, ok := root["sdp"]; ok && json.Unmarshal(rawSDP, &sdp) == nil && sdp != "" {
			// Flat shape: {"type":"media_answer","sdp":"..."}
		} else {
			for _, k := range []string{"media_answer", "payload", "data", "answer"} {
				rawChild, ok := root[k]
				if !ok {
					continue
				}
				var child map[string]json.RawMessage
				if err := json.Unmarshal(rawChild, &child); err != nil {
					continue
				}
				if rawSDP, ok := child["sdp"]; ok && json.Unmarshal(rawSDP, &sdp) == nil && sdp != "" {
					nestedKey = k
					nestedObj = child
					break
				}
			}
		}
	} else if rawChild, ok := root["media_answer"]; ok {
		var child map[string]json.RawMessage
		if err := json.Unmarshal(rawChild, &child); err == nil {
			if rawSDP, ok := child["sdp"]; ok && json.Unmarshal(rawSDP, &sdp) == nil && sdp != "" {
				nestedKey = "media_answer"
				nestedObj = child
			}
		}
	}

	if sdp == "" {
		return raw, nil, false, nil
	}

	rewrittenSDP, info, err := rewriteVoiceAnswerSDP(sdp, loopbackPort)
	if err != nil {
		return nil, nil, true, err
	}

	encodedSDP, err := json.Marshal(rewrittenSDP)
	if err != nil {
		return nil, nil, true, err
	}
	if nestedObj != nil {
		nestedObj["sdp"] = encodedSDP
		encodedNested, err := json.Marshal(nestedObj)
		if err != nil {
			return nil, nil, true, err
		}
		root[nestedKey] = encodedNested
	} else {
		root["sdp"] = encodedSDP
	}
	out, err := json.Marshal(root)
	if err != nil {
		return nil, nil, true, err
	}
	return out, info, true, nil
}

type parsedCandidate struct {
	proto    string // "udp" or "tcp"
	priority uint64
	target   string // host:port with validated public IP
}

func rewriteVoiceAnswerSDP(sdp string, loopbackPort int) (string, *VoiceMediaAnswerInfo, error) {
	lineSep := "\n"
	if strings.Contains(sdp, "\r\n") {
		lineSep = "\r\n"
	}
	trailingSep := strings.HasSuffix(sdp, lineSep)
	normalized := strings.ReplaceAll(sdp, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if trailingSep && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	var iceUfrag string
	var bestUDP *parsedCandidate
	var bestTCP *parsedCandidate
	firstCandIdx := -1
	outLines := make([]string, 0, len(lines)+2)

	for _, line := range lines {
		if strings.HasPrefix(line, "a=ice-ufrag:") {
			if v := strings.TrimSpace(strings.TrimPrefix(line, "a=ice-ufrag:")); v != "" {
				iceUfrag = v
			}
			outLines = append(outLines, line)
			continue
		}
		if strings.HasPrefix(line, "a=candidate:") {
			if firstCandIdx < 0 {
				firstCandIdx = len(outLines)
			}
			if cand, ok := parsePublicCandidateLine(line); ok {
				switch cand.proto {
				case "udp":
					if bestUDP == nil || cand.priority > bestUDP.priority {
						c := cand
						bestUDP = &c
					}
				case "tcp":
					if bestTCP == nil || cand.priority > bestTCP.priority {
						c := cand
						bestTCP = &c
					}
				}
			}
			// Always strip original candidate lines (public or private) before injecting loopback candidates.
			continue
		}
		outLines = append(outLines, line)
	}

	if iceUfrag == "" {
		return "", nil, errMissingIceUfrag
	}
	if bestUDP == nil && bestTCP == nil {
		return "", nil, errNoPublicMediaCandidate
	}

	info := &VoiceMediaAnswerInfo{
		IceUfrag: iceUfrag,
	}
	var replacements []string
	if bestUDP != nil {
		info.UDPTarget = bestUDP.target
		replacements = append(replacements, fmt.Sprintf("a=candidate:1 1 udp 2122260223 127.0.0.1 %d typ host", loopbackPort))
	}
	if bestTCP != nil {
		info.TCPTarget = bestTCP.target
		replacements = append(replacements, fmt.Sprintf("a=candidate:2 1 tcp 1518280447 127.0.0.1 %d typ host tcptype passive", loopbackPort))
	}

	if firstCandIdx < 0 {
		firstCandIdx = len(outLines)
	}
	finalLines := make([]string, 0, len(outLines)+len(replacements))
	finalLines = append(finalLines, outLines[:firstCandIdx]...)
	finalLines = append(finalLines, replacements...)
	finalLines = append(finalLines, outLines[firstCandIdx:]...)

	res := strings.Join(finalLines, lineSep)
	if trailingSep {
		res += lineSep
	}
	return res, info, nil
}

// parsePublicCandidateLine parses an SDP a=candidate line and returns ok=true only when:
// - component-id is 1 (RTP / rtcp-mux),
// - transport is udp, or tcp with tcptype passive,
// - connection-address is a literal IP address satisfying IsPublicIP (anti-SSRF),
// - port is in 1..65535.
func parsePublicCandidateLine(line string) (parsedCandidate, bool) {
	body := strings.TrimSpace(strings.TrimPrefix(line, "a=candidate:"))
	fields := strings.Fields(body)
	// Minimum: <foundation> <component-id> <transport> <priority> <connection-address> <port> typ <cand-type>
	if len(fields) < 8 {
		return parsedCandidate{}, false
	}
	if fields[1] != "1" {
		return parsedCandidate{}, false
	}
	proto := strings.ToLower(fields[2])
	if proto != "udp" && proto != "tcp" {
		return parsedCandidate{}, false
	}
	priority, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return parsedCandidate{}, false
	}
	addr, err := netip.ParseAddr(fields[4])
	if err != nil || !IsPublicIP(addr) {
		return parsedCandidate{}, false
	}
	port, err := strconv.Atoi(fields[5])
	if err != nil || port < 1 || port > 65535 {
		return parsedCandidate{}, false
	}
	if !strings.EqualFold(fields[6], "typ") {
		return parsedCandidate{}, false
	}
	if proto == "tcp" {
		passive := false
		for i := 8; i+1 < len(fields); i += 2 {
			if strings.EqualFold(fields[i], "tcptype") && strings.EqualFold(fields[i+1], "passive") {
				passive = true
				break
			}
		}
		if !passive {
			return parsedCandidate{}, false
		}
	}
	return parsedCandidate{
		proto:    proto,
		priority: priority,
		target:   net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)),
	}, true
}

func newVoiceSessionID() [16]byte {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return b
}

func extractSubprotocols(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func stripWebSocketHandshakeHeaders(h http.Header) {
	for _, k := range []string{
		"Upgrade",
		"Connection",
		"Sec-WebSocket-Key",
		"Sec-WebSocket-Version",
		"Sec-WebSocket-Extensions",
		"Sec-WebSocket-Protocol",
		"Sec-WebSocket-Accept",
	} {
		h.Del(k)
	}
}

// serveVoiceWebRTC terminates the client WebSocket for wss://api.anthropic.com/api/ws/voice/webrtc,
// dials upstream with the held OAuth Bearer token, inspects server->client media_answer SDP frames
// to validate and store scoped media routing sessions in PostgreSQL, rewrites SDP candidates to
// loopback 127.0.0.1:<port>, and tears down the session on close.
func (p *EgressProxy) serveVoiceWebRTC(
	call *callContext,
	target *AbsoluteTarget,
	hdrs http.Header,
	dropCookies bool,
	scrubber *Scrubber,
) {
	call.audit.Reason("voice-webrtc")

	dialHeaders := hdrs.Clone()
	subprotocols := extractSubprotocols(call.r.Header)
	stripWebSocketHandshakeHeaders(dialHeaders)

	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	if p.opts.ClaudeDialer != nil {
		transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, tlsCfg, ok := p.opts.ClaudeDialer(ctx, target.Host, target.Port)
			if !ok {
				return nil, errors.New("claude test dialer declined")
			}
			if tlsCfg == nil {
				tlsCfg = &tls.Config{ServerName: target.Host}
			} else {
				tlsCfg = tlsCfg.Clone()
			}
			tlsCfg.NextProtos = []string{"http/1.1"}
			tc := tls.Client(conn, tlsCfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			return tc, nil
		}
	} else {
		tlsCfg := &tls.Config{
			ServerName: target.Host,
			NextProtos: []string{"http/1.1"},
		}
		if p.opts.UpstreamTLS != nil {
			tlsCfg = p.opts.UpstreamTLS.Clone()
			tlsCfg.ServerName = target.Host
			tlsCfg.NextProtos = []string{"http/1.1"}
		}
		transport.TLSClientConfig = tlsCfg
	}
	defer transport.CloseIdleConnections()

	wsURL := fmt.Sprintf("wss://%s%s", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), target.Path)
	if target.Query != "" {
		wsURL += "?" + target.Query
	}

	dialCtx, dialCancel := context.WithTimeout(call.r.Context(), 15*time.Second)
	upWS, upResp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: transport},
		HTTPHeader:   dialHeaders,
		Subprotocols: subprotocols,
		Host:         target.Host,
	})
	dialCancel()
	if err != nil {
		status := http.StatusBadGateway
		if upResp != nil && upResp.StatusCode != 0 {
			call.audit.UpstreamAnswered()
			status = upResp.StatusCode
		} else if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusServiceUnavailable
		}
		writeProxyJSON(call.w, status, map[string]any{"error": "the WebSocket upgrade failed"})
		call.exchange.Settle(status)
		return
	}
	call.audit.UpstreamAnswered()

	var acceptSubprotocols []string
	if upResp != nil {
		respHeaders := upResp.Header.Clone()
		if dropCookies {
			respHeaders.Del("Set-Cookie")
		}
		if scrubber != nil {
			scrubber.ScrubHeaders(respHeaders)
		}
		if sp := strings.TrimSpace(respHeaders.Get("Sec-WebSocket-Protocol")); sp != "" {
			acceptSubprotocols = []string{sp}
		}
		stripWebSocketHandshakeHeaders(respHeaders)
		StripHopByHop(respHeaders)
		copyHeaders(call.w.Header(), respHeaders)
	}

	clientWS, err := websocket.Accept(call.w, call.r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		Subprotocols:       acceptSubprotocols,
	})
	if err != nil {
		_ = upWS.CloseNow()
		call.exchange.Settle(http.StatusBadRequest)
		return
	}

	clientWS.SetReadLimit(voiceSignalingReadLimit)
	upWS.SetReadLimit(voiceSignalingReadLimit)

	hub := p.opts.VoiceMedia
	sessionID := newVoiceSessionID()
	var persisted atomic.Bool

	defer func() {
		_ = clientWS.CloseNow()
		_ = upWS.CloseNow()
		if hub != nil {
			if persisted.Load() && hub.Repo != nil {
				delCtx, delCancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := hub.Repo.DeleteVoiceMediaSession(delCtx, sessionID); err != nil {
					p.opts.Log.Warn("failed to delete voice media session on signaling close", "error", err)
				}
				delCancel()
			}
			hub.CloseSessionRelays(sessionID)
		}
		call.exchange.Settle(http.StatusSwitchingProtocols)
	}()

	relayCtx, relayCancel := context.WithCancel(context.Background())
	defer relayCancel()

	principal := call.verdict.Principal.String()

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream
	go func() {
		defer wg.Done()
		defer relayCancel()
		for {
			typ, data, err := clientWS.Read(relayCtx)
			if err != nil {
				if code := websocket.CloseStatus(err); code != -1 {
					_ = upWS.Close(code, "")
				} else {
					_ = upWS.CloseNow()
				}
				return
			}
			if err := upWS.Write(relayCtx, typ, data); err != nil {
				return
			}
		}
	}()

	// Upstream -> Client (inspect & rewrite media_answer SDP frames)
	go func() {
		defer wg.Done()
		defer relayCancel()
		for {
			typ, data, err := upWS.Read(relayCtx)
			if err != nil {
				if code := websocket.CloseStatus(err); code != -1 {
					_ = clientWS.Close(code, "")
				} else {
					_ = clientWS.CloseNow()
				}
				return
			}
			out := data
			if typ == websocket.MessageText && hub != nil {
				rewritten, info, matched, rwErr := ParseAndRewriteMediaAnswer(data, hub.mediaPort())
				if matched {
					if rwErr != nil {
						p.opts.Log.Warn("rejected voice media_answer SDP", "principal", principal, "error", rwErr)
						_ = clientWS.Close(websocket.StatusPolicyViolation, "invalid media_answer")
						_ = upWS.Close(websocket.StatusPolicyViolation, "invalid media_answer")
						return
					}
					if hub.Repo != nil {
						now := hub.now()
						var udpPtr, tcpPtr *string
						if info.UDPTarget != "" {
							v := info.UDPTarget
							udpPtr = &v
						}
						if info.TCPTarget != "" {
							v := info.TCPTarget
							tcpPtr = &v
						}
						sess := store.VoiceMediaSession{
							ID:        sessionID,
							IceUfrag:  info.IceUfrag,
							Principal: principal,
							UDPTarget: udpPtr,
							TCPTarget: tcpPtr,
							ExpiresAt: now.Add(hub.sessionTTL()),
							CreatedAt: now,
						}
						dbCtx, dbCancel := context.WithTimeout(relayCtx, 5*time.Second)
						upsertErr := hub.Repo.UpsertVoiceMediaSession(dbCtx, sess, now, hub.maxSessionsPerPrincipal())
						dbCancel()
						if upsertErr != nil {
							p.opts.Log.Error("failed to store voice media session", "principal", principal, "error", upsertErr)
							_ = clientWS.Close(websocket.StatusInternalError, "session store error")
							_ = upWS.Close(websocket.StatusInternalError, "session store error")
							return
						}
						persisted.Store(true)
					}
					out = rewritten
				}
			}
			if err := clientWS.Write(relayCtx, typ, out); err != nil {
				return
			}
		}
	}()

	wg.Wait()
}

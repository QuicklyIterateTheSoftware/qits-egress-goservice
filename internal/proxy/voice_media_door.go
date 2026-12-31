package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

const (
	stunHeaderLen        = 20
	stunBindingRequest   = 0x0001
	stunMagicCookie      = 0x2112A442
	stunAttrUsername     = 0x0006
	voiceMediaTCPWSLimit = 128 * 1024
)

// ParseSTUNBindingUsername parses an RFC 5389 STUN Binding Request and extracts the
// <remoteUfrag>:<localUfrag> USERNAME attribute (0x0006).
func ParseSTUNBindingUsername(pkt []byte) (remoteUfrag, localUfrag string, err error) {
	if len(pkt) < stunHeaderLen {
		return "", "", errors.New("STUN packet shorter than 20 bytes")
	}
	if len(pkt) > voiceMediaMaxDatagram {
		return "", "", errors.New("STUN packet exceeds maximum datagram size")
	}
	if pkt[0]&0xc0 != 0 {
		return "", "", errors.New("STUN packet top two bits must be zero")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != stunBindingRequest {
		return "", "", fmt.Errorf("expected STUN Binding Request (0x0001), got 0x%04x", msgType)
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen%4 != 0 || stunHeaderLen+msgLen != len(pkt) {
		return "", "", errors.New("invalid STUN message length")
	}
	if cookie := binary.BigEndian.Uint32(pkt[4:8]); cookie != stunMagicCookie {
		return "", "", errors.New("invalid STUN magic cookie")
	}

	end := stunHeaderLen + msgLen
	for off := stunHeaderLen; off+4 <= end; {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > end {
			return "", "", errors.New("truncated STUN attribute")
		}
		if attrType == stunAttrUsername {
			val := string(pkt[valStart:valEnd])
			rem, loc, ok := strings.Cut(val, ":")
			if !ok || rem == "" || loc == "" {
				return "", "", errors.New("STUN USERNAME must be <remoteUfrag>:<localUfrag>")
			}
			return rem, loc, nil
		}
		padded := (attrLen + 3) &^ 3
		off = valStart + padded
	}
	return "", "", errors.New("STUN Binding Request missing USERNAME attribute")
}

// ValidatePublicMediaTarget verifies target is a literal public IP:port (anti-SSRF).
func ValidatePublicMediaTarget(target string) (host string, port int, err error) {
	h, pStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return "", 0, fmt.Errorf("invalid media target: %w", err)
	}
	addr, err := netip.ParseAddr(h)
	if err != nil || !IsPublicIP(addr) {
		return "", 0, errors.New("media target is not a public IP address")
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, errors.New("media target port out of range")
	}
	return addr.Unmap().String(), p, nil
}

// VoiceMediaDoor serves GET /egress/api/voice-media on the management listener (8080/443),
// relaying WebRTC UDP or TCP media strictly to validated public upstream endpoints belonging
// to the caller's active signaling session in PostgreSQL.
type VoiceMediaDoor struct {
	Identity    *identity.CallerIdentity
	Hub         *VoiceMediaHub
	InFlight    *InFlight
	AuditLogger *slog.Logger
	Log         *slog.Logger
}

// ServeHTTP handles GET /egress/api/voice-media?proto=udp|tcp.
func (d *VoiceMediaDoor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	audit := NewAuditLine(d.AuditLogger, http.MethodGet, "/egress/api/voice-media").Route("voice-media").Forwarded()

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
	principal := verdict.Principal.String()
	audit.Principal(principal)

	proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
	if proto == "" {
		proto = "udp"
	}
	if proto != "udp" && proto != "tcp" {
		audit.Deny("bad-proto")
		writeProxyJSON(w, http.StatusBadRequest, map[string]any{"error": "proto must be udp or tcp"})
		audit.Write(http.StatusBadRequest)
		return
	}

	if !IsWebSocketUpgrade(r) {
		audit.Deny("not-an-upgrade")
		writeProxyJSON(w, http.StatusBadRequest, map[string]any{"error": "a websocket upgrade is required"})
		audit.Write(http.StatusBadRequest)
		return
	}

	if d.Hub == nil || d.Hub.Repo == nil {
		audit.Deny("voice-media-unavailable")
		writeProxyJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "voice media relay is not configured"})
		audit.Write(http.StatusServiceUnavailable)
		return
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin already gated by direct ingress / non-browser CLI callers
	})
	if err != nil {
		audit.Deny("bad-upgrade")
		audit.Write(http.StatusBadRequest)
		return
	}
	if proto == "udp" {
		ws.SetReadLimit(voiceMediaMaxDatagram)
	} else {
		ws.SetReadLimit(voiceMediaTCPWSLimit)
	}

	var exchange *Exchange
	if d.InFlight != nil {
		exchange = d.InFlight.Open(func(status int) {
			audit.Write(status)
		})
	}
	defer func() {
		_ = ws.CloseNow()
		if exchange != nil {
			exchange.Settle(http.StatusSwitchingProtocols)
		} else {
			audit.Write(http.StatusSwitchingProtocols)
		}
	}()

	hub := d.Hub
	firstCtx, firstCancel := context.WithTimeout(context.Background(), hub.firstPacketTimeout())

	var firstSTUN []byte
	var firstRawFrame []byte
	var tcpReader *wsByteReader

	if proto == "udp" {
		typ, data, err := ws.Read(firstCtx)
		firstCancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				audit.Deny("stun-timeout")
			} else {
				audit.Deny("read-failed")
			}
			_ = ws.Close(websocket.StatusPolicyViolation, "valid STUN Binding Request required")
			return
		}
		if typ != websocket.MessageBinary || len(data) == 0 || len(data) > voiceMediaMaxDatagram {
			audit.Deny("invalid-stun")
			_ = ws.Close(websocket.StatusPolicyViolation, "binary STUN datagram required")
			return
		}
		firstSTUN = data
	} else {
		tcpReader = &wsByteReader{ws: ws}
		var lenBuf [2]byte
		if err := tcpReader.readFull(firstCtx, lenBuf[:]); err != nil {
			firstCancel()
			if errors.Is(err, context.DeadlineExceeded) {
				audit.Deny("stun-timeout")
			} else {
				audit.Deny("read-failed")
			}
			_ = ws.Close(websocket.StatusPolicyViolation, "valid RFC 4571 STUN frame required")
			return
		}
		frameLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if frameLen < stunHeaderLen || frameLen > voiceMediaMaxDatagram {
			firstCancel()
			audit.Deny("invalid-stun")
			_ = ws.Close(websocket.StatusPolicyViolation, "invalid RFC 4571 STUN frame length")
			return
		}
		frame := make([]byte, frameLen)
		if err := tcpReader.readFull(firstCtx, frame); err != nil {
			firstCancel()
			audit.Deny("invalid-stun")
			_ = ws.Close(websocket.StatusPolicyViolation, "truncated RFC 4571 STUN frame")
			return
		}
		firstCancel()
		firstSTUN = frame
		firstRawFrame = make([]byte, 2+frameLen)
		firstRawFrame[0], firstRawFrame[1] = lenBuf[0], lenBuf[1]
		copy(firstRawFrame[2:], frame)
	}

	remoteUfrag, _, err := ParseSTUNBindingUsername(firstSTUN)
	if err != nil {
		audit.Deny("invalid-stun")
		_ = ws.Close(websocket.StatusPolicyViolation, "valid STUN Binding Request with USERNAME required")
		return
	}

	lookupCtx, lookupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	sess, err := hub.Repo.LookupVoiceMediaSession(lookupCtx, remoteUfrag, principal, hub.now())
	lookupCancel()
	if err != nil {
		audit.Deny("session-lookup-failed")
		if d.Log != nil {
			d.Log.Error("voice media session lookup failed", "principal", principal, "error", err)
		}
		_ = ws.Close(websocket.StatusInternalError, "session lookup failed")
		return
	}
	if sess == nil {
		audit.Deny("no-voice-session")
		_ = ws.Close(websocket.StatusPolicyViolation, "no active voice media session")
		return
	}

	var target string
	translateRFC4571ToUDP := false
	if proto == "udp" {
		if sess.UDPTarget == nil || *sess.UDPTarget == "" {
			audit.Deny("no-udp-target")
			_ = ws.Close(websocket.StatusPolicyViolation, "session has no UDP media target")
			return
		}
		target = *sess.UDPTarget
	} else {
		if sess.TCPTarget != nil && *sess.TCPTarget != "" {
			target = *sess.TCPTarget
		} else if sess.UDPTarget != nil && *sess.UDPTarget != "" {
			target = *sess.UDPTarget
			translateRFC4571ToUDP = true
		} else {
			audit.Deny("no-media-target")
			_ = ws.Close(websocket.StatusPolicyViolation, "session has no media target")
			return
		}
	}

	targetHost, _, err := ValidatePublicMediaTarget(target)
	if err != nil {
		audit.Deny("private-address")
		_ = ws.Close(websocket.StatusPolicyViolation, "invalid media target")
		return
	}

	relayCtx, relayCancel := context.WithCancel(context.Background())
	defer relayCancel()

	releaseSlot, ok := hub.RegisterRelay(sess.ID, relayCancel)
	if !ok {
		audit.Deny("session-socket-limit")
		_ = ws.Close(websocket.StatusPolicyViolation, "session socket limit reached")
		return
	}
	defer releaseSlot()

	dialCtx, dialCancel := context.WithTimeout(relayCtx, 5*time.Second)
	var upConn net.Conn
	if proto == "udp" || translateRFC4571ToUDP {
		upConn, err = hub.dialUDP(dialCtx, target)
	} else {
		upConn, err = hub.dialTCP(dialCtx, target)
	}
	dialCancel()
	if err != nil {
		audit.Deny("upstream-unreachable")
		_ = ws.Close(websocket.StatusInternalError, "upstream media unreachable")
		return
	}
	defer upConn.Close()

	audit.Target(targetHost, "/egress/api/voice-media").Allow().Reason("voice-media-" + proto).UpstreamAnswered()

	// Forward the opening STUN packet immediately.
	if proto == "udp" || translateRFC4571ToUDP {
		if _, err := upConn.Write(firstSTUN); err != nil {
			return
		}
	} else {
		if _, err := upConn.Write(firstRawFrame); err != nil {
			return
		}
	}

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touch := func() {
		lastActivity.Store(time.Now().UnixNano())
	}

	// Ensure canceling relayCtx immediately unblocks any pending upstream Read/Write and WS Read/Write.
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-relayCtx.Done():
			_ = upConn.Close()
			_ = ws.CloseNow()
		case <-watchDone:
		}
	}()

	// Watchdog for idle timeout and cross-replica session teardown.
	idleTimeout := hub.idleTimeout()
	aliveEvery := hub.aliveCheckInterval()
	go func() {
		aliveTick := time.NewTicker(aliveEvery)
		defer aliveTick.Stop()
		idleCheckEvery := idleTimeout / 4
		if idleCheckEvery <= 0 {
			idleCheckEvery = 50 * time.Millisecond
		}
		if idleCheckEvery > time.Second {
			idleCheckEvery = time.Second
		}
		idleTick := time.NewTicker(idleCheckEvery)
		defer idleTick.Stop()
		for {
			select {
			case <-relayCtx.Done():
				return
			case <-idleTick.C:
				if time.Since(time.Unix(0, lastActivity.Load())) > idleTimeout {
					relayCancel()
					return
				}
			case <-aliveTick.C:
				chkCtx, chkCancel := context.WithTimeout(relayCtx, 3*time.Second)
				active, err := hub.Repo.VoiceMediaSessionActive(chkCtx, sess.ID, hub.now())
				chkCancel()
				if err == nil && !active {
					relayCancel()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	switch {
	case proto == "udp":
		// Client WS binary datagrams -> Upstream UDP
		go func() {
			defer wg.Done()
			defer relayCancel()
			for {
				typ, data, err := ws.Read(relayCtx)
				if err != nil {
					return
				}
				if typ != websocket.MessageBinary || len(data) == 0 || len(data) > voiceMediaMaxDatagram {
					return
				}
				touch()
				if _, err := upConn.Write(data); err != nil {
					return
				}
			}
		}()
		// Upstream UDP datagrams -> Client WS binary messages
		go func() {
			defer wg.Done()
			defer relayCancel()
			buf := make([]byte, voiceMediaMaxDatagram)
			for {
				n, err := upConn.Read(buf)
				if n > 0 {
					touch()
					if werr := ws.Write(relayCtx, websocket.MessageBinary, buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()

	case translateRFC4571ToUDP:
		// Client WS RFC 4571 frames -> Upstream UDP datagrams
		go func() {
			defer wg.Done()
			defer relayCancel()
			var lenBuf [2]byte
			frameBuf := make([]byte, voiceMediaMaxDatagram)
			for {
				if err := tcpReader.readFull(relayCtx, lenBuf[:]); err != nil {
					return
				}
				frameLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				if frameLen == 0 || frameLen > voiceMediaMaxDatagram {
					return
				}
				if err := tcpReader.readFull(relayCtx, frameBuf[:frameLen]); err != nil {
					return
				}
				touch()
				if _, err := upConn.Write(frameBuf[:frameLen]); err != nil {
					return
				}
			}
		}()
		// Upstream UDP datagrams -> Client WS RFC 4571 framed binary messages
		go func() {
			defer wg.Done()
			defer relayCancel()
			buf := make([]byte, 2+65535)
			for {
				n, err := upConn.Read(buf[2:])
				if n > 0 && n <= 65535 {
					touch()
					binary.BigEndian.PutUint16(buf[0:2], uint16(n))
					if werr := ws.Write(relayCtx, websocket.MessageBinary, buf[:2+n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()

	default:
		// Direct TCP-to-TCP bidirectional relay
		go func() {
			defer wg.Done()
			defer relayCancel()
			buf := make([]byte, 32*1024)
			for {
				n, err := tcpReader.readSome(relayCtx, buf)
				if n > 0 {
					touch()
					if _, werr := upConn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			defer relayCancel()
			buf := make([]byte, 32*1024)
			for {
				n, err := upConn.Read(buf)
				if n > 0 {
					touch()
					if werr := ws.Write(relayCtx, websocket.MessageBinary, buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}

	wg.Wait()
}

// wsByteReader presents WebSocket binary messages as a continuous byte stream so TCP RFC 4571
// frames that are split or coalesced across WebSocket messages are parsed reliably.
type wsByteReader struct {
	ws  *websocket.Conn
	buf []byte
}

func (r *wsByteReader) refill(ctx context.Context) error {
	for len(r.buf) == 0 {
		typ, data, err := r.ws.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageBinary {
			return errors.New("expected binary WebSocket frame")
		}
		if len(data) > 0 {
			r.buf = data
		}
	}
	return nil
}

func (r *wsByteReader) readSome(ctx context.Context, p []byte) (int, error) {
	if err := r.refill(ctx); err != nil {
		return 0, err
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *wsByteReader) readFull(ctx context.Context, p []byte) error {
	off := 0
	for off < len(p) {
		n, err := r.readSome(ctx, p[off:])
		off += n
		if err != nil {
			if off == len(p) && errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
	return nil
}

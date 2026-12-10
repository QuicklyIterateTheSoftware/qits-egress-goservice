package proxy

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"sort"
	"strings"
)

const redactionText = "[redacted]"

var redactionBytes = []byte(redactionText)

// Scrubber redacts secrets and their standard/url-safe base64 and URL-encoded forms
// from response headers and streamed response bodies.
type Scrubber struct {
	forms      []string
	formBytes  [][]byte
	longestLen int
}

// NewScrubber builds a Scrubber for one or more non-empty secrets.
func NewScrubber(secrets ...string) *Scrubber {
	seen := map[string]struct{}{}
	var forms []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		forms = append(forms, s)
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		raw := []byte(secret)
		add(secret)
		add(base64.RawStdEncoding.EncodeToString(raw))
		add(base64.RawURLEncoding.EncodeToString(raw))
		formEnc := javaURLEncode(secret)
		add(formEnc)
		add(strings.ReplaceAll(formEnc, "+", "%20"))
	}
	if len(forms) == 0 {
		return nil
	}
	sort.Slice(forms, func(i, j int) bool {
		if len(forms[i]) != len(forms[j]) {
			return len(forms[i]) > len(forms[j])
		}
		return forms[i] < forms[j]
	})
	fb := make([][]byte, len(forms))
	longest := 0
	for i, f := range forms {
		b := []byte(f)
		fb[i] = b
		if len(b) > longest {
			longest = len(b)
		}
	}
	return &Scrubber{
		forms:      forms,
		formBytes:  fb,
		longestLen: longest,
	}
}

// ScrubString replaces every secret form in s (longest first) with "[redacted]".
func (s *Scrubber) ScrubString(v string) string {
	if s == nil || v == "" {
		return v
	}
	for _, form := range s.forms {
		if strings.Contains(v, form) {
			v = strings.ReplaceAll(v, form, redactionText)
		}
	}
	return v
}

// ScrubHeaders replaces secret forms in every value of h (keys untouched).
func (s *Scrubber) ScrubHeaders(h http.Header) {
	if s == nil {
		return
	}
	for k, vals := range h {
		for i, v := range vals {
			vals[i] = s.ScrubString(v)
		}
		h[k] = vals
	}
}

// Window is a streaming byte scrubber that never buffers more than longest-1 trailing
// bytes, and holds back trailing bytes ONLY when they match a prefix of a secret form.
type Window struct {
	scrubber *Scrubber
	carry    []byte
}

// NewWindow creates a streaming Window for s.
func (s *Scrubber) NewWindow() *Window {
	return &Window{scrubber: s}
}

// Push processes chunk and returns the scrubbed bytes safe to emit immediately.
func (w *Window) Push(chunk []byte) []byte {
	if w.scrubber == nil || len(chunk) == 0 {
		return chunk
	}
	return w.scan(chunk, false)
}

// Finish flushes any held-back bytes at EOF.
func (w *Window) Finish() []byte {
	if w.scrubber == nil || len(w.carry) == 0 {
		return nil
	}
	out := w.scan(nil, true)
	w.carry = nil
	return out
}

func (w *Window) scan(chunk []byte, last bool) []byte {
	var data []byte
	if len(w.carry) == 0 {
		data = chunk
	} else {
		data = make([]byte, len(w.carry)+len(chunk))
		copy(data, w.carry)
		copy(data[len(w.carry):], chunk)
		w.carry = nil
	}
	if len(data) == 0 {
		return nil
	}
	var out bytes.Buffer
	start := 0
	i := 0
	n := len(data)
	for i < n {
		if mLen := w.matchAt(data, i); mLen > 0 {
			if i > start {
				out.Write(data[start:i])
			}
			out.Write(redactionBytes)
			i += mLen
			start = i
			continue
		}
		if !last && (n-i) < w.scrubber.longestLen && w.prefixAt(data, i) {
			break
		}
		i++
	}
	if i > start {
		out.Write(data[start:i])
	}
	if i < n {
		w.carry = append([]byte(nil), data[i:]...)
	}
	return out.Bytes()
}

func (w *Window) matchAt(data []byte, idx int) int {
	rem := data[idx:]
	for _, f := range w.scrubber.formBytes {
		if len(rem) >= len(f) && bytes.HasPrefix(rem, f) {
			return len(f)
		}
	}
	return 0
}

func (w *Window) prefixAt(data []byte, idx int) bool {
	rem := data[idx:]
	for _, f := range w.scrubber.formBytes {
		if len(f) > len(rem) && bytes.HasPrefix(f, rem) {
			return true
		}
	}
	return false
}

// ScrubCopy streams src to dst through s.NewWindow(), flushing dst after each chunk if it implements http.Flusher.
func ScrubCopy(dst io.Writer, src io.Reader, s *Scrubber) (int64, error) {
	if s == nil {
		return copyFlush(dst, src)
	}
	win := s.NewWindow()
	flusher, _ := dst.(http.Flusher)
	buf := make([]byte, 32*1024)
	var written int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			out := win.Push(buf[:n])
			if len(out) > 0 {
				wn, werr := dst.Write(out)
				written += int64(wn)
				if flusher != nil {
					flusher.Flush()
				}
				if werr != nil {
					return written, werr
				}
			}
		}
		if rerr != nil {
			if tail := win.Finish(); len(tail) > 0 {
				wn, werr := dst.Write(tail)
				written += int64(wn)
				if flusher != nil {
					flusher.Flush()
				}
				if werr != nil {
					return written, werr
				}
			}
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

func copyFlush(dst io.Writer, src io.Reader) (int64, error) {
	flusher, _ := dst.(http.Flusher)
	buf := make([]byte, 32*1024)
	var written int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			written += int64(wn)
			if flusher != nil {
				flusher.Flush()
			}
			if werr != nil {
				return written, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

// javaURLEncode matches Java's URLEncoder.encode(s, UTF_8):
// unreserved A-Za-z0-9-._*, space -> '+', others -> uppercase %XX.
func javaURLEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '*':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}

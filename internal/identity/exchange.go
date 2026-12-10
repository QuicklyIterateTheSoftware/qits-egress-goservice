package identity

import (
	"container/list"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	tokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenExchangeTokenType = "urn:ietf:params:oauth:token-type:access_token"
	exchangeCacheMax       = 4096
	exchangeEarlyMargin    = 30 * time.Second
)

// ExchangeResult is the outcome of exchanging a caller bearer for a platform-route bearer.
type ExchangeResult struct {
	Admitted bool
	Token    string
	Status   int
	Reason   string
}

// PlatformBearers performs RFC 8693 token exchange at qits-idp and caches results
// keyed by SHA-256 fingerprint of the caller bearer.
type PlatformBearers struct {
	idpURL       string
	clientID     string
	clientSecret string
	client       *http.Client
	now          func() time.Time

	mu    sync.Mutex
	order *list.List
	items map[string]*list.Element
}

type cachedExchange struct {
	key   string
	token string
	until time.Time
}

// PlatformBearersOptions configures PlatformBearers.
type PlatformBearersOptions struct {
	IdpURL       string
	ClientID     string
	ClientSecret string
	Timeout      time.Duration
	Client       *http.Client
	Now          func() time.Time
}

// NewPlatformBearers creates a PlatformBearers exchange client and cache.
func NewPlatformBearers(opts PlatformBearersOptions) *PlatformBearers {
	c := opts.Client
	if c == nil {
		t := opts.Timeout
		if t <= 0 {
			t = 5 * time.Second
		}
		c = &http.Client{Timeout: t}
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &PlatformBearers{
		idpURL:       strings.TrimRight(opts.IdpURL, "/"),
		clientID:     opts.ClientID,
		clientSecret: opts.ClientSecret,
		client:       c,
		now:          now,
		order:        list.New(),
		items:        make(map[string]*list.Element),
	}
}

// Exchange exchanges callerBearer via RFC 8693 token exchange, using the fingerprint cache.
func (p *PlatformBearers) Exchange(ctx context.Context, callerBearer string) ExchangeResult {
	callerBearer = strings.TrimSpace(callerBearer)
	if callerBearer == "" || p.clientID == "" || p.clientSecret == "" {
		return ExchangeResult{Status: http.StatusBadGateway, Reason: "exchange-refused"}
	}
	key := Fingerprint(callerBearer)
	now := p.now()
	if tok, ok := p.get(key, now); ok {
		return ExchangeResult{Admitted: true, Token: tok, Status: http.StatusOK}
	}

	form := "grant_type=" + tokenExchangeGrantType +
		"&subject_token=" + url.QueryEscape(callerBearer) +
		"&subject_token_type=" + tokenExchangeTokenType
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.idpURL+"/token", strings.NewReader(form))
	if err != nil {
		return ExchangeResult{Status: http.StatusBadGateway, Reason: "exchange-refused"}
	}
	basic := base64.StdEncoding.EncodeToString([]byte(p.clientID + ":" + p.clientSecret))
	req.Header.Set("Authorization", "Basic "+basic)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := p.client.Do(req)
	if err != nil {
		return ExchangeResult{Status: http.StatusServiceUnavailable, Reason: "idp-unreachable"}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return ExchangeResult{Status: http.StatusBadGateway, Reason: "exchange-refused"}
	}
	var parsed struct {
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || strings.TrimSpace(parsed.AccessToken) == "" {
		return ExchangeResult{Status: http.StatusBadGateway, Reason: "exchange-refused"}
	}
	life := time.Duration(int64(parsed.ExpiresIn))*time.Second - exchangeEarlyMargin
	if life > 0 {
		p.put(key, parsed.AccessToken, now.Add(life))
	}
	return ExchangeResult{Admitted: true, Token: parsed.AccessToken, Status: http.StatusOK}
}

func (p *PlatformBearers) get(key string, now time.Time) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	el, ok := p.items[key]
	if !ok {
		return "", false
	}
	entry := el.Value.(*cachedExchange)
	if !entry.until.After(now) {
		p.order.Remove(el)
		delete(p.items, key)
		return "", false
	}
	p.order.MoveToFront(el)
	return entry.token, true
}

func (p *PlatformBearers) put(key, token string, until time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if el, ok := p.items[key]; ok {
		entry := el.Value.(*cachedExchange)
		entry.token = token
		entry.until = until
		p.order.MoveToFront(el)
		return
	}
	el := p.order.PushFront(&cachedExchange{key: key, token: token, until: until})
	p.items[key] = el
	for p.order.Len() > exchangeCacheMax {
		back := p.order.Back()
		if back == nil {
			break
		}
		p.order.Remove(back)
		delete(p.items, back.Value.(*cachedExchange).key)
	}
}

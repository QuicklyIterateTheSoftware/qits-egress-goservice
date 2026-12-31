package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/api"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const (
	writerSub = "dev-qits-workspaces"

	// Every token of these tests carries writerMarker, so one search finds a leak of any of them.
	writerMarker = "marker-7f3c"
	heldAccess   = "held-access-" + writerMarker
	heldRefresh  = "held-refresh-" + writerMarker
	sentAccess   = "sent-access-" + writerMarker
	sentRefresh  = "sent-refresh-" + writerMarker
	newAccess    = "rotated-access-" + writerMarker
	newRefresh   = "rotated-refresh-" + writerMarker
)

// writerRow is a stored login: the fields both harnesses have, and the whole row.
type writerRow struct {
	access, refresh, source string
	all                     any
}

// writerDoor is one harness's credential door.
type writerDoor struct {
	name, path, table string
	// extra are the fields of a login that only this harness has.
	extra map[string]any
	// held is the stored login, the zero value when there is none.
	held func(t *testing.T, e *writerEnv) writerRow
	// injected is the access token this replica adds to calls.
	injected func(e *writerEnv) string
}

func (d writerDoor) login(access, refresh string, expiresAt *int64) string {
	m := map[string]any{"accessToken": access, "refreshToken": refresh, "expiresAt": expiresAt}
	for k, v := range d.extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

// writerLog takes what the service logs, from all of its goroutines.
type writerLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *writerLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *writerLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type writerEnv struct {
	*testkit.Env
	writer, runner string
	refresh        atomic.Int32 // the status the token endpoint answers; 0 hangs up
	log            writerLog
}

// writerStart boots the service with a token endpoint for both harnesses. A refusal of it repeats
// the refresh token it was sent. At the end no answer and no log line may hold a token.
func writerStart(t *testing.T) *writerEnv {
	t.Helper()
	e := &writerEnv{}
	e.refresh.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		switch status := int(e.refresh.Load()); status {
		case 0:
			panic(http.ErrAbortHandler)
		case http.StatusOK:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": newAccess, "refresh_token": newRefresh, "expires_in": 8 * 3600,
			})
		default:
			w.WriteHeader(status)
			_, _ = w.Write(sent)
		}
	}))
	t.Cleanup(srv.Close)
	e.Env = testkit.Start(t, testkit.Options{
		ClaudeTokenURL: srv.URL, AgyTokenURL: srv.URL,
		Log: slog.New(slog.NewTextHandler(&e.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	e.writer = e.Idp.Mint(t, []string{"qits:system", "clients/" + writerSub}, map[string]any{"sub": writerSub})
	e.runner = e.Idp.Mint(t, []string{"qits:target-runner"}, map[string]any{"sub": "runner-1"})
	t.Cleanup(func() {
		if strings.Contains(e.log.String(), writerMarker) {
			t.Errorf("a token is in the log: %s", e.log.String())
		}
	})
	return e
}

// call sends one request; its answer, headers and body, may hold no token.
func (e *writerEnv) call(t *testing.T, method, path, bearer, body string, want int) string {
	t.Helper()
	res, b := e.Request(t, method, path, bearer, body)
	if res.StatusCode != want {
		t.Fatalf("%s %s: %d, want %d: %s", method, path, res.StatusCode, want, b)
	}
	for _, v := range res.Header {
		b += strings.Join(v, "")
	}
	if strings.Contains(b, writerMarker) {
		t.Errorf("%s %s: the answer holds a token: %s", method, path, b)
	}
	return b
}

var writerDoors = []writerDoor{
	{
		name: "claude", path: "/egress/api/claude-credential", table: "egress_claude_credential",
		extra: map[string]any{"scopes": []string{"user:inference"}, "subscriptionType": "max", "rateLimitTier": "tier-x"},
		held: func(t *testing.T, e *writerEnv) writerRow {
			c, err := e.Repo.HeldClaudeCredential(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if c == nil {
				return writerRow{}
			}
			return writerRow{c.AccessToken, c.RefreshToken, c.Source, *c}
		},
		injected: func(e *writerEnv) string { return e.ClaudeCreds.Current().AccessToken },
	},
	{
		name: "agy", path: "/egress/api/agy-credential", table: "egress_agy_credential",
		extra: map[string]any{"authMethod": "consumer", "idTokenEmail": "agent@example.test"},
		held: func(t *testing.T, e *writerEnv) writerRow {
			c, err := e.Repo.HeldAgyCredential(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if c == nil {
				return writerRow{}
			}
			return writerRow{c.AccessToken, c.RefreshToken, c.Source, *c}
		},
		injected: func(e *writerEnv) string { return e.AgyCreds.Current().AccessToken },
	},
}

// eachWriterDoor runs a test for both harnesses, each on a service of its own.
func eachWriterDoor(t *testing.T, test func(t *testing.T, e *writerEnv, d writerDoor)) {
	for _, d := range writerDoors {
		t.Run(d.name, func(t *testing.T) { test(t, writerStart(t), d) })
	}
}

// writerHold lets the credential writer store a login.
func writerHold(t *testing.T, e *writerEnv, d writerDoor) writerRow {
	t.Helper()
	e.call(t, http.MethodPut, d.path+"?mode=adopt", e.writer, d.login(heldAccess, heldRefresh, doorMillis(doorComfortable)), http.StatusNoContent)
	held := d.held(t, e)
	if held.access != heldAccess || held.refresh != heldRefresh || held.source != "hand-over "+writerSub {
		t.Fatalf("the writer's login is not held as sent, source %q", held.source)
	}
	return held
}

// writerUntouched checks that the stored login is before, to its last field, and still in use.
func writerUntouched(t *testing.T, e *writerEnv, d writerDoor, before writerRow, after string) {
	t.Helper()
	if !reflect.DeepEqual(d.held(t, e), before) {
		t.Errorf("%s: the stored login changed", after)
	}
	if d.injected(e) != before.access {
		t.Errorf("%s: this replica no longer uses the stored login", after)
	}
}

// Only the credential writer writes in both modes; the source names it.
func TestCredentialDoorsOnlyTheWriterStoresALogin(t *testing.T) {
	eachWriterDoor(t, func(t *testing.T, e *writerEnv, d writerDoor) {
		comfortable := doorMillis(doorComfortable)
		stored := func(access, refresh, source string) {
			t.Helper()
			if h := d.held(t, e); h.access != access || h.refresh != refresh || h.source != source {
				t.Errorf("the login of %q is not the one stored, source %q", source, h.source)
			}
			if d.injected(e) != access {
				t.Errorf("this replica does not use the login of %q", source)
			}
			b := e.call(t, http.MethodGet, d.path, e.writer, "", http.StatusOK)
			if !strings.Contains(b, `"held":true,"usable":true`) || !strings.Contains(b, `"source":"`+source+`"`) {
				t.Errorf("status after %q: %s", source, b)
			}
		}

		e.call(t, http.MethodPut, d.path+"?mode=adopt", e.writer, d.login(heldAccess, heldRefresh, comfortable), http.StatusNoContent)
		stored(heldAccess, heldRefresh, "hand-over "+writerSub)

		e.call(t, http.MethodPut, d.path+"?mode=adopt", e.writer, d.login(sentAccess, sentRefresh, comfortable), http.StatusConflict)
		stored(heldAccess, heldRefresh, "hand-over "+writerSub)

		e.call(t, http.MethodPut, d.path+"?mode=replace", e.writer, d.login(sentAccess, sentRefresh, comfortable), http.StatusNoContent)
		stored(sentAccess, sentRefresh, "sign-in "+writerSub)

		// A spent login is refreshed first, and the new pair stored.
		e.call(t, http.MethodPut, d.path+"?mode=replace", e.writer, d.login(heldAccess, heldRefresh, doorAgo(time.Hour)), http.StatusNoContent)
		stored(newAccess, newRefresh, "sign-in "+writerSub)
	})
}

func TestCredentialDoorsRefuseEveryOtherCaller(t *testing.T) {
	eachWriterDoor(t, func(t *testing.T, e *writerEnv, d writerDoor) {
		before := writerHold(t, e, d)
		login := d.login(sentAccess, sentRefresh, doorMillis(doorComfortable))
		for name, c := range map[string]struct {
			sub   string
			roles []string
		}{
			"another system client":                {"dev-qits-edge", []string{"qits:system", "clients/dev-qits-edge"}},
			"the grant table's publisher":          {"dev-qits-deployments", []string{"qits:system", "clients/dev-qits-deployments"}},
			"the writer without its client group":  {writerSub, []string{"qits:system"}},
			"the writer with another client group": {writerSub, []string{"qits:system", "clients/dev-qits-edge"}},
			"the writer without the system role":   {writerSub, []string{"clients/" + writerSub}},
			"the writer of another environment":    {"prod-qits-workspaces", []string{"qits:system", "clients/prod-qits-workspaces"}},
			"another client in the writer's group": {"dev-qits-edge", []string{"qits:system", "clients/" + writerSub}},
			"an agent":                             {"agent", []string{"qits:agent"}},
			"an agent with the writer's name":      {writerSub, []string{"qits:agent", "clients/" + writerSub}},
			"an admin":                             {"person", []string{"qits:admin"}},
			"the target runner":                    {"runner-1", []string{"qits:target-runner"}},
		} {
			bearer := e.Idp.Mint(t, c.roles, map[string]any{"sub": c.sub})
			for _, mode := range []string{"adopt", "replace"} {
				e.call(t, http.MethodPut, d.path+"?mode="+mode, bearer, login, http.StatusForbidden)
			}
			// The placeholder is refused for the caller, not for the body.
			e.call(t, http.MethodPut, d.path+"?mode=replace", bearer, d.login(claude.Placeholder, claude.Placeholder, nil), http.StatusForbidden)
			writerUntouched(t, e, d, before, name)
		}
		e.call(t, http.MethodPut, d.path+"?mode=replace", "", login, http.StatusUnauthorized)
		writerUntouched(t, e, d, before, "no token")
	})
}

// The handlers ask for each part of the writer's identity themselves, whatever the gate before
// them let through, and a service without a configured writer admits none.
func TestCredentialDoorsCheckTheWriterBehindTheGate(t *testing.T) {
	eachWriterDoor(t, func(t *testing.T, e *writerEnv, d writerDoor) {
		login := d.login(sentAccess, sentRefresh, doorMillis(doorComfortable))
		put := func(configured, sub string, roles ...string) int {
			c := &auth.Claims{Groups: roles}
			c.Subject = sub
			h := grantDoorAs(api.New(api.Handler{Repo: e.Repo, CredentialWriter: configured}), c)
			code, _ := grantDoorDo(t, h, http.MethodPut, d.path+"?mode=replace", login)
			return code
		}
		if got := put(writerSub, "runner-1", "qits:target-runner"); got != http.StatusForbidden {
			t.Errorf("the target runner: %d", got)
		}
		if got := put(writerSub, writerSub, "clients/"+writerSub, "qits:agent"); got != http.StatusForbidden {
			t.Errorf("the writer without qits:system: %d", got)
		}
		if got := put("", "", "clients/", "qits:system"); got != http.StatusForbidden {
			t.Errorf("no writer configured, a token without a sub: %d", got)
		}
		if got := put("", writerSub, "clients/"+writerSub, "qits:system"); got != http.StatusForbidden {
			t.Errorf("no writer configured: %d", got)
		}
		if h := d.held(t, e); h != (writerRow{}) {
			t.Errorf("a refused login is stored, source %q", h.source)
		}
		if got := put(writerSub, writerSub, "clients/"+writerSub, "qits:system"); got != http.StatusNoContent {
			t.Errorf("the writer: %d", got)
		}
	})
}

// A refused replacement leaves the stored login as it was, whoever sent it, and says no token.
func TestCredentialDoorsARefusedReplaceLeavesTheStoredLogin(t *testing.T) {
	eachWriterDoor(t, func(t *testing.T, e *writerEnv, d writerDoor) {
		before := writerHold(t, e, d)
		comfortable, spent := doorMillis(doorComfortable), doorAgo(time.Hour)
		const refused, unprocessable = http.StatusBadRequest, http.StatusUnprocessableEntity
		for _, c := range []struct {
			name, mode, body string
			endpoint         int32
			want             int
		}{
			{"the placeholder as access token", "replace", d.login(claude.Placeholder, sentRefresh, comfortable), 200, refused},
			{"the placeholder as refresh token", "replace", d.login(sentAccess, claude.Placeholder, comfortable), 200, refused},
			{"no access token", "replace", d.login("", sentRefresh, comfortable), 200, refused},
			{"no refresh token", "replace", d.login(sentAccess, " ", comfortable), 200, refused},
			{"no body", "replace", "", 200, refused},
			{"no object", "replace", `["` + sentAccess + `"]`, 200, refused},
			{"a token of the wrong type", "replace", `{"accessToken":{"` + sentAccess + `":1},"refreshToken":"` + sentRefresh + `"}`, 200, refused},
			{"broken JSON", "replace", `{"accessToken":"` + sentAccess, 200, refused},
			{"no mode", "", d.login(sentAccess, sentRefresh, comfortable), 200, refused},
			{"spent, and the refresh is refused", "replace", d.login(sentAccess, sentRefresh, spent), 400, unprocessable},
			{"no expiry, and the refresh is refused", "replace", d.login(sentAccess, sentRefresh, nil), 401, unprocessable},
			{"spent, and the token endpoint hangs up", "replace", d.login(sentAccess, sentRefresh, spent), 0, unprocessable},
		} {
			e.refresh.Store(c.endpoint)
			e.call(t, http.MethodPut, d.path+"?mode="+c.mode, e.writer, c.body, c.want)
			writerUntouched(t, e, d, before, c.name+", sent by the writer")
		}
	})
}

// Postgres names the whole row it refuses, tokens included. Neither the 500 nor the log repeats it.
func TestCredentialDoorsAFailingStoreLeaksNoLogin(t *testing.T) {
	eachWriterDoor(t, func(t *testing.T, e *writerEnv, d writerDoor) {
		before := writerHold(t, e, d)
		grantDoorExec(t, e.Pool, "alter table "+d.table+" add constraint writer_door check (source not like 'sign-in %')")
		e.call(t, http.MethodPut, d.path+"?mode=replace", e.writer, d.login(sentAccess, sentRefresh, doorMillis(doorComfortable)), http.StatusInternalServerError)
		writerUntouched(t, e, d, before, "a failing store")
		if log := e.log.String(); !strings.Contains(log, "failed to store "+d.name+" credential") || !strings.Contains(log, "writer_door") {
			t.Errorf("the failure is not in the log: %s", log)
		}
	})
}

// A login whose refresh fails while it is held says why in the status and the log, without a token.
func TestCredentialDoorsAFailedRefreshOfAHeldLoginLeaksNoToken(t *testing.T) {
	eachWriterDoor(t, func(t *testing.T, e *writerEnv, d writerDoor) {
		writerHold(t, e, d)
		grantDoorExec(t, e.Pool, "update "+d.table+" set expires_at = now() - interval '1 hour'")
		e.refresh.Store(http.StatusBadRequest)
		refresh := e.ClaudeCreds.RefreshIfDue
		if d.name == "agy" {
			refresh = e.AgyCreds.RefreshIfDue
		}
		if _, err := refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		b := e.call(t, http.MethodGet, d.path, e.writer, "", http.StatusOK)
		if !strings.Contains(b, `"usable":false`) || !strings.Contains(b, "the token endpoint answered 400") {
			t.Errorf("status after a failed refresh: %s", b)
		}
		if log := e.log.String(); !strings.Contains(log, "could not be refreshed") {
			t.Errorf("the failed refresh is not in the log: %s", log)
		}
	})
}

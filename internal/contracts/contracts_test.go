// Package contracts_test holds qits-egress-goservice to every platform contract check:
//   - TestOpenAPI: docs/openapi.yml against registered routes
//   - TestRoles: the callers docs/openapi.yml names against this service
//   - TestGoldenMasters: golden-masters/ replayed against this service
//   - TestConsumerPacts: every deployed consumer pact against qits-egress-service
//   - TestOwnPacts: pacts/ for qits-idp-service, qits-certificates-service, and cutover qits-egress-service
//   - TestEveryCallHasAPact: call guard ensuring no unpacted outbound HTTP call
//   - TestEntityDiagram & TestEntityExposure: docs/database/ and docs/entities.json
package contracts_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pact-foundation/pact-go/v2/models"
	"github.com/pact-foundation/pact-go/v2/provider"

	certificatesgoldenmasters "qits.wohlben.eu/qits-certificates-golden-masters"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/peers"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-egress-goservice/internal/tlsleaf"
	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/trust"
	projectsgoldenmasters "qits.wohlben.eu/qits-projects-goservice-golden-masters"
)

func TestMain(m *testing.M) {
	contracts.RoleFindingsFail = true
	testkit.Main(m)
}

func start(t *testing.T) (*testkit.Env, *states, func(*http.Request)) {
	env := testkit.Start(t, testkit.Options{})
	s := &states{t: t, env: env}
	pubAuth := s.publisherAuth()
	return env, s, func(r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			r.Header.Set("Authorization", pubAuth)
		}
	}
}

func TestOpenAPI(t *testing.T) {
	env, _, _ := start(t)
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{
		Register: func(m contracts.Mux) {
			env.Handler.Register(m)
		},
	})
}

func TestConsumerPacts(t *testing.T) {
	env, s, prepare := start(t)
	handlers := models.StateHandlers{}
	for name, setup := range s.handlers() {
		setup := setup
		handlers[name] = func(setUp bool, _ models.ProviderState) (models.ProviderStateResponse, error) {
			if !setUp {
				return nil, nil
			}
			s.reset()
			return models.ProviderStateResponse(setup().params), nil
		}
	}
	contracts.Verify(t, contracts.Options{
		Request: provider.VerifyRequest{
			ProviderBaseURL: env.URL,
			StateHandlers:   handlers,
			RequestFilter: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					prepare(r)
					next.ServeHTTP(w, r)
				})
			},
		},
	})
}

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

func ownPacts(t *testing.T) []contracts.ConsumerPact {
	root := contracts.RepositoryRoot(".")
	decl, err := contracts.ReadDeclaration(root)
	if err != nil {
		t.Fatal(err)
	}

	// 1. qits-integrations-golib IdP pact (Discover, JWKS, Mint, Grant, IntrospectToken)
	idpLibPact := contracts.IdpPact(t, idpgoldenmasters.FS, contracts.IdpCalls{
		Discover:        auth.PactDiscover,
		JWKS:            auth.PactJWKS,
		Mint:            auth.PactMint,
		Grant:           auth.PactGrant,
		IntrospectToken: auth.PactIntrospectToken,
	})

	// 2. Service-owned IdP pact: RFC 8693 token exchange for platform routes
	idpMasters := contracts.MustReadGoldenMasters(t, idpgoldenmasters.FS, "qits-idp-service")
	idpExchangePact := idpMasters.Pact(t, decl.Repository, nil,
		contracts.GoldenRow{
			Trigger:     contracts.OnCall("the proxy listener (8081): a platform route"),
			State:       "a token-exchange actor exchanging a commissioned token",
			OperationID: "issueToken",
			Variant:     "(exchange commissioned token)",
			Client:      "internal/identity.PlatformBearers.Exchange",
			// The recording holds no Authorization; the client sends Basic.
			RequestHeaders: map[string]string{"Authorization": "{authorization}"},
			Consumes:       []string{"access_token", "expires_in"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				clientID, clientSecret, err := decodeBasic(op.Params["authorization"])
				if err != nil {
					return err
				}
				pb := identity.NewPlatformBearers(identity.PlatformBearersOptions{
					IdpURL:       base + "/idp",
					ClientID:     clientID,
					ClientSecret: clientSecret,
				})
				res := pb.Exchange(ctx, op.Params["subjectToken"])
				if !res.Admitted || res.Token == "" {
					return fmt.Errorf("expected admitted exchange, got status=%d reason=%s", res.Status, res.Reason)
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     contracts.OnCall("the proxy listener (8081): a platform route"),
			State:       "a client that is no token-exchange actor",
			OperationID: "issueToken",
			Variant:     "(refused non-actor)",
			Client:      "internal/identity.PlatformBearers.Exchange",
			// The recording holds no Authorization; the client sends Basic.
			RequestHeaders: map[string]string{"Authorization": "{authorization}"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				clientID, clientSecret, err := decodeBasic(op.Params["authorization"])
				if err != nil {
					return err
				}
				pb := identity.NewPlatformBearers(identity.PlatformBearersOptions{
					IdpURL:       base + "/idp",
					ClientID:     clientID,
					ClientSecret: clientSecret,
				})
				res := pb.Exchange(ctx, op.Params["subjectToken"])
				if res.Admitted {
					return errors.New("expected refused exchange")
				}
				return nil
			},
		},
	)

	// 3. qits-integrations-golib Certificates pact (tlscert.Holder)
	certsLibPact := contracts.CertificatesPact(t, certificatesgoldenmasters.FS, contracts.CertificatesCalls{
		Fetch:         tlscert.PactFetch,
		IssueWorkload: trust.PactIssueWorkload,
	})

	// 4. Service-owned Certificates pact (POST /certificates/api/leaves & GET /certificates/api/anchors)
	certMasters := contracts.MustReadGoldenMasters(t, certificatesgoldenmasters.FS, "qits-certificates-service")
	certsOwnPact := certMasters.Pact(t, decl.Repository, nil,
		contracts.GoldenRow{
			Trigger:     contracts.OnEvent("GrantTableAdopted"),
			State:       "leaf issued",
			OperationID: "issueLeaf",
			Client:      "internal/tlsleaf.Door.PostCSR",
			Consumes:    []string{"anchorId", "certificate", "chain", "notAfter", "serial"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				var reqBody struct {
					CSR string `json:"csr"`
				}
				if err := json.Unmarshal(op.Body, &reqBody); err != nil {
					return err
				}
				door := &tlsleaf.Door{
					CertificatesURL: base + "/certificates",
					Tokens:          staticToken("contract-qits-egress"),
				}
				ans, err := door.PostCSR(ctx, reqBody.CSR)
				if err != nil {
					return err
				}
				if ans.Certificate == "" || ans.NotAfter == "" {
					return errors.New("expected leaf certificate and notAfter")
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     contracts.OnEvent("GrantTableAdopted"),
			State:       "one ACTIVE anchor",
			OperationID: "getAnchors",
			Client:      "internal/tlsleaf.FetchAnchorsJSON",
			Consumes:    []string{"version", "anchors[].sha256", "anchors[].subject"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				ans, err := tlsleaf.FetchAnchorsJSON(ctx, nil, base+"/certificates", staticToken("contract-qits-egress"))
				if err != nil {
					return err
				}
				if len(ans.Anchors) == 0 {
					return errors.New("expected at least one anchor")
				}
				return nil
			},
		},
	)

	// 5. Service-owned Projects pact (GET/POST /projects/api/work, /comments, /status for secret issues)
	projectsMasters := contracts.MustReadGoldenMasters(t, projectsgoldenmasters.FS, "qits-projects-goservice")
	projectsOwnPact := projectsMasters.Pact(t, decl.Repository, nil,
		contracts.GoldenRow{
			Trigger:     contracts.OnSchedule("the egress secret issue sweep"),
			State:       "two projects with open issues",
			OperationID: "listWork",
			Client:      "internal/peers.ProjectsClient.ListOpenIssues",
			Consumes:    []string{"entities[].qualifiedId", "entities[].projectSlug", "entities[].title"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				c := &peers.ProjectsClient{
					BaseURL: base + "/projects",
					Client:  http.DefaultClient,
				}
				issues, err := c.ListOpenIssues(ctx)
				if err != nil {
					return err
				}
				if len(issues) == 0 || issues[0].QualifiedID == "" || issues[0].ProjectSlug == "" || issues[0].Title == "" {
					return fmt.Errorf("expected open issues with qualifiedId, projectSlug, title; got %+v", issues)
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     contracts.OnSchedule("the egress secret issue sweep"),
			State:       "a released request whose deploy is held for a ticket",
			OperationID: "createWork",
			Client:      "internal/peers.ProjectsClient.CreateIssueWithRelated",
			Consumes:    []string{"qualifiedId"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				var req struct {
					Title       string `json:"title"`
					Description string `json:"description"`
				}
				if err := json.Unmarshal(op.Body, &req); err != nil {
					return err
				}
				c := &peers.ProjectsClient{
					BaseURL: base + "/projects",
					Client:  http.DefaultClient,
				}
				qid, err := c.CreateIssueWithRelated(ctx, op.Params["projectId"], req.Title, req.Description, op.Params["qualifiedId"])
				if err != nil {
					return err
				}
				if qid == "" {
					return errors.New("expected qualifiedId")
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     contracts.OnSchedule("the egress secret issue sweep"),
			State:       "a ticket with a comment",
			OperationID: "addWorkComment",
			Client:      "internal/peers.ProjectsClient.Comment",
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				var req struct {
					Body string `json:"body"`
				}
				if err := json.Unmarshal(op.Body, &req); err != nil {
					return err
				}
				c := &peers.ProjectsClient{
					BaseURL: base + "/projects",
					Client:  http.DefaultClient,
				}
				ok, err := c.Comment(ctx, op.Params["qualifiedId"], req.Body)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("expected comment 200")
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     contracts.OnSchedule("the egress secret issue sweep"),
			State:       "a project with an open issue",
			OperationID: "setWorkStatus",
			Client:      "internal/peers.ProjectsClient.Resolve",
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				var req struct {
					Reason string `json:"reason"`
				}
				if err := json.Unmarshal(op.Body, &req); err != nil {
					return err
				}
				c := &peers.ProjectsClient{
					BaseURL: base + "/projects",
					Client:  http.DefaultClient,
				}
				ok, err := c.Resolve(ctx, op.Params["qualifiedId"], req.Reason)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("expected resolve 200")
				}
				return nil
			},
		},
	)

	return []contracts.ConsumerPact{
		idpLibPact,
		idpExchangePact,
		certsLibPact,
		certsOwnPact,
		projectsOwnPact,
	}
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{
		Pacts: ownPacts(t),
		Excluded: map[string]string{
			"internal/agy.TokenEndpoint.Refresh":           "third-party Google OAuth2 token endpoint (oauth2.googleapis.com), not a qits service",
			"internal/claude.QuotaTracker.fetchUsage":      "third-party Anthropic OAuth usage endpoint (api.anthropic.com/api/oauth/usage), not a qits service",
			"internal/claude.TokenEndpoint.Refresh":        "third-party Anthropic OAuth token endpoint (platform.claude.com), not a qits service",
			"internal/proxy.EgressProxy.roundTripAndWrite": "egress proxy forwards caller requests to third-party targets and caller-selected platform routes, not a fixed qits service contract",
			"internal/secrets.Prober.Probe":                "probes third-party upstream targets declared in adopted egress grant routes (e.g. api.github.com, api.hetzner.cloud), not a qits service",
			"trust.NewAnchors":                             "qits-integrations-golib/trust has no pact kit yet; GET /certificates/api/anchors is already pacted via internal/tlsleaf.FetchAnchorsJSON",
		},
	})
}

func decodeBasic(header string) (string, string, error) {
	b64 := strings.TrimSpace(strings.TrimPrefix(header, "Basic "))
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", "", err
	}
	id, secret, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", errors.New("malformed Basic credential")
	}
	return id, secret, nil
}

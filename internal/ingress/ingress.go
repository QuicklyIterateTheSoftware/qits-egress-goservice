// Package ingress puts the direct-ingress credential gate and CORS in front of
// qits-egress-goservice's management listener (8080/443), matching qits-egress-service's
// qits-ingress-core configuration (no anonymous doors except /egress/q/health/*, no session
// paths, no docker realm).
package ingress

import (
	"net/http"
	"strings"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/cors"
)

// HealthPrefix is anonymous: the deployer curls /egress/q/health/ready on 8080 with no credential.
const HealthPrefix = "/egress/q/health"

const ambiguousPath = "The path holds a dot segment or an escaped slash.\n"

// Options configures the direct-ingress gate.
type Options struct {
	Gate   *auth.Normalizer
	CORS   bool
	Domain string
}

// Wrap puts ambiguous-path rejection, auth.Normalizer, and CORS in front of h.
// Panics without a Normalizer + Validator: there is no open mode.
func Wrap(h http.Handler, o Options) http.Handler {
	if o.Gate == nil || o.Gate.Validator == nil {
		panic("ingress: the gate needs a Normalizer with a Validator; there is no open mode")
	}
	o.Gate.AnonymousPaths = []string{HealthPrefix}
	o.Gate.HealthPaths = nil

	checked := o.Gate.Middleware(h)
	var out http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Ambiguous(r.URL.EscapedPath()) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(ambiguousPath))
			return
		}
		checked.ServeHTTP(w, r)
	})
	if o.CORS {
		out = cors.Middleware(o.Domain)(out)
	}
	return out
}

// Ambiguous reports whether an escaped path contains dot segments, backslashes,
// or escaped slashes.
func Ambiguous(raw string) bool {
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%5c") || strings.Contains(raw, `\`) || strings.Contains(lower, "%2f") {
		return true
	}
	for _, seg := range strings.Split(lower, "/") {
		dots := strings.ReplaceAll(seg, "%2e", ".")
		if dots == "." || dots == ".." {
			return true
		}
	}
	return false
}

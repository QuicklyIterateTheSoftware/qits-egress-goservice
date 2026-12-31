package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sort"
	"strings"
)

const secretEnvPrefix = "QITS_EGRESS_SECRET_"

// excludedEnvSecretNames lists QITS_EGRESS_SECRET_* environment variable suffixes
// that are NOT grant-declared secrets: non-secret tuning knobs for secret issue
// tracking and legacy fallback aliases for OAuth client credentials (handled by
// the agy-oauth-client SecretProvider instead). Excluding them keeps them out
// of SecretStore and egress_secret_state.
var excludedEnvSecretNames = map[string]struct{}{
	"ISSUES_ENABLED":    {},
	"ISSUES_PROJECT":    {},
	"REFUSED_THRESHOLD": {},
	"ISSUE_CONFIRM":     {},
	"EXPIRY_WARNING":    {},
	"ISSUES_SWEEP":      {},
	"OPEN_ISSUE_PROBE":  {},
	"AGY_CLIENT_ID":     {},
	"AGY_CLIENT_SECRET": {},
}

// IsExcludedEnvSecretKey reports whether fullEnvKey (e.g. QITS_EGRESS_SECRET_ISSUES_ENABLED)
// is explicitly excluded from LoadSecretsFromEnv.
func IsExcludedEnvSecretKey(fullEnvKey string) bool {
	if !strings.HasPrefix(fullEnvKey, secretEnvPrefix) {
		return false
	}
	name := strings.TrimPrefix(fullEnvKey, secretEnvPrefix)
	_, ok := excludedEnvSecretNames[name]
	return ok
}

// SecretStore holds QITS_EGRESS_SECRET_* values loaded once at boot.
// Never prints secret values in String().
type SecretStore struct {
	values map[string]string
}

// LoadSecretsFromEnv reads all non-blank grant-secret QITS_EGRESS_SECRET_*
// environment variables, excluding non-secret tuning knobs and OAuth client
// credential fallback aliases.
func LoadSecretsFromEnv() *SecretStore {
	m := make(map[string]string)
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(k, secretEnvPrefix) {
			continue
		}
		name := strings.TrimPrefix(k, secretEnvPrefix)
		if name == "" || strings.TrimSpace(v) == "" {
			continue
		}
		if _, excluded := excludedEnvSecretNames[name]; excluded {
			continue
		}
		m[name] = v
	}
	return &SecretStore{values: m}
}

// NewSecretStore creates a SecretStore from explicit key->value pairs (for tests).
func NewSecretStore(values map[string]string) *SecretStore {
	m := make(map[string]string, len(values))
	for k, v := range values {
		if k != "" && strings.TrimSpace(v) != "" {
			m[k] = v
		}
	}
	return &SecretStore{values: m}
}

// Get returns the secret value for name (without QITS_EGRESS_SECRET_ prefix).
func (s *SecretStore) Get(name string) (string, bool) {
	if s == nil {
		return "", false
	}
	v, ok := s.values[name]
	return v, ok
}

// Has reports whether a non-blank value is configured for name.
func (s *SecretStore) Has(name string) bool {
	_, ok := s.Get(name)
	return ok
}

// Names returns all configured secret names in sorted order.
func (s *SecretStore) Names() []string {
	if s == nil || len(s.values) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.values))
	for k := range s.values {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SHA256Hex returns the lowercase hex SHA-256 digest of the configured secret value.
// Strictly internal for rotation detection in PostgreSQL; never serialize or log this digest.
func (s *SecretStore) SHA256Hex(name string) (string, bool) {
	v, ok := s.Get(name)
	if !ok {
		return "", false
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:]), true
}

// String never exposes secret values.
func (s *SecretStore) String() string {
	return "SecretStore[redacted]"
}

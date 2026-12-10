package proxy

import (
	"os"
	"strings"
)

const secretEnvPrefix = "QITS_EGRESS_SECRET_"

// SecretStore holds QITS_EGRESS_SECRET_* values loaded once at boot.
// Never prints secret values in String().
type SecretStore struct {
	values map[string]string
}

// LoadSecretsFromEnv reads all non-blank QITS_EGRESS_SECRET_* environment variables.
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

// String never exposes secret values.
func (s *SecretStore) String() string {
	return "SecretStore[redacted]"
}

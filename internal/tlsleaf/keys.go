// Package tlsleaf manages per-host TLS interception leaf certificates issued
// by qits-certificates, SNI selection, and the TLS/mTLS self-checks.
package tlsleaf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Leaf is an issued per-host TLS interception certificate and private key in memory.
type Leaf struct {
	Host      string
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
	Cert      tls.Certificate
}

// String never prints private key material.
func (l *Leaf) String() string {
	return fmt.Sprintf("Leaf[host=%s, serial=%s, notAfter=%s]", l.Host, l.Serial, l.NotAfter.UTC().Format(time.RFC3339))
}

// ValidAt reports whether l is currently within [NotBefore, NotAfter).
func (l *Leaf) ValidAt(now time.Time) bool {
	if l == nil {
		return false
	}
	return !now.Before(l.NotBefore) && now.Before(l.NotAfter)
}

// RenewAt returns the instant at which this leaf should be renewed (fraction of life).
func (l *Leaf) RenewAt(fraction float64) time.Time {
	life := l.NotAfter.Sub(l.NotBefore)
	if life <= 0 {
		return l.NotBefore
	}
	return l.NotBefore.Add(time.Duration(float64(life) * fraction))
}

// GenerateCSR creates a fresh EC P-256 key and a PKCS#10 PEM CSR naming host as CN and DNS SAN.
func GenerateCSR(host string) (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: []string{host},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, "", err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	return key, string(pemBytes), nil
}

// ParseAndCheck validates a PEM certificate chain against key and host, returning a Leaf.
func ParseAndCheck(host string, key *ecdsa.PrivateKey, chainPEM, serial string) (*Leaf, error) {
	var certs [][]byte
	var parsed []*x509.Certificate
	rest := []byte(chainPEM)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("tlsleaf: parse certificate: %w", err)
		}
		certs = append(certs, blk.Bytes)
		parsed = append(parsed, c)
	}
	if len(parsed) == 0 {
		return nil, errors.New("tlsleaf: empty certificate chain")
	}
	leafCert := parsed[0]
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	gotPubDER, err := x509.MarshalPKIXPublicKey(leafCert.PublicKey)
	if err != nil {
		return nil, err
	}
	if string(pubDER) != string(gotPubDER) {
		return nil, errors.New("tlsleaf: issued certificate public key does not match generated key")
	}
	wantHost := strings.ToLower(host)
	matched := false
	for _, dns := range leafCert.DNSNames {
		if strings.ToLower(dns) == wantHost {
			matched = true
			break
		}
	}
	if !matched {
		return nil, fmt.Errorf("tlsleaf: issued certificate SAN does not include %s", host)
	}
	if strings.TrimSpace(serial) == "" {
		serial = strings.ToLower(leafCert.SerialNumber.Text(16))
	}
	return &Leaf{
		Host:      wantHost,
		Serial:    serial,
		NotBefore: leafCert.NotBefore.UTC(),
		NotAfter:  leafCert.NotAfter.UTC(),
		Cert: tls.Certificate{
			Certificate: certs,
			PrivateKey:  key,
			Leaf:        leafCert,
		},
	}, nil
}

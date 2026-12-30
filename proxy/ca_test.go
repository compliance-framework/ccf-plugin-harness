package proxy

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestAuthority(t *testing.T) {
	a, err := newAuthority([]string{"api.example.com", "uploads.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c := a.cert
	if !c.IsCA || !c.MaxPathLenZero || c.MaxPathLen != 0 || !c.PermittedDNSDomainsCritical || c.KeyUsage != x509.KeyUsageCertSign ||
		c.NotAfter.Sub(c.NotBefore) != 24*time.Hour || time.Until(c.NotAfter) > 24*time.Hour {
		t.Errorf("the authority can do more than it should: %+v", c)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c)
	leaf, err := a.leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: roots}); err != nil {
		t.Error(err)
	}
	if _, err := a.leaf("example.com"); err == nil {
		t.Error("there is a certificate for a host that is not mapped")
	}
	// Even with its key, the authority is worth nothing for another host.
	a.hosts["example.com"] = true
	if leaf, err = a.leaf("example.com"); err != nil {
		t.Fatal(err)
	}
	if parsed, err = x509.ParseCertificate(leaf.Certificate[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "example.com", Roots: roots}); err == nil {
		t.Error("a client accepts the authority for a host that is not mapped")
	}
	if block, rest := pem.Decode(a.bundle(nil)); block == nil || len(rest) > 0 || strings.Contains(string(a.bundle(nil)), "PRIVATE") {
		t.Error("the bundle is not the certificate alone")
	}
}

func TestAnAuthorityForNoHost(t *testing.T) {
	a, err := newAuthority(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.cert.PermittedDNSDomains) != 1 {
		t.Error("the authority has no constraint")
	}
}

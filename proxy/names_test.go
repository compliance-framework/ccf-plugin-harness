package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// The certificate of the endpoint has the names that its clients use, and no client takes it for another host.
func TestNamesOfTheEndpoint(t *testing.T) {
	a, err := newAuthority([]string{"api.example.com"}, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.cert)
	leaf, err := a.machine()
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, good := range map[string]bool{"proxy": true, "localhost": true, "127.0.0.1": true, "api.example.com": false, "emulator": false} {
		if _, err := c.Verify(x509.VerifyOptions{DNSName: name, Roots: roots}); (err == nil) != good {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAProxyWithAName(t *testing.T) {
	s := start(t, func(o *Options) { o.Names = []string{"proxy"} })
	conn, err := tls.Dial("tcp", s.Address(), &tls.Config{ServerName: "proxy", RootCAs: pool(s)})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// A name with a dot could be a vendor's host, for which the endpoint would then have a certificate.
func TestNamesThatAreNone(t *testing.T) {
	for _, name := range []string{"api.example.com", "", "a b", "-x", "PROXY", "127.0.0.1", "*"} {
		if err := checkNames([]string{"proxy", name}); err == nil || !strings.Contains(err.Error(), "without a dot") {
			t.Errorf("%q: %v", name, err)
		}
	}
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Start(t.Context(), Options{Folder: folder, Names: []string{"api.example.com"}}); err == nil || !strings.Contains(err.Error(), "without a dot") {
		t.Errorf("a proxy takes it: %v", err)
	}
	if err := checkNames([]string{"proxy", "ccf-proxy2"}); err != nil {
		t.Error(err)
	}
}

// Clients on a network without names use the address of the proxy. It can sign for its private ones, and for no other address.
func TestAProxyWithItsAddresses(t *testing.T) {
	var all []net.Addr
	for _, text := range []string{"127.0.0.1/8", "192.168.65.4/24", "203.0.113.7/24", "fd00::4/64", "2001:db8::4/64", "fe80::1/64"} {
		ip, network, err := net.ParseCIDR(text)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, &net.IPNet{IP: ip, Mask: network.Mask})
	}
	a, err := authorityOf(nil, nil, privateOf(all))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.cert)
	leaf, err := a.machine()
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, good := range map[string]bool{"127.0.0.1": true, "192.168.65.4": true, "[fd00::4]": true, "192.168.65.5": false, "203.0.113.7": false, "[2001:db8::4]": false, "[fe80::1]": false} {
		if _, err := c.Verify(x509.VerifyOptions{DNSName: name, Roots: roots}); (err == nil) != good {
			t.Errorf("%s: %v", name, err)
		}
	}
	own, err := privateAddresses()
	if err != nil {
		t.Fatal(err)
	}
	for on, want := range map[bool]int{true: len(loopback) + len(own), false: len(loopback)} {
		if s := start(t, func(o *Options) { o.OwnAddresses = on }); len(s.authority.ips) != want {
			t.Errorf("with %v the proxy signs for %v", on, s.authority.ips)
		}
	}
}

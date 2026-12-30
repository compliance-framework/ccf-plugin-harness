package proxy

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// CALifetime is how long an authority and what it signs are good.
const CALifetime = 24 * time.Hour

// Authority is a certificate authority for one run, or for all runs of a process. Its key is in memory only, and it can sign for the
// vendor's hosts, for this machine, and for no others.
type Authority struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	hosts map[string]bool
	names []string // of the endpoint
	ips   []net.IP // the same

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// newAuthority makes one that can sign for a vendor's hosts, and for this machine under localhost and other names.
func newAuthority(hosts []string, names ...string) (*Authority, error) {
	return authorityOf(hosts, names, nil)
}

// authorityOf makes one that can sign for some addresses of this machine too.
func authorityOf(hosts, names []string, addresses []net.IP) (*Authority, error) {
	ips := slices.Concat(loopback, addresses)
	names = append([]string{"localhost"}, names...)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := certificate("harness, for one run")
	template.IsCA, template.BasicConstraintsValid = true, true
	template.MaxPathLen, template.MaxPathLenZero = 0, true
	template.KeyUsage = x509.KeyUsageCertSign
	// Without a constraint for each kind of name it could sign for every host.
	template.PermittedDNSDomains, template.PermittedDNSDomainsCritical = slices.Concat(hosts, names), true
	for _, ip := range ips {
		template.PermittedIPRanges = append(template.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(8*len(ip), 8*len(ip))})
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	a := &Authority{key: key, names: names, ips: ips, hosts: map[string]bool{}, leaves: map[string]*tls.Certificate{}}
	for _, h := range hosts {
		a.hosts[h] = true
	}
	a.cert, err = x509.ParseCertificate(der)
	return a, err
}

// loopback are the addresses at which a client of the endpoint finds it.
var loopback = []net.IP{net.IPv4(127, 0, 0, 1).To4(), net.IPv6loopback}

// NewAuthority makes one for all the proxies of a process, and writes what their clients have to trust into a file: roots,
// which they trust anyway, and the authority. It signs for this machine only, so a proxy in the mode forward needs its own.
func NewAuthority(file string, roots []byte) (*Authority, error) {
	a, err := newAuthority(nil)
	if err != nil {
		return nil, err
	}
	return a, files.Write(filepath.Dir(file), filepath.Base(file), a.bundle(roots), 0o644)
}

// Trusted tells whether a client of this process that takes the system's roots takes the certificate of an endpoint.
func (a *Authority) Trusted() error {
	leaf, err := a.machine()
	if err != nil {
		return err
	}
	c, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		return err
	}
	_, err = c.Verify(x509.VerifyOptions{DNSName: "127.0.0.1"})
	return err
}

// oneWord is a name that no host of a vendor has.
var oneWord = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// checkNames refuses a name of the endpoint that could be a vendor's host.
func checkNames(names []string) error {
	for _, name := range names {
		if !oneWord.MatchString(name) {
			return fmt.Errorf("%q is no name for the endpoint: want one word without a dot, such as proxy", name)
		}
	}
	return nil
}

// privateAddresses are those of this machine that no host on the internet has.
func privateAddresses() ([]net.IP, error) {
	all, err := net.InterfaceAddrs()
	return privateOf(all), err
}

func privateOf(all []net.Addr) []net.IP {
	var out []net.IP
	for _, address := range all {
		if network, ok := address.(*net.IPNet); ok && network.IP.IsPrivate() {
			ip := network.IP
			if four := ip.To4(); four != nil {
				ip = four
			}
			out = append(out, ip)
		}
	}
	return out
}

func certificate(name string) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)) // the reader never fails
	start := time.Now().Add(-5 * time.Minute)                                // a client's clock can be a little behind
	return &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: start, NotAfter: start.Add(CALifetime)}
}

// leaf gives the certificate of one of the vendor's hosts.
func (a *Authority) leaf(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if leaf := a.leaves[host]; leaf != nil {
		return leaf, nil
	}
	if !a.hosts[host] {
		return nil, errors.New("the host is not in the host map")
	}
	return a.sign(host, []string{host}, nil)
}

// machine gives the certificate of the endpoint itself.
func (a *Authority) machine() (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	const name = "" // no vendor's host
	if leaf := a.leaves[name]; leaf != nil {
		return leaf, nil
	}
	return a.sign(name, a.names, a.ips)
}

// sign makes a certificate and keeps it under a name. The caller has the lock.
func (a *Authority) sign(name string, hosts []string, ips []net.IP) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := certificate(cmp.Or(name, "harness, the endpoint"))
	template.DNSNames, template.IPAddresses, template.NotAfter = hosts, ips, a.cert.NotAfter
	template.KeyUsage, template.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	a.leaves[name] = &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key}
	return a.leaves[name], nil
}

// bundle is what a client has to trust: the roots that it trusts anyway, and this authority.
func (a *Authority) bundle(roots []byte) []byte {
	var b bytes.Buffer
	b.Write(roots)
	if len(roots) > 0 && !bytes.HasSuffix(roots, []byte("\n")) {
		b.WriteByte('\n')
	}
	_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}) // a buffer takes everything
	return b.Bytes()
}

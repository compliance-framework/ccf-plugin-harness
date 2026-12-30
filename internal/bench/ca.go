package bench

import (
	"cmp"
	"errors"
	"fmt"
	"go/version"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/roots"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
)

// processCA is the authority for the endpoints of all benches. It lives as long as the process, because Go reads
// SSL_CERT_FILE once.
type processCA struct {
	mu        sync.Mutex
	authority *proxy.Authority
	refused   error // why the clients of this process do not trust it
}

var theCA processCA

// known gives the authority when somebody has made it.
func (c *processCA) known() *proxy.Authority {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authority
}

// make makes it once, and has the clients of this process trust it that take the system's roots.
func (c *processCA) make() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.authority != nil {
		return nil
	}
	name, err := caFile()
	if err != nil {
		return err
	}
	authority, err := proxy.NewAuthority(name, roots.Read(os.Getenv))
	if err != nil {
		return err
	}
	// Go on macOS and the programs that a test starts need both.
	godebug := "x509sslcertoverrideplatform=1"
	if before := os.Getenv("GODEBUG"); before != "" {
		godebug = before + "," + godebug
	}
	if err := errors.Join(os.Setenv("SSL_CERT_FILE", name), os.Setenv("GODEBUG", godebug)); err != nil {
		return err
	}
	c.authority = authority
	if err := authority.Trusted(); err != nil { // this has Go read the file, if it has not read another yet
		c.refused = errors.New(whyRefused(runtime.GOOS, runtime.Version()))
	}
	return nil
}

// caPrefix begins the name of the file with the certificate of a process.
const caPrefix = "ccf-harness-ca-"

// caFile gives a new file. It has to be there until the process ends, and nothing tells of that, so those that earlier
// processes left go when their certificates are no good any more.
func caFile() (string, error) {
	old, _ := filepath.Glob(filepath.Join(os.TempDir(), caPrefix+"*.pem")) // the pattern is a good one
	for _, name := range old {
		if info, err := os.Lstat(name); err == nil && time.Since(info.ModTime()) > proxy.CALifetime {
			_ = os.Remove(name) // another process can be at it too
		}
	}
	f, err := os.CreateTemp("", caPrefix+"*.pem")
	if err != nil {
		return "", err
	}
	return f.Name(), f.Close()
}

// whyRefused says why the clients of this process do not take the certificate of its emulators, and what helps.
func whyRefused(system, goVersion string) string {
	if system == "darwin" && version.IsValid(goVersion) && version.Compare(goVersion, "go1.27") < 0 {
		return fmt.Sprintf("on macOS a client that is built with %s does not read SSL_CERT_FILE, and refuses the certificate of the emulator's address: run the tests with Go 1.27 or later, or on Linux, or give the client insecure transport credentials", goVersion)
	}
	return "this process checked a certificate before the emulator started, and Go reads SSL_CERT_FILE once: " + errLate.Error()
}

// WhyRefused says why a client of this process refused the TLS of an emulator's address, and what helps.
func WhyRefused() string {
	theCA.mu.Lock()
	defer theCA.mu.Unlock()
	return cmp.Or(theCA.refused, errPins).Error()
}

var errPins = errors.New("a client did not take the certificate of the emulator's address. It has to take its roots from the system, which has them from SSL_CERT_FILE, and to pin nothing")

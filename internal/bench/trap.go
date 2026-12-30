package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/google"
)

// trap is where the clients of this process go that use neither an emulator's address nor its transport. It
// lives as long as the process, because Go reads the proxy variables once.
type trap struct {
	once    sync.Once
	err     error
	address string

	mu      sync.Mutex
	watched map[*Bench]bool
}

var theTrap = &trap{watched: map[*Bench]bool{}}

// Enclose sends the clients of this process that go by the environment, or by Go's default transport, into a
// trap. Whatever arrives there fails every bench that is enclosed: it is not known which one's client it was.
// It has to come before the first request of the process. When it is too late it says so, because nothing
// would hold such a client back.
func (b *Bench) Enclose() error {
	if err := setTrap(); err != nil {
		return err
	}
	if b.Folder.UsesProtobuf() {
		if err := forgetOtherEmulators(); err != nil {
			return err
		}
	}
	theTrap.mu.Lock()
	defer theTrap.mu.Unlock()
	theTrap.watched[b] = true
	return nil
}

// forgetOtherEmulators takes away what would send a client of this process to the emulator of somebody else.
func forgetOtherEmulators() error {
	var err error
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); google.LeadsElsewhere(name) {
			err = errors.Join(err, os.Unsetenv(name))
		}
	}
	return err
}

// SetTrap sets the trap without a bench, for a process that makes requests before its first one. It has the process trust
// the emulators' addresses too, which has to come before its first TLS connection.
func SetTrap() error { return errors.Join(setTrap(), theCA.make()) }

func setTrap() error {
	theTrap.once.Do(func() { theTrap.err = theTrap.set() })
	return theTrap.err
}

// mostTried is how many hosts Elsewhere names. The reports have all of them.
const mostTried = 5

// Elsewhere lists the hosts that came to the trap since Forget.
func (b *Bench) Elsewhere() []string {
	theTrap.mu.Lock()
	defer theTrap.mu.Unlock()
	return slices.Clone(b.tried)
}

// Forget begins the list of Elsewhere again.
func (b *Bench) Forget() {
	theTrap.mu.Lock()
	defer theTrap.mu.Unlock()
	b.tried = nil
}

func (p *trap) forget(b *Bench) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.watched, b)
}

func (p *trap) set() error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)} // it can repeat a part of a request
	go func() { _ = server.Serve(l) }()
	p.address = "http://" + l.Addr().String()
	// An exception for the vendor that somebody has in NO_PROXY goes too.
	values := map[string]string{"HTTPS_PROXY": p.address, "HTTP_PROXY": p.address, "ALL_PROXY": p.address, "NO_PROXY": "localhost,127.0.0.1,::1"}
	for name, value := range values {
		err = errors.Join(err, os.Setenv(name, value), os.Setenv(strings.ToLower(name), value))
	}
	for name, value := range google.Variables(l.Addr().String()) {
		err = errors.Join(err, os.Setenv(name, value))
	}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.Proxy = http.ProxyFromEnvironment
		t.CloseIdleConnections()
	}
	return errors.Join(err, p.holds())
}

// holds asks Go itself where a request to the outside would go.
func (p *trap) holds() error {
	for _, scheme := range []string{"https", "http"} {
		to, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: scheme, Host: "api.example.com"}})
		if err != nil || to == nil || to.String() != p.address {
			return fmt.Errorf("this process made a request before the emulator started, and Go reads HTTPS_PROXY once: a client that ignores the emulator's address would reach the vendor (%w)", errors.Join(errLate, err))
		}
	}
	return nil
}

var errLate = errors.New("start the emulator first, or call kittest.Trap in TestMain")

// ServeHTTP refuses a call and writes it down.
func (p *trap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for b := range p.watched {
		host := r.Host
		if google.AsksForMetadata(r) {
			host = google.MetadataHost + ":80"
		}
		b.escaped(b.Report.Escape(r.Method, host, time.Now(), false))
		if !slices.Contains(b.tried, host) && len(b.tried) < mostTried {
			b.tried = append(b.tried, host)
		}
	}
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "harness: this call did not go to the emulator's address"})
}

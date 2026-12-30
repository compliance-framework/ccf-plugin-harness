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
	"strings"
	"sync"
	"time"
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
	if err := SetTrap(); err != nil {
		return err
	}
	theTrap.mu.Lock()
	defer theTrap.mu.Unlock()
	theTrap.watched[b] = true
	return nil
}

// SetTrap sets the trap without a bench, for a process that makes requests before its first one.
func SetTrap() error {
	theTrap.once.Do(func() { theTrap.err = theTrap.set() })
	return theTrap.err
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
		b.escaped(b.Report.Escape(r.Method, r.Host, time.Now(), false))
	}
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "harness: this call did not go to the emulator's address"})
}

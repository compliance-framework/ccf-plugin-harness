package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// On a network without names the proxy has the emulator's address. The admin API answers nobody who calls it by one, and the
// proxy has to be able to ask it. What a client sends goes on under the address, and a client never comes to the admin API.
func TestAnEmulatorWithAnAddressOnly(t *testing.T) {
	s, err := kit.New(refemu.Contract, kit.WithCredsFile(filepath.Join(t.TempDir(), "creds.json")), kit.WithLog(func(string) {}))
	if err != nil {
		t.Fatal(err)
	}
	register, err := handlers.With(handlers.None)
	if err != nil {
		t.Fatal(err)
	}
	register(s)
	seen := map[string]string{}
	emulator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.Host
		s.HTTP().Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(emulator.Close)
	const address = "192.168.65.3:18090"
	p := start(t, func(o *Options) {
		o.Upstream, o.AllowPrivate = "http://"+address, true
		o.dial = func(ctx context.Context, network, to string) (net.Conn, error) {
			if to != address {
				t.Errorf("it dials %s", to)
			}
			return (&net.Dialer{}).DialContext(ctx, network, emulator.Listener.Addr().String())
		}
	})
	if _, err := p.Info(t.Context()); err != nil {
		t.Errorf("what it is: %v", err)
	}
	if err := p.Load(t.Context(), nil); err != nil {
		t.Errorf("a reset: %v", err)
	}
	if _, err := p.NeverHit(t.Context()); err != nil {
		t.Errorf("the faults: %v", err)
	}
	for path, want := range map[string]int{"/orgs/example-org": 0, "/_emu/state": http.StatusNotFound} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+p.Address()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if want != 0 && resp.StatusCode != want {
			t.Errorf("%s answers %d", path, resp.StatusCode)
		}
	}
	if seen["/orgs/example-org"] != address {
		t.Errorf("a client's request came to the host %q", seen["/orgs/example-org"])
	}
	if host, ok := seen["/_emu/state"]; ok {
		t.Errorf("a client came to the admin API, as %s", host)
	}
}

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// A Google client without credentials asks the metadata server for some, past the proxy variables. GCE_METADATA_HOST brings it
// here, and the report names the server that it wanted.
func TestAClientWithoutCredentialsIsAnEscape(t *testing.T) {
	for _, mode := range []string{ModeEndpoint, ModeForward} {
		s, _ := forwarding(t, mode)
		req, err := http.NewRequest(http.MethodGet, s.ForwardURL()+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Metadata-Flavor", "Google")
		resp, err := (&http.Transport{}).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if _ = resp.Body.Close(); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: got %d", mode, resp.StatusCode)
		}
		got := s.judge(t, "none").Reasons
		if last := got[len(got)-1]; !strings.HasPrefix(last, "run.escape: metadata.google.internal:80, once") || !strings.Contains(last, "a Google client that has no credentials") {
			t.Errorf("%s: got %q", mode, got)
		}
	}
}

// A client of gRPC tries an escaped call again until its deadline. Each host is named once, and at once.
func TestTheFirstEscapeIsToldAtOnce(t *testing.T) {
	s, ca := forwarding(t, ModeEndpoint)
	c := client(t, s, ca, false)
	for _, host := range []string{"api.github.com", "example.com", "api.github.com", "ghp_" + strings.Repeat("a", 36) + ".example.com"} {
		if _, _, err := get(t, c, "https://"+host+"/"); err == nil {
			t.Errorf("%s was answered", host)
		}
	}
	want := []string{"a call to api.github.com:443 missed", "a call to example.com:443 missed", "a call to [redacted]"}
	if !slices.EqualFunc(s.log, want, func(got, want string) bool { return strings.HasPrefix(strings.ToLower(got), want) }) || strings.Contains(strings.Join(s.log, " "), "ghp_") {
		t.Errorf("got %q", s.log)
	}
}

// A client that tries many hosts does not fill the terminal.
func TestNotEveryEscapeIsToldAtOnce(t *testing.T) {
	var said []string
	p := &Proxy{escaped: map[string]bool{}, options: Options{Log: func(line string) { said = append(said, line) }}}
	for i := range maxEscapes + 5 {
		p.firstEscape(fmt.Sprintf("host%d.example.com:443", i))
	}
	if len(said) != maxEscapes {
		t.Errorf("%d hosts are named", len(said))
	}
}

// All proxies of a process can have one authority, because Go reads its roots once.
func TestAnAuthorityOfAProcess(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ca.pem")
	a, err := NewAuthority(file, []byte("# roots"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	trusted := x509.NewCertPool()
	if err != nil || !strings.HasPrefix(string(data), "# roots\n-----BEGIN") || !trusted.AppendCertsFromPEM(data) {
		t.Fatalf("the file is %.60q, %v", data, err)
	}
	for range 2 {
		s := start(t, func(o *Options) { o.Authority = a })
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted}, DisableKeepAlives: true}, Timeout: long}
		if status, _, err := get(t, c, "https://"+s.Address()+"/orgs/a/members"); status != 200 {
			t.Errorf("got %d, %v", status, err)
		}
	}
	if a.Trusted() == nil {
		t.Error("this process trusts an authority that nobody told it of")
	}
	s := start(t)
	if _, err := Start(t.Context(), Options{Folder: s.folder, Report: s.options.Report, Upstream: s.stub.URL, Listen: "127.0.0.1:0", Forward: "127.0.0.1:0", Mode: ModeForward, Authority: a}); err == nil || !strings.Contains(err.Error(), "signs for no host") {
		t.Errorf("got %v", err)
	}
	if _, err := a.leaf(contract.TranscriptFile); err == nil {
		t.Error("it signs for another host")
	}
}

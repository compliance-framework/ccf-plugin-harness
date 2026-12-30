package offline

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMain(m *testing.M) { Main(m) }

func TestUnused(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		address := Unused(t)
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		if port := l.Addr().(*net.TCPAddr).Port; port < 20000 || port > 31999 || seen[address] {
			t.Errorf("got %s", address)
		}
		seen[address] = true
	}
}

// 192.0.2.1 is an address for documentation: no machine has it.
func TestNoRequestLeavesThisMachine(t *testing.T) {
	refused := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: it connects", what)
		}
	}
	for _, address := range []string{"https://vendor.invalid/a", "http://vendor.invalid/a", "https://192.0.2.1/a"} {
		resp, err := http.Get(address)
		if err == nil {
			_ = resp.Body.Close()
		}
		if refused(address, err); err != nil && !strings.Contains(err.Error(), "127.0.0.1:1") {
			t.Errorf("%s does not go to the dead port: %v", address, err)
		}
	}
	straight := http.DefaultTransport.(*http.Transport).Clone()
	straight.Proxy = nil
	for address, want := range map[string]string{"http://192.0.2.1/a": "not this machine", "http://vendor.invalid/a": "not this machine"} {
		req, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := straight.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if refused(address, err); err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s without a proxy: %v", address, err)
		}
	}
	// Whoever makes a dialer of its own finds no address for a name.
	_, err := net.Dial("tcp", "vendor.invalid:443")
	if refused("a dialer", err); err != nil && !strings.Contains(err.Error(), errNoNames.Error()) {
		t.Errorf("a dialer asks a name server: %v", err)
	}
	if out, err := exec.CommandContext(t.Context(), "sh", "-c", "echo $https_proxy $HTTP_PROXY").Output(); err != nil || string(out) != Nowhere+" "+Nowhere+"\n" {
		t.Errorf("a command has %s, %v", out, err)
	}
	if _, err := Dial(t.Context(), "tcp", "nothing"); err == nil {
		t.Error("an address without a port is dialled")
	}
}

func TestThisMachineIsThere(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	for _, address := range []string{s.URL, strings.Replace(s.URL, "127.0.0.1", "localhost", 1)} {
		resp, err := http.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
}

// calls are what a request or a connection is made with, or a command that can make one.
var calls = strings.Fields(`http.Get http.Post http.PostForm http.Head http.DefaultClient http.DefaultTransport http.Client http.Transport
	httptest.NewServer httptest.NewTLSServer httptest.NewUnstartedServer net.Dial net.DialTimeout net.Dialer exec.Command exec.CommandContext
	specs.Downloader`)

// Every package that can make a request keeps its tests offline, so that nobody has to think of it.
func TestEveryPackageThatCallsIsOffline(t *testing.T) {
	calling, tested, offline := map[string]string{}, map[string]bool{}, map[string]bool{}
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir := filepath.Dir(path)
		tested[dir] = tested[dir] || strings.HasSuffix(path, "_test.go")
		ours := "offline"
		for _, i := range file.Imports {
			if i.Name != nil && strings.HasSuffix(i.Path.Value, `/internal/offline"`) {
				ours = i.Name.Name
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if of, ok := s.X.(*ast.Ident); ok {
					name := of.Name + "." + s.Sel.Name
					if slices.Contains(calls, name) {
						calling[dir] = path + " has " + name
					}
					offline[dir] = offline[dir] || name == ours+".Main" || name == ours+".Set"
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for dir, why := range calling {
		if tested[dir] && !offline[dir] && dir != filepath.FromSlash("../../internal/offline") {
			t.Errorf("%s, and no test of the package calls offline.Main", why)
		}
	}
	if len(calling) < 2 {
		t.Errorf("only %d packages make requests: this test looks in the wrong place", len(calling))
	}
}

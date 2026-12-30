package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/protobuf"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

const (
	listCrates  = "depot.v1.Depot/ListCrates"
	depotVendor = "depot.example.com:443"
)

// readCrates is a plugin with a client of gRPC. It takes its roots, its proxy and its address from the environment, and
// nothing else. It prints the names of all pages, or with how first those of the first one.
func readCrates(address, how string) error {
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		return err
	}
	spec, err := protospec.Open(folder.Specs["depot"].SubsetData)
	if err != nil {
		return err
	}
	creds := credentials.NewTLS(nil)
	if how == "insecure" || how == "first" {
		creds = insecure.NewCredentials()
	}
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if token := os.Getenv("EMU_TOKEN"); token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	for next, first := "", true; first || next != "" && how != "first"; first = false {
		in, out := dynamicpb.NewMessage(spec.Method(listCrates).Input()), dynamicpb.NewMessage(spec.Method(listCrates).Output())
		if err := protojson.Unmarshal(fmt.Appendf(nil, `{"parent": "depots/north", "pageSize": 2, "pageToken": %q}`, next), in); err != nil {
			return err
		}
		if err := conn.Invoke(ctx, "/"+listCrates, in, out, grpc.WaitForReady(how == "patient")); err != nil {
			return err
		}
		var page struct {
			Crates        []struct{ Name string }
			NextPageToken string
		}
		data, err := protojson.Marshal(out)
		if err := errors.Join(err, json.Unmarshal(data, &page)); err != nil {
			return err
		}
		for _, c := range page.Crates {
			fmt.Print(c.Name, " ")
		}
		next = page.NextPageToken
	}
	return nil
}

// depotFolder is the reference contract with the auth of a stub, which has fixed tokens and nothing else, or wants none.
func depotFolder(t *testing.T, auth ...string) (dir string, folder *contract.Folder) {
	t.Helper()
	dir = t.TempDir()
	if err := os.CopyFS(dir, refgrpc.Contract); err != nil {
		t.Fatal(err)
	}
	data, err := refgrpc.Contract.ReadFile(contract.ScopeFile)
	if err != nil {
		t.Fatal(err)
	}
	var scope map[string]any
	if err := json.Unmarshal(data, &scope); err != nil {
		t.Fatal(err)
	}
	scope["auth"] = append([]string{}, auth...)
	if data, err = json.Marshal(scope); err != nil {
		t.Fatal(err)
	}
	config := "apiVersion: harness.ccf.dev/v1alpha1\nkind: HarnessConfig\nroutes: [{ spec: depot, hosts: [depot.example.com] }]\nrequiredResponseHeaders: []\nundeclaredParams: []\nresources: []\n"
	for name, text := range map[string][]byte{contract.ScopeFile: data, contract.ConfigFile: []byte(config)} {
		if err := os.WriteFile(filepath.Join(dir, name), text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if folder, err = contract.Open(os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	return dir, folder
}

// depotStub is an emulator that has two pages of crates.
func depotStub(t *testing.T, folder *contract.Folder) string {
	t.Helper()
	c, err := protobuf.New(folder, "depot")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == contract.InfoPath {
			_, _ = fmt.Fprintf(w, `{"contract": 1, "scopeSha256": %q, "lockSha256": %q}`, folder.ScopeSHA256, folder.LockSHA256)
			return
		}
		body, _ := io.ReadAll(r.Body)
		req := &codec.Request{Method: r.Method, Path: r.URL.EscapedPath(), Header: r.Header, Body: body}
		view, _ := c.View(listCrates, req, nil)
		crate := func(id string) any { return map[string]any{"name": "depots/north/crates/" + id} }
		page := map[string]any{"crates": []any{crate("a"), crate("b")}, "nextPageToken": "p2"}
		if strings.Contains(string(view.Body), `"pageToken":"p2"`) {
			page = map[string]any{"crates": []any{crate("c")}}
		}
		resp, err := c.Seal(listCrates, req, 200, []any{page}, nil)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.Header().Set("Trailer", "Grpc-Status")
		_, _ = w.Write(resp.Body)
		w.Header().Set("Grpc-Status", resp.Trailer.Get("Grpc-Status"))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func depotRun(t *testing.T, flags []string, command ...string) result {
	t.Helper()
	dir, folder := depotFolder(t, "bearer")
	return depotRunIn(t, dir, folder, flags, command...)
}

func depotRunIn(t *testing.T, dir string, folder *contract.Folder, flags []string, command ...string) result {
	t.Helper()
	_, creds := stubEmulator(t)
	r := result{out: filepath.Join(t.TempDir(), "out")}
	args := append([]string{"run", "--contract", dir, "--upstream", depotStub(t, folder), "--creds", creds, "--out", r.out}, flags...)
	var stdout, stderr output
	err := run(append(append(args, "--"), command...), env{environ: append(os.Environ(), "DEPOT_EMULATOR_HOST=127.0.0.1:1", "GCE_METADATA_HOST=old"), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, patience: 300 * time.Millisecond})
	if err != nil {
		_, _ = fmt.Fprint(&stderr, err)
	}
	r.code, r.stdout, r.stderr = exitCode(err), stdout.String(), stderr.String()
	return r
}

func TestRunWithAClientOfGRPC(t *testing.T) {
	const all = "depots/north/crates/a depots/north/crates/b depots/north/crates/c "
	for name, tc := range map[string]struct {
		flags     []string
		command   []string
		needsTLS  bool
		code      int
		stdout    string
		stderr    []string
		exchanges string
	}{
		"endpoint":             {nil, client(t, "crates", "$EMU_GRPC_ENDPOINT", ""), true, 0, all, nil, "2 exchanges, and 0"},
		"endpoint without TLS": {nil, client(t, "crates", "$EMU_GRPC_ENDPOINT", "insecure"), false, 0, all, nil, "2 exchanges, and 0"},
		"forward":              {[]string{"--mode", "forward"}, client(t, "crates", depotVendor, ""), true, 0, all, nil, "2 exchanges, and 0"},
		"the vendor's address": {nil, client(t, "crates", depotVendor, "patient"), false, 1, "", []string{"harness: a call to " + depotVendor + " missed the endpoint, and is refused\n", "run.escape: " + depotVendor}, "0 exchanges"},
		"one that does not trust the run": {nil, append([]string{"sh", "-c", `unset SSL_CERT_FILE GODEBUG; "$0" "$@"`}, client(t, "crates", "$EMU_GRPC_ENDPOINT", "")...), false, 3, "",
			[]string{"not judged: tls-failed", "only when it is built with Go 1.27 or later", "with insecure transport credentials"}, "exchanges, and 0"},
		"one without credentials": {nil, client(t, "metadata", ""), false, 1, "403",
			[]string{"run.escape: metadata.google.internal:80, once", "a Google client that has no credentials"}, "0 exchanges"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.needsTLS {
				needsRoots(t)
			}
			got := depotRun(t, tc.flags, tc.command...)
			if got.code != tc.code || got.stdout != tc.stdout || !strings.Contains(got.stderr, tc.exchanges) {
				t.Errorf("exit code %d with %q and %s", got.code, got.stdout, got.stderr)
			}
			for _, want := range tc.stderr {
				if !strings.Contains(got.stderr, want) {
					t.Errorf("stderr is %s, want %q in it", got.stderr, want)
				}
			}
			if strings.Count(got.stderr, "missed the endpoint, and is refused") > 1 {
				t.Errorf("a host is named more than once: %s", got.stderr)
			}
		})
	}
}

// A server that wants no credential: the client gets none, and sends none.
func TestRunWithoutSignIn(t *testing.T) {
	dir, folder := depotFolder(t)
	got := depotRunIn(t, dir, folder, nil, client(t, "crates", "$EMU_GRPC_ENDPOINT", "insecure")...)
	if got.code != 0 || got.stdout != "depots/north/crates/a depots/north/crates/b depots/north/crates/c " {
		t.Errorf("exit code %d with %q and %s", got.code, got.stdout, got.stderr)
	}
	for _, line := range strings.Split(depotRunIn(t, dir, folder, nil, client(t, "env")...).stdout, "\n") {
		if name, _, _ := strings.Cut(line, "="); slices.Contains([]string{"EMU_TOKEN", "EMU_APP_ID", "EMU_APP_KEY_FILE"}, name) {
			t.Errorf("the client gets %s", name)
		}
	}
}

func TestVariablesForGoogle(t *testing.T) {
	got := depotRun(t, nil, client(t, "env")...)
	lines := strings.Split(got.stdout, "\n")
	value := func(name string) string {
		i := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, name+"=") })
		if i < 0 {
			return ""
		}
		return strings.TrimPrefix(lines[i], name+"=")
	}
	for name, want := range map[string]string{
		"EMU_GRPC_ENDPOINT": strings.Trim(strings.TrimPrefix(value("EMU_URL"), "http://"), "/"), "GCE_METADATA_HOST": strings.TrimPrefix(value("HTTPS_PROXY"), "http://"),
		"GOOGLE_API_USE_CLIENT_CERTIFICATE": "false", "GOOGLE_API_USE_MTLS_ENDPOINT": "never", "GOOGLE_CLOUD_DISABLE_DIRECT_PATH": "true", "DEPOT_EMULATOR_HOST": "",
	} {
		if value(name) != want {
			t.Errorf("%s is %q, want %q", name, value(name), want)
		}
	}
}

// A plugin has one variable for the key of Google, whichever way it speaks.
func TestRunWithAKeyOfGoogle(t *testing.T) {
	dir, _ := depotFolder(t, "bearer")
	for name, change := range map[string][2]string{contract.ScopeFile: {`"bearer"`, `"api-key"`}, contract.ConfigFile: {"resources: []", "resources: [{ name: crate, schema: depot.v1.Crate, key: [name] }]"}} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Replace(string(data), change[0], change[1], 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "scenarios", "baseline.yaml"), []byte("{ apiVersion: harness.ccf.dev/v1alpha1, kind: Scenario, metadata: { name: baseline, description: x }, clock: \"2026-01-15T12:00:00Z\", state: { crate: [] } }"), 0o600); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle(listCrates, func(*kit.Request) (*kit.Response, error) { return kit.JSON(200, kit.Object{}), nil })
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	var said output
	err = run([]string{"run", "--out", filepath.Join(t.TempDir(), "out"), "--contract", dir, "--upstream", server.URL, "--creds", creds, "--", "sh", "-c",
		`test -n "$EMU_API_KEY" && test "$EMU_API_KEY" = "$EMU_KEY_KEY" && test "$EMU_API_KEY" = "$EMU_KEY_X_GOOG_API_KEY" && curl -fsS -o /dev/null "${EMU_URL%/}/v1/depots/north/crates?key=$EMU_API_KEY"`},
		env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &said, stderr: &said})
	if err != nil {
		t.Errorf("%v with %s", err, said.String())
	}
}

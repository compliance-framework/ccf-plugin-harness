package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// getWithClientCredentials is a client that gets a token and calls the API once with it. What stands after a space in the
// address of the API goes into a header.
func getWithClientCredentials(token, api, secret string) int {
	if address, again := strings.CutSuffix(token, " twice"); again { // a client that keeps no token
		return max(getWithClientCredentials(address, api, secret), getWithClientCredentials(address, api, secret))
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {os.Getenv("EMU_CLIENT_ID")}, "client_secret": {secret}}
	resp, err := http.PostForm(token, form)
	if err != nil {
		fmt.Println(err)
		return 7
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct {
		Token string `json:"access_token"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil || resp.StatusCode != http.StatusOK {
		fmt.Println(resp.StatusCode, answer.Error)
		return 7
	}
	api, header, more := strings.Cut(api, " ")
	req, err := http.NewRequest(http.MethodGet, api, nil)
	if err != nil {
		return 9
	}
	if more {
		req.Header.Set("X-Client-Secret", header)
	}
	req.Header.Set("Authorization", "Bearer "+answer.Token)
	got, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Println(err)
		return 7
	}
	_ = got.Body.Close()
	fmt.Print(got.StatusCode)
	return 0
}

// The vendor's token address and its API are on two hosts, and the specification has neither. The API's addresses begin
// with something that it does not say either.
func TestRunWithClientCredentials(t *testing.T) {
	dir := madeup.Folder(t, madeup.Vendor{Auth: []string{contract.AuthOAuth2}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: /, basePath: /ex/1234 }]\nerrorEnvelopes: { rest: { none: true } }\noauth2: { tokenUrl: \"https://auth.vendor.invalid/oauth/token\" }\n"})
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil })
	emulator := httptest.NewServer(s.Handler())
	t.Cleanup(emulator.Close)
	const token, api = "https://auth.vendor.invalid/oauth/token", "https://api.vendor.invalid/ex/1234/things"
	for name, tc := range map[string]struct {
		mode, token, api, secret string
		code                     int
		want                     string
	}{
		"endpoint":                                        {"endpoint", "$EMU_TOKEN_URL", "${EMU_URL}ex/1234/things", "$EMU_CLIENT_SECRET", 0, "200"},
		"addresses that are fixed":                        {"forward", token, api, "$EMU_CLIENT_SECRET", 0, "200"},
		"a base path that is forgotten":                   {"endpoint", "$EMU_TOKEN_URL", "${EMU_URL}things", "$EMU_CLIENT_SECRET", 1, "unknown-operation: GET /things, once: this is listThings without /ex/1234, which basePath in harness.yaml puts before its path"},
		"the same in forward mode, once":                  {"forward", token, "https://api.vendor.invalid/things", "$EMU_CLIENT_SECRET", 1, "once: this is listThings without /ex/1234, which basePath"},
		"the base path twice":                             {"endpoint", "$EMU_TOKEN_URL", "${EMU_URL}ex/1234/ex/1234/things", "$EMU_CLIENT_SECRET", 1, "once: this is listThings with /ex/1234 twice, which basePath"},
		"a path that nobody has":                          {"endpoint", "$EMU_TOKEN_URL", "${EMU_URL}other", "$EMU_CLIENT_SECRET", 1, "GET /other, once\n"},
		"a token address that harness.yaml does not have": {"forward", "https://login.vendor.invalid/token", api, "$EMU_CLIENT_SECRET", 1, "run.escape: login.vendor.invalid:443, once: the call did not come in through the configured endpoint; no route in harness.yaml has this host. When the vendor gives out its tokens there, oauth2.tokenUrl has to say so: tokens come from auth.vendor.invalid now"},
		"another host after the token":                    {"forward", token, "https://other.vendor.invalid/things", "$EMU_CLIENT_SECRET", 1, "run.escape: other.vendor.invalid:443, once: the call did not come in through the configured endpoint\n"},
		"a token for every call":                          {"endpoint", "$EMU_TOKEN_URL twice", "${EMU_URL}ex/1234/things", "$EMU_CLIENT_SECRET", 0, "note: oauth2/token: 2 tokens for 2 calls, and each was good for 3600 s. A client can keep a token until it expires"},
		"a token address that is forgotten":               {"endpoint", token, "${EMU_URL}ex/1234/things", "$EMU_CLIENT_SECRET", 1, "run.escape: auth.vendor.invalid:443, once"},
		"a secret that is not the client's":               {"endpoint", "$EMU_TOKEN_URL", "${EMU_URL}ex/1234/things", "$EMU_CLIENT_ID", 1, "token: the last call of oauth2/token was refused (status 401, record 1)"},
		"a secret from elsewhere":                         {"forward", token, api, "Secret-From-Elsewhere-0123456789", 1, "401 invalid_client|req.foreign-credential at /client_secret"},
		"the secret for the API":                          {"endpoint", "$EMU_TOKEN_URL", "${EMU_URL}ex/1234/things $EMU_CLIENT_SECRET", "$EMU_CLIENT_SECRET", 1, "listThings: req.auth-shape at header/x-client-secret"},
		"the same in forward mode":                        {"forward", token, api + " $EMU_CLIENT_SECRET", "$EMU_CLIENT_SECRET", 1, "listThings: req.auth-shape at header/x-client-secret"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.mode == "forward" {
				needsRoots(t)
			}
			out := filepath.Join(t.TempDir(), "out")
			var stdout, stderr output
			err := run(append([]string{"run", "--contract", dir, "--upstream", emulator.URL, "--creds", creds, "--out", out, "--mode", tc.mode, "--"}, client(t, "client-credentials", tc.token, tc.api, tc.secret)...),
				env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, patience: 300 * time.Millisecond})
			for want := range strings.SplitSeq(tc.want, "|") {
				if code := exitCode(err); code != tc.code || !strings.Contains(stdout.String()+stderr.String(), want) {
					t.Errorf("exit code %d with %q and %q, want %q", code, stdout.String(), stderr.String(), want)
				}
			}
			records, err := report.Records(out)
			if err != nil || tc.code == 0 && (len(records) != 2 && !strings.HasSuffix(tc.token, " twice") || records[0].Op != contract.TokenOperation || records[0].Request.Host != "auth.vendor.invalid") {
				t.Errorf("got %d records, %v", len(records), err)
			}
		})
	}
	got := harnessRunIn(t, dir, emulator.URL, creds, client(t, "env")...)
	if strings.Contains(got, "\nEMU_TOKEN=") || !strings.Contains(got, "\nEMU_CLIENT_ID=emu_") || !strings.Contains(got, "\nEMU_CLIENT_SECRET=emu_") || !strings.Contains(got, "/oauth/token\n") {
		t.Error("the environment has a fixed token, which the vendor does not take, or lacks what a client needs")
	}
}

func harnessRunIn(t *testing.T, dir, upstream, creds string, command ...string) string {
	t.Helper()
	var stdout, stderr output
	err := run(append([]string{"run", "--contract", dir, "--upstream", upstream, "--creds", creds, "--out", filepath.Join(t.TempDir(), "out"), "--"}, command...),
		env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, patience: 300 * time.Millisecond})
	if err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	return stdout.String()
}

// What the check of a plan and harness init emulator say of client credentials, and of the flows that are none.
func TestAPlanWithClientCredentials(t *testing.T) {
	const kind, keys = "kind: bearer, configKeys: [token]", "kind: oauth2-client-credentials, configKeys: [client_id, client_secret]"
	secured := func(flows string) string {
		return strings.Replace(strings.Replace(smallSpec, "components:", "components:\n  securitySchemes: { o: { type: oauth2, flows: { "+flows+" } } }", 1), "paths:", "security: [{ o: [] }]\npaths:", 1)
	}
	loginGives := func(body, answer string) string {
		return strings.Replace(smallSpec, "paths: { ", "paths: { /login: { post: { operationId: login, requestBody: { content: { application/x-www-form-urlencoded: { schema: "+body+" } } }, responses: { \"200\": { description: ok"+answer+" } } } }, ", 1)
	}
	login := func(body string) string {
		return loginGives(body, ", content: { application/json: { schema: { type: object, properties: { access_token: { type: string } } } } }")
	}
	const operation = "operations: ["
	named := []string{kind, keys + ", exchange: login", operation, operation + "{ id: login, spec: rest, use: auth, docs: \"https://vendor.invalid/docs\", pagination: none, errors: [] }, "}
	for name, tc := range map[string]struct {
		spec   string
		plan   []string
		code   int
		want   string // in the output
		config string // in harness.yaml
	}{
		"nobody says the address":                     {smallSpec, []string{kind, keys}, 0, "nothing says where the vendor gives out its tokens", `tokenUrl: "` + contract.TokenURLToWrite + `"`},
		"the specification has it":                    {secured(`clientCredentials: { tokenUrl: "https://auth.vendor.invalid/token", scopes: {} }`), []string{kind, keys}, 0, "", "The specification has the address."},
		"it has another flow":                         {secured(`authorizationCode: { authorizationUrl: "https://a.invalid/a", tokenUrl: "https://auth.vendor.invalid/token", scopes: {} }`), []string{kind, keys}, 0, "it has authorizationCode, which the harness does not have. Check that the vendor's documentation has client credentials", `tokenUrl: "https://auth.vendor.invalid/token"`},
		"another flow, as a proposal":                 {secured(`password: { tokenUrl: "https://auth.vendor.invalid/token", scopes: {} }, implicit: { authorizationUrl: "https://a.invalid/a", scopes: {} }`), []string{kind, keys}, 0, "for the flow password only, and a vendor mostly has one for all: harness.yaml proposes https://auth.vendor.invalid/token", "it for the flow password. Check it"},
		"two other flows":                             {secured(`password: { tokenUrl: "https://a.vendor.invalid/token", scopes: {} }, authorizationCode: { authorizationUrl: "https://a.invalid/a", tokenUrl: "https://b.vendor.invalid/token", scopes: {} }`), []string{kind, keys}, 0, "Until somebody writes it, nothing runs", contract.TokenURLToWrite},
		"another flow with an address that cannot be": {secured(`password: { tokenUrl: "http://a.vendor.invalid/token?x=1", scopes: {} }`), []string{kind, keys}, 0, "Until somebody writes it, nothing runs", contract.TokenURLToWrite},
		"an operation has it":                         {login("{ type: object }"), named, 0, "", "The specification has the address."},
		"an operation of another flow":                {login("{ type: object, required: [refresh_token] }"), named, 1, "login gives no token for client credentials: it requires refresh_token. The harness has no other flow", ""},
		"an answer without a body":                    {loginGives("{ type: object }", ""), named, 1, "login gives no token for client credentials: its answer has no access_token", ""},
		"a token by another name":                     {loginGives("{ type: object }", ", content: { application/json: { schema: { type: object, properties: { accessToken: { type: string } } } } }"), named, 1, "leave exchange out of the plan's auth, and name the address as oauth2.tokenUrl in harness.yaml", ""},
		"an answer that nobody describes":             {loginGives("{ type: object }", ", content: { application/json: {} }"), named, 0, "", "The specification has the address."},
		"a setting of another flow":                   {smallSpec, []string{kind, "kind: oauth2-client-credentials, configKeys: [client_id, refresh_token]"}, 1, "refresh_token is a setting of refresh tokens, which the harness does not have", ""},
		"a kind for another flow":                     {smallSpec, []string{kind, "kind: oauth2-authorization-code, configKeys: [client_id]"}, 2, "oauth2-client-credentials", ""},
	} {
		plan, online := smallPlan(t, tc.spec, tc.plan...)
		stderr := new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
		err := run([]string{"scope", "check", "--manifest", plan}, e)
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
		if said := stderr.String(); exitCode(err) != tc.code || !strings.Contains(said, tc.want) || tc.want == "" && strings.Contains(said, "tokenUrl") {
			t.Errorf("%s: exit code %d with %s", name, exitCode(err), said)
		}
		root := t.TempDir()
		built := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e)
		if (built == nil) != (tc.code == 0) {
			t.Errorf("%s: the check gives %d, and init %v", name, tc.code, built)
			continue
		}
		if built != nil {
			continue
		}
		files := contents(t, root)
		if !strings.Contains(files["emulator/harness.yaml"], tc.config) || !strings.Contains(files["emulator/conformance/suite_test.go"], "ClientID and ClientSecret") {
			t.Errorf("%s: %s", name, files["emulator/harness.yaml"])
		}
		// What has still to be written keeps everything from running.
		still := strings.Contains(files["emulator/harness.yaml"], contract.TokenURLToWrite)
		dir := filepath.Join(root, "emulator")
		for _, args := range [][]string{{"scope", "check", "--dir", dir}, {"run", "--contract", dir, "--upstream", "http://127.0.0.1:1", "--creds", "none", "--out", filepath.Join(t.TempDir(), "out"), "--", "true"}} {
			var out output
			err := run(args, env{ctx: t.Context(), environ: offline(), stdin: strings.NewReader(""), stdout: &out, stderr: &out, patience: time.Millisecond})
			if refused := err != nil && strings.Contains(err.Error(), "oauth2.tokenUrl is still what harness init emulator wrote"); refused != still {
				t.Errorf("%s: %s: %v", name, args[0], err)
			}
		}
		if handlers := files["emulator/handlers/handlers.go"]; strings.Contains(tc.spec, "/login") != strings.Contains(handlers, "The kit answers login itself") {
			t.Errorf("%s: %s", name, handlers)
		}
	}
}

// A folder whose operation gives tokens for something else is refused too, by its own files.
func TestAFolderWithAnotherGrant(t *testing.T) {
	v := thing(contract.AuthOAuth2)
	v.Spec = strings.Replace(v.Spec, `paths: { `, `paths: { /login: { post: { operationId: login, requestBody: { content: { application/json: { schema: { type: object, required: [code] } } } }, responses: { "200": { description: ok } } } }, `, 1)
	v.Operations = append(v.Operations, contract.ScopeOperation{ID: "login", Use: contract.UseAuth})
	v.Exchange = map[string]string{contract.AuthOAuth2: "login"}
	var out output
	if err := run([]string{"scope", "check", "--dir", madeup.Folder(t, v)}, env{stdout: &out, stderr: &out}); exitCode(err) != 1 || !strings.Contains(err.Error(), "login gives no token for client credentials: it requires code") {
		t.Errorf("exit code %d, %v", exitCode(err), err)
	}
}

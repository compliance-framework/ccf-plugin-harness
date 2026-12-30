package scaffold

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/auth"
)

func TestMakefile(t *testing.T) {
	run := ".PHONY: emulator-run\nemulator-run: ## Start the emulator\n\tgo -C emulator run ./cmd\n"
	conformance := ".PHONY: emulator-conformance\nemulator-conformance: ## Check the emulator against the vendor's specifications\n\tgo -C emulator tool harness conformance run --dir .\n"
	for name, tc := range map[string]struct{ have, want string }{
		"none":              {"", run + "\n" + conformance},
		"others":            {"all:\n\techo  a \t\n", "all:\n\techo  a \t\n\n" + run + "\n" + conformance},
		"no newline":        {"all:", "all:\n\n" + run + "\n" + conformance},
		"one is there":      {"emulator-run:\n\tmine\n", "emulator-run:\n\tmine\n\n" + conformance},
		"both are there":    {"x: y\na emulator-run b: c\nemulator-conformance : \n", "x: y\na emulator-run b: c\nemulator-conformance : \n"},
		"other words":       {"emulator-run-all:\n# emulator-run:\nemulator-run := 1\n\techo emulator-run: x\n.PHONY: emulator-run\n", "emulator-run-all:\n# emulator-run:\nemulator-run := 1\n\techo emulator-run: x\n.PHONY: emulator-run\n\n" + run + "\n" + conformance},
		"Windows' newlines": {"all:\r\n\techo\r\n", "all:\r\n\techo\r\n\n" + run + "\n" + conformance},
	} {
		if got := string(Makefile([]byte(tc.have))); got != tc.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, tc.want)
		}
		if again := Makefile([]byte(tc.want)); string(again) != tc.want {
			t.Errorf("%s: a second time changes it:\n%s", name, again)
		}
	}
}

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	e := Emulator{Plugin: "plugin-x", Module: "example.com/x/emulator", Harness: Harness{Version: "v1.2.3"}, SDK: "example.com/sdk",
		Scope: &contract.Scope{Faults: []string{"server-error"}, Requests: contract.ScopeRequests{TokenExchange: map[string]string{contract.AuthGitHubApp: "tokens/create"}}, Operations: []contract.ScopeOperation{
			{ID: "a/get", Spec: "rest", Use: contract.UseRead, Docs: "https://example.com/a"}, {ID: "tokens/create", Spec: "rest", Use: contract.UseAuth, Docs: "https://example.com/t"},
		}},
		Routes: []Route{{Spec: "rest", Host: "api.example.com", Prefix: "/"}}, Envelopes: []Envelope{{"rest", "#/components/schemas/error", map[string]any{"message": "{{.Message}}"}}}}
	if err := e.Write(dir); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	config, err := contract.ParseConfig("harness.yaml", []byte(read("harness.yaml")))
	if err != nil || config.Routes[0].Hosts[0] != "api.example.com" || config.RateLimit != nil || config.ErrorEnvelope.Template.(map[string]any)["message"] != "{{.Message}}" {
		t.Errorf("harness.yaml: %+v, %v", config, err)
	}
	if _, err := contract.ParseScenario("scenarios/baseline.yaml", []byte(read("scenarios/baseline.yaml"))); err != nil {
		t.Error(err)
	}
	if _, err := contract.ParseCases("conformance/cases.yaml", []byte(read("conformance/cases.yaml"))); err != nil {
		t.Error(err)
	}
	for name, want := range map[string]string{
		"go.mod": "ccf-plugin-harness v1.2.3", "handlers/handlers.go": "a/get", "conformance/suite_test.go": `"a/get": func`, "cmd/main.go": `emulator "example.com/x/emulator"`, ".dockerignore": "\ncreds.json\napp-key.pem\nservice-account.json\nclient-key.pem\n", ".gitignore": "\n/creds.json\n/app-key.pem\n/service-account.json\n/client-key.pem\n",
	} {
		if !strings.Contains(read(name), want) {
			t.Errorf("%s does not have %q:\n%s", name, want, read(name))
		}
	}
	if handlers := read("handlers/handlers.go"); strings.Contains(handlers, "//\ttokens/create") || !strings.Contains(handlers, "The kit answers tokens/create itself") {
		t.Errorf("the token exchange is to be written:\n%s", handlers)
	}
	if strings.Contains(read("go.mod"), "replace") || strings.Contains(read("conformance/suite_test.go"), `"tokens/create": func`) {
		t.Error("there is a replace, or a binding for the exchange")
	}
}

// No file that an emulator writes its credentials to gets into a commit or an image, whatever the vendor's API is.
func TestNoCredentialsInACommitOrAnImage(t *testing.T) {
	written := map[string]bool{}
	for _, form := range []string{"", contract.GoogleServiceAccount} {
		i, err := auth.NewIssuer(contract.SignIn{Kinds: []string{contract.AuthGitHubApp, contract.AuthJWTBearer}, JWT: &contract.JWTCall{JWTBearer: contract.JWTBearer{Uses: []string{contract.JWTAsToken}, CredentialsFile: form}, Hosts: []string{"api.example.com"}}})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := i.Write(filepath.Join(dir, "creds.json")); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			written[entry.Name()] = true
		}
	}
	if len(written) != 4 {
		t.Errorf("an emulator writes %v", written)
	}
	for name, route := range map[string]Route{"REST": {Spec: "a", Host: "a.example.com", Prefix: "/"}, "GraphQL": {Spec: "a", Host: "a.example.com", Path: "/graphql"}, "gRPC": {Spec: "a", Host: "a.example.com", OwnPaths: true}} {
		dir := t.TempDir()
		if err := (Emulator{Plugin: "plugin-x", Module: "example.com/x", Scope: &contract.Scope{}, Routes: []Route{route}}).Write(dir); err != nil {
			t.Fatal(err)
		}
		for file, before := range map[string]string{".gitignore": "/", ".dockerignore": ""} {
			data, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil {
				t.Fatal(err)
			}
			for one := range written {
				if !slices.Contains(strings.Split(string(data), "\n"), before+one) {
					t.Errorf("%s: %s does not name %s", name, file, one)
				}
			}
		}
	}
}

// The image has the contract files, and nothing in its build gets a specification.
func TestTheDockerfile(t *testing.T) {
	data, err := templates.ReadFile("emulator/Dockerfile.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		if !strings.HasPrefix(line, "#") && (strings.Contains(line, "spec fetch") || strings.Contains(line, "curl") || strings.Contains(line, "ADD ") || strings.Contains(line, "tool harness")) {
			t.Errorf("a step downloads something: %s", line)
		}
		if strings.HasPrefix(line, "FROM") && !strings.Contains(line, "@sha256:") {
			t.Errorf("an image is not pinned: %s", line)
		}
	}
	for _, want := range []string{"cp -R scope.json spec.lock harness.yaml spec scenarios /out/contract/", "COPY --from=build /out/contract /contract", "&& /out/emulator --check", ":nonroot@", `"--listen", "0.0.0.0:18090"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("it does not have %q", want)
		}
	}
}

// A GraphQL specification has one path, and an envelope without a schema.
func TestWriteForGraphQL(t *testing.T) {
	dir := t.TempDir()
	e := Emulator{Plugin: "plugin-x", Module: "example.com/x", Scope: &contract.Scope{}, Routes: []Route{{Spec: "graphql", Host: "api.example.com", Path: "/v2/graphql"}},
		Envelopes: []Envelope{{Spec: "graphql", Template: map[string]any{"message": "{{.Message}}"}}}}
	if err := e.Write(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "harness.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := contract.ParseConfig("harness.yaml", data)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if got, ok := c.Envelope("graphql"); !ok || got.Schema != "" || got.Template.(map[string]any)["message"] != "{{.Message}}" || c.Routes[0].Path != "/v2/graphql" || c.Routes[0].Prefix != "" {
		t.Errorf("got %+v and %+v", got, c.Routes)
	}
}

// Specifications with errors of different forms, and one that has none.
func TestWriteEnvelopes(t *testing.T) {
	own := Envelope{"a", "#/components/schemas/problem", map[string]any{"title": "{{.Message}}"}}
	for name, tc := range map[string]struct {
		envelopes []Envelope
		want      map[string]string // the schema by specification; empty: none
	}{
		"nothing yet": {nil, nil},
		"one":         {[]Envelope{own}, map[string]string{"a": own.Schema}},
		"with lists":  {[]Envelope{{"a", "#/components/schemas/errors", map[string]any{"errors": []any{"{{.Message}}", map[string]any{"<b>": 5}}}}}, map[string]string{"a": "#/components/schemas/errors"}},
		"one without": {[]Envelope{{Spec: "a"}}, map[string]string{"a": ""}},
		"several":     {[]Envelope{own, {"b", "#/components/schemas/error", map[string]any{"message": "{{.Message}}"}}, {Spec: "c"}}, map[string]string{"a": own.Schema, "b": "#/components/schemas/error", "c": ""}},
	} {
		dir := t.TempDir()
		e := Emulator{Plugin: "plugin-x", Module: "example.com/x", Scope: &contract.Scope{}, Envelopes: tc.envelopes}
		for id := range tc.want {
			e.Routes = append(e.Routes, Route{Spec: id, Host: id + ".example.com", Prefix: "/" + id})
		}
		if err := e.Write(dir); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "harness.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := contract.ParseConfig("harness.yaml", data)
		if err != nil {
			t.Errorf("%s: %v\n%s", name, err, data)
			continue
		}
		for id, want := range tc.want {
			if got, ok := c.Envelope(id); got.Schema != want || ok != (want != "") {
				t.Errorf("%s: %s has %+v", name, id, got)
			}
		}
	}
}

// A protobuf specification has its paths itself, and one form of errors. What only it needs is not told to others.
func TestWriteForProtobuf(t *testing.T) {
	read := func(e Emulator, name string) string {
		t.Helper()
		dir := t.TempDir()
		if err := e.Write(dir); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	scope := &contract.Scope{Auth: []string{contract.AuthJWTBearer}, Faults: []string{contract.FaultRateLimit}, Operations: []contract.ScopeOperation{{ID: "a.v1.A/List", Use: contract.UseRead}}}
	alone := Emulator{Plugin: "plugin-x", Module: "example.com/x", Scope: scope, GRPC: true, Routes: []Route{{Spec: "a", Host: "a.example.com", Others: []string{"b.example.com"}, OwnPaths: true}},
		Resources: []contract.Resource{{Name: "thing", Schema: "a.v1.Thing", Key: []string{"name"}}},
		Pages:     map[string]contract.PageParams{"a.v1.A/List": {Size: "maxResults", Next: "/next"}},
		JWTBearer: &contract.JWTBearer{Uses: []string{"bearer", "grant"}, TokenURL: "https://auth.example.com/token", CredentialsFile: contract.GoogleServiceAccount}}
	text := read(alone, "harness.yaml")
	c, err := contract.ParseConfigOf("harness.yaml", []byte(text), func(string) string { return contract.FormatProtobuf })
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !slices.Equal(c.Routes[0].Hosts, []string{"a.example.com", "b.example.com"}) || c.Routes[0].Prefix != "" || c.ErrorEnvelope.Schema != "" || c.ErrorEnvelopes != nil || c.RateLimit != nil || !reflect.DeepEqual(c.Resources, alone.Resources) ||
		!reflect.DeepEqual(c.Pages, alone.Pages) || !reflect.DeepEqual(c.JWTBearer, alone.JWTBearer) || strings.Contains(text, "Nothing says where") {
		t.Errorf("got %+v of\n%s", c, text)
	}
	beside := alone
	beside.Routes = append(slices.Clone(alone.Routes), Route{Spec: "rest", Host: "c.example.com", Prefix: "/"})
	beside.Envelopes = []Envelope{{Spec: "rest"}}
	beside.JWTBearer = &contract.JWTBearer{Uses: []string{"client"}, TokenURL: contract.TokenURLToWrite}
	text = read(beside, "harness.yaml")
	c, err = contract.ParseConfigOf("harness.yaml", []byte(text), func(spec string) string {
		return map[string]string{"a": contract.FormatProtobuf, "rest": contract.FormatOpenAPI}[spec]
	})
	if err != nil || c.RateLimit == nil || len(c.ErrorEnvelopes) != 1 || !strings.Contains(text, "Nothing says where the vendor gives out its tokens") {
		t.Errorf("beside another: %+v, %v of\n%s", c, err, text)
	}
	for name, words := range map[string][]string{
		"conformance/suite_test.go": {"e.GRPC", "CredentialsFile"}, "conformance/cases.yaml": {"fields of the request message"}, "handlers/handlers.go": {"kit.List"}, "harness.yaml": {"full name of a message", "page_token"},
	} {
		other := Emulator{Plugin: "plugin-x", Module: "example.com/x", Scope: &contract.Scope{}}
		for _, word := range words {
			if !strings.Contains(read(alone, name), word) || strings.Contains(read(other, name), word) {
				t.Errorf("%s: %q is missing, or there without need", name, word)
			}
		}
	}
}

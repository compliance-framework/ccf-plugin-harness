package scaffold

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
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
		Routes: []Route{{"rest", "api.example.com", "/", ""}}, Envelopes: []Envelope{{"rest", "#/components/schemas/error", map[string]any{"message": "{{.Message}}"}}}}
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
		"go.mod": "ccf-plugin-harness v1.2.3", "handlers/handlers.go": "a/get", "conformance/suite_test.go": `"a/get": func`, "cmd/main.go": `emulator "example.com/x/emulator"`, ".dockerignore": "\ncreds.json\napp-key.pem\n", ".gitignore": "\n/creds.json\n/app-key.pem\n",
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
			e.Routes = append(e.Routes, Route{id, id + ".example.com", "/" + id, ""})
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

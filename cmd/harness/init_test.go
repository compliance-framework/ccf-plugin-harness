package main

import (
	"cmp"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/scaffold"
)

const vendorRepo = "https://raw.githubusercontent.com/example/api/2222222222222222222222222222222222222222/"

// vendorPlan is the example plan on a small specification that a test serves.
func vendorPlan(t *testing.T) (plan string, online web) {
	t.Helper()
	spec, err := os.ReadFile("../../specs/testdata/orgs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(spec), "404: { description: none }", `404: { description: none, content: { application/json: { schema: { $ref: "#/components/schemas/error" } } } }`, 1)
	for _, id := range []string{"orgs/list-members", "teams/list"} {
		text = strings.Replace(text, "operationId: "+id+",", "operationId: "+id+", parameters: [{ name: page, in: query, schema: { type: integer } }],", 1)
	}
	return planOf(t, text)
}

// planOf is the example plan with a specification of its own.
func planOf(t *testing.T, text string) (plan string, online web) {
	t.Helper()
	data, err := os.ReadFile(examplePlan)
	if err != nil {
		t.Fatal(err)
	}
	m, err := contract.ParseManifest(examplePlan, data)
	if err != nil {
		t.Fatal(err)
	}
	rest := m.Vendor.Specs[0]
	changed := strings.NewReplacer(rest.URL, vendorRepo+"orgs.yaml", rest.SHA256, contract.Sum([]byte(text))).Replace(string(data))
	plan = filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(plan, []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	return plan, web{vendorRepo + "orgs.yaml": text, vendorRepo + "LICENSE": exampleLicence}
}

func pluginRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"go.mod": "module example.com/plugin\n\ngo 1.26\n", "Makefile": "all:\n\techo"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func contents(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(name)
		rel, _ := filepath.Rel(dir, name)
		out[rel] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// tidyOffline does for a module that is built with this checkout what go mod tidy would do with the network:
// this repo has all that it needs.
func tidyOffline(dir string) error {
	own, err := os.ReadFile("../../go.mod")
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "go.mod")
	mod, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	for block := range strings.SplitSeq(string(own), "require (") {
		if list, _, ok := strings.Cut(block, ")"); ok && !strings.Contains(list, "module ") {
			mod = append(mod, "\nrequire ("+list+")\n"...)
		}
	}
	if err := os.WriteFile(file, mod, 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile("../../go.sum")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "go.sum"), sum, 0o644)
}

const restOperations = "orgs/get,orgs/list-members,teams/list,code-security/get-default-configurations,apps/create-installation-access-token"

// offline is the environment for go, which has every module that it needs already.
func offline() []string {
	return append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOFLAGS=-mod=mod")
}

func TestInitEmulator(t *testing.T) {
	t.Parallel()
	plan, online := vendorPlan(t)
	root := pluginRepo(t)
	checkout, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	stderr := new(output)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
	args := []string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", restOperations, "--harness", checkout}
	if err := run(args, e); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	got := contents(t, root)
	if !strings.HasPrefix(got["Makefile"], "all:\n\techo\n\n.PHONY: emulator-run\n") || got["go.mod"] != "module example.com/plugin\n\ngo 1.26\n" {
		t.Errorf("the Makefile is %q, and go.mod %q", got["Makefile"], got["go.mod"])
	}
	if !strings.Contains(got["emulator/go.mod"], "module example.com/plugin/emulator") || got["emulator/go.sum"] == "" || got["emulator/spec/rest.licence.txt"] != exampleLicence {
		t.Errorf("the emulator has %s", got["emulator/go.mod"])
	}
	dir := filepath.Join(root, "emulator")
	for _, check := range [][]string{{"spec", "verify", "--dir", dir, "--upstream"}, {"scope", "check", "--dir", dir, "--manifest", plan, "--operations", restOperations}} {
		if err := run(check, e); err != nil {
			t.Errorf("%v: %v", check, err)
		}
	}

	// It runs, and lacks only what a person has to write.
	stderr = new(output)
	e.stderr = stderr
	if err := run([]string{"conformance", "run", "--dir", dir}, e); exitCode(err) != 1 || !strings.Contains(stderr.String(), "harness: 0 of 5 cases passed") {
		t.Errorf("exit code %d with %s", exitCode(err), stderr)
	}
	for line := range strings.Lines(stderr.String()) {
		if strings.HasPrefix(line, "harness: ") && !strings.Contains(line, "has no binding") && !strings.Contains(line, "has a binding") && !strings.Contains(line, "was never exercised") && !strings.Contains(line, "0 of 5") {
			t.Errorf("it fails for another reason: %s", line)
		}
	}

	// A second time it refuses, and touches nothing.
	before := contents(t, root)
	if err := run(args, e); exitCode(err) != 2 || !strings.Contains(err.Error(), "is there already") {
		t.Errorf("a second time: %v", err)
	}
	after := contents(t, root)
	for name := range before {
		if before[name] != after[name] {
			t.Errorf("%s was changed", name)
		}
	}
	if len(before) != len(after) {
		t.Errorf("there were %d files, and there are %d", len(before), len(after))
	}
}

func TestInitEmulatorThatFailsLeavesNothing(t *testing.T) {
	t.Parallel()
	plan, online := vendorPlan(t)
	good := []string{"--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", restOperations, "--harness", "../.."}
	for name, tc := range map[string]struct {
		args   []string // that come last, and count
		online web
		code   int
		want   string
	}{
		"another plugin":             {[]string{"--plugin", "plugin-x"}, online, 2, "the plan is of plugin-github-settings"},
		"an unknown operation":       {[]string{"--operations", "orgs/sso"}, online, 2, "the plan has no operation orgs/sso"},
		"no network":                 {nil, web{}, 3, "connection refused"},
		"another specification":      {nil, web{vendorRepo + "orgs.yaml": exampleSpec}, 1, "and the plan says"},
		"no licence":                 {nil, web{vendorRepo + "orgs.yaml": online[vendorRepo+"orgs.yaml"]}, 3, "the licence's text"},
		"a harness that is none":     {[]string{"--harness", t.TempDir()}, online, 2, "is no version, and no checkout"},
		"a build without version":    {[]string{"--harness", ""}, online, 2, "name one with --harness"},
		"a module that is not there": {[]string{"--harness", "v0.0.1"}, online, 2, "go mod tidy"},
	} {
		root := pluginRepo(t)
		stderr := new(output)
		err := run(append(append([]string{"init", "emulator", "--root", root}, good...), tc.args...), env{ctx: t.Context(), environ: offline(), stdout: stderr, stderr: stderr, transport: tc.online})
		if exitCode(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v with %d, want %q with %d", name, err, exitCode(err), tc.want, tc.code)
		}
		if got := contents(t, root); len(got) != 2 || got["Makefile"] != "all:\n\techo" {
			t.Errorf("%s: it leaves %d files, and the Makefile %q", name, len(got), got["Makefile"])
		}
	}
}

// The Makefile comes last. When it cannot be written nothing else is there either.
func TestInitEmulatorWithAMakefileThatCannotBeWritten(t *testing.T) {
	plan, online := vendorPlan(t)
	initialise := func(root string, tidy func(string) error) error {
		stderr := new(output)
		return run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidy, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
	}
	left := func(root string) string {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return strings.Join(names, " ")
	}
	root := t.TempDir()
	if err := os.Symlink("elsewhere", filepath.Join(root, "Makefile")); err != nil {
		t.Fatal(err)
	}
	if err := initialise(root, tidyOffline); exitCode(err) != 2 || !strings.Contains(err.Error(), "is no regular file") || left(root) != "Makefile" {
		t.Errorf("a link: %v, and there is %q", err, left(root))
	}
	// Something takes its place while the emulator is made.
	root = t.TempDir()
	err := initialise(root, func(dir string) error {
		return errors.Join(tidyOffline(dir), os.MkdirAll(filepath.Join(root, "Makefile", "in the way"), 0o755))
	})
	if err == nil || left(root) != "Makefile" {
		t.Errorf("a folder: %v, and there is %q", err, left(root))
	}
}

// turning is a host whose file changes after the first time.
type turning struct {
	first, then web
	address     string
	seen        atomic.Bool
}

func (w *turning) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() == w.address && w.seen.Swap(true) {
		return w.then.RoundTrip(req)
	}
	return w.first.RoundTrip(req)
}

// Only the file of the plan is pinned, also when the host would give another one the second time: it is asked once.
func TestInitEmulatorChecksWhatItPinned(t *testing.T) {
	plan, online := vendorPlan(t)
	other := web{vendorRepo + "orgs.yaml": online[vendorRepo+"orgs.yaml"] + "\n# another version\n"}
	root, stderr := t.TempDir(), new(output)
	err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
		env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: &turning{first: online, then: other, address: vendorRepo + "orgs.yaml"}})
	sum := contract.Sum([]byte(online[vendorRepo+"orgs.yaml"]))
	if got := contents(t, root); err != nil || !strings.Contains(got["emulator/spec.lock"], sum) {
		t.Errorf("got %v and %d files\n%s", err, len(got), stderr)
	}
	root = t.TempDir()
	err = run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
		env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: other})
	if got := contents(t, root); len(got) != 0 || exitCode(err) != 1 || !strings.Contains(err.Error(), "and the plan says "+sum) {
		t.Errorf("got %v and %d files\n%s", err, len(got), stderr)
	}
}

// A vendor can have names of its own for the parameters of pages. Whoever writes the emulator is told.
func TestInitEmulatorWithPagesThatNobodyKnows(t *testing.T) {
	spec, err := os.ReadFile("../../specs/testdata/orgs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, online := planOf(t, string(spec))
	stderr := new(output)
	err = run([]string{"init", "emulator", "--root", t.TempDir(), "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "teams/list", "--harness", "../.."},
		env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
	if err != nil || !strings.Contains(stderr.String(), "the emulator does not start yet: teams/list: its pagination is link-header") {
		t.Errorf("got %v with %s", err, stderr)
	}
}

func TestVendorAddress(t *testing.T) {
	for address, want := range map[string]string{
		"https://API.example.com/v2/": "", "https://api.example.com": "", "https://api.example.com/a b": "has a host or a path that harness.yaml cannot have", "https://api_x.example.com/": "has a host or a path that harness.yaml cannot have",
	} {
		plan, online := vendorPlan(t)
		data, err := os.ReadFile(plan)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plan, []byte(strings.Replace(string(data), `default: "https://api.github.com/"`, `default: "`+address+`"`, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		root, stderr := t.TempDir(), new(output)
		err = run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
		if (err != nil) != (want != "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", address, err, want)
		}
		if noted := strings.Contains(stderr.String(), "check that the vendor's addresses are like /v2/orgs/{org}"); noted != strings.Contains(address, "/v2") {
			t.Errorf("%s: %s", address, stderr)
		} else if config := contents(t, root)["emulator/harness.yaml"]; noted != strings.Contains(config, `prefix: "/", basePath: "/v2"`) {
			t.Errorf("%s: %s", address, config)
		}
	}
}

// A vendor can publish a file for each group of its API, all for one address.
func TestInitEmulatorOfSeveralFilesForOneAddress(t *testing.T) {
	const operation = `{ id: orgs/list-members, spec: rest,`
	head := "openapi: 3.0.3\ninfo: { title: Members, version: \"1\" }\npaths:\n"
	members := func(path, id string) string {
		return "  " + path + ": { get: { operationId: " + id + ", parameters: [{ name: page, in: query, schema: { type: integer } }], responses: { 200: { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } } } } }\n"
	}
	for name, tc := range map[string]struct {
		paths string
		want  string // of harness.yaml; empty: refused as before
	}{
		"a path of its own":     {members("/groups/v1/", "orgs/list-members") + members("/groups/v1/{id}", "other"), `{ spec: "members", hosts: ["api.github.com"], prefix: "/groups/v1" }`},
		"nothing in common":     {members("/groups/v1", "orgs/list-members") + members("/people", "other"), ""},
		"below that of another": {members("/orgs", "orgs/list-members"), ""},
	} {
		plan, online := vendorPlan(t)
		data, err := os.ReadFile(plan)
		if err != nil {
			t.Fatal(err)
		}
		online[vendorRepo+"members.yaml"] = head + tc.paths
		file := "    - { id: members, format: openapi, url: \"" + vendorRepo + "members.yaml\", version: \"1\", sha256: " + contract.Sum([]byte(head+tc.paths)) + ", licence: MIT, vendored: true }\n"
		text := strings.Replace(strings.Replace(string(data), operation, `{ id: orgs/list-members, spec: members,`, 1), "    - id: graphql\n", file+"    - id: graphql\n", 1)
		if err := os.WriteFile(plan, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		root, stderr := t.TempDir(), new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
		err = run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get,orgs/list-members", "--harness", "../.."}, e)
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), "has the address of routes[0]: give each an endpointPrefix of its own") || strings.Contains(stderr.String(), "has the prefix") {
				t.Errorf("%s: got %v, %s", name, err, stderr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v, %s", name, err, stderr)
			continue
		}
		config := contents(t, root)["emulator/harness.yaml"]
		for _, want := range []string{tc.want, `{ spec: "rest", hosts: ["api.github.com"], prefix: "/" }`} {
			if !strings.Contains(config, want) {
				t.Errorf("%s: %s is not in %s", name, want, config)
			}
		}
		if !strings.Contains(stderr.String(), "members: other specifications have the same address, so its route in harness.yaml has the prefix /groups/v1") {
			t.Errorf("%s: %s", name, stderr)
		}
	}
}

func TestToldApart(t *testing.T) {
	file := func(paths ...string) *contract.Spec {
		s := &contract.Spec{LockedSpec: contract.LockedSpec{Format: contract.FormatOpenAPI}, Index: &contract.Index{}}
		for _, p := range paths {
			s.Index.Operations = append(s.Index.Operations, contract.IndexOperation{ID: p, Method: "GET", Path: p})
		}
		return s
	}
	for name, tc := range map[string]struct {
		files map[string]*contract.Spec
		want  map[string]string // the prefixes; empty: they are not told apart
	}{
		"a file for each group": {map[string]*contract.Spec{"api": file("/api/"), "core": file("/api/v1/", "/api/v1/nodes", "/api/v1/namespaces/{name}/pods"), "groups": file("/apis/"), "apps": file("/apis/apps/v1/", "/apis/apps/v1/deployments")},
			map[string]string{"api": "/api", "core": "/api/v1", "groups": "/apis", "apps": "/apis/apps/v1"}},
		"one around the other": {map[string]*contract.Spec{"platform": file("/rest/api/3/field", "/rest/forge/1"), "desk": file("/rest/desk/request/{id}/sla", "/rest/desk/info")},
			map[string]string{"platform": "/rest", "desk": "/rest/desk"}},
		"a call of one below the other": {map[string]*contract.Spec{"platform": file("/rest/api", "/rest/desk/old"), "desk": file("/rest/desk/request", "/rest/desk/info")}, nil},
		"the same paths":                {map[string]*contract.Spec{"a": file("/{org}/x"), "b": file("/{org}/y")}, nil},
	} {
		values, scope := &scaffold.Emulator{}, &contract.Scope{}
		for _, id := range slices.Sorted(maps.Keys(tc.files)) {
			values.Routes = append(values.Routes, scaffold.Route{Spec: id, Prefix: "/"})
			for _, op := range tc.files[id].Index.Operations {
				scope.Operations = append(scope.Operations, contract.ScopeOperation{ID: op.ID, Spec: id})
			}
		}
		values.Scope = scope
		env{stderr: io.Discard}.proposeOwnPrefixes(values, tc.files)
		for _, r := range values.Routes {
			if want := cmp.Or(tc.want[r.Spec], "/"); r.Prefix != want {
				t.Errorf("%s: %s has %s, want %s", name, r.Spec, r.Prefix, want)
			}
		}
	}
}

func TestInitEmulatorInAnEmptyRepo(t *testing.T) {
	t.Parallel()
	plan, online := vendorPlan(t)
	root := t.TempDir()
	stderr := new(output)
	err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "", "--harness", "../.."},
		env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	got := contents(t, root)
	if !strings.HasPrefix(got["Makefile"], ".PHONY: emulator-run\n") || !strings.Contains(got["emulator/go.mod"], "module github.com/compliance-framework/plugin-github-settings/emulator") || !strings.Contains(got["emulator/harness.yaml"], "routes: []") {
		t.Errorf("got %v", got)
	}
	// It builds and runs, with nothing to check yet.
	stderr = new(output)
	if err := run([]string{"conformance", "run", "--dir", filepath.Join(root, "emulator")}, env{ctx: t.Context(), environ: offline(), stdout: stderr, stderr: stderr}); err != nil || !strings.Contains(stderr.String(), "0 of 0 cases passed") {
		t.Errorf("got %v with %s", err, stderr)
	}
}

// The licence would allow a copy in the repo, and the plan does not want one.
func TestInitEmulatorOfASpecificationThatIsKeptOut(t *testing.T) {
	plan, online := vendorPlan(t)
	data, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plan, []byte(strings.Replace(string(data), "vendored: true", "vendored: false", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	root, stderr := t.TempDir(), new(output)
	err = run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
		env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
	if got := contents(t, root); err != nil || got["emulator/spec/.gitignore"] != "/rest.json\n" || got["emulator/spec/rest.licence.txt"] != "" || !strings.Contains(stderr.String(), "the plan does not want it vendored") {
		t.Errorf("got %v with %s and %q", err, stderr, got["emulator/spec/.gitignore"])
	}
}

// Which header carries an API key comes from the specification. Where it does not say it, or has the key in the query,
// which cannot be had yet, somebody has to.
func TestInitEmulatorWithAnAPIKey(t *testing.T) {
	spec, err := os.ReadFile("../../specs/testdata/orgs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		more, want string // of the specification, and in the output
		code       int
		config     string
	}{
		"the specification says it":  {"security: [{ key: [] }]\n", "", 0, ""},
		"nobody says it":             {"", "Until somebody writes it, nothing runs", 0, `apiKeyHeaders: { "` + contract.KeyHeaderToWrite + `": "" }`},
		"in the query":               {"security: [{ query: [] }]\n", "", 0, ""},
		"in a cookie":                {"security: [{ sid: [] }]\n", "in harness.yaml; before there is such a file, correct a copy of the specification in the repo of the plan", 1, ""},
		"an operation names another": {"security: [{ key: [], query: [] }]\n", "The specification declares keys in the query as api_key and in X-Vendor-Key, and harness.yaml has them now", 0, "apiKeyHeaders: { \"X-Vendor-Key\": \"\" }\napiKeyParams: [\"api_key\"]"},
		"in Authorization":           {"security: [{ okta: [] }]\n", `It says of it: "SSWS and the token". A client that forgets the word passes`, 0, ""},
	} {
		text := tc.more + strings.Replace(string(spec), "components:\n", "components:\n  securitySchemes: { key: { type: apiKey, in: header, name: X-Vendor-Key }, query: { type: apiKey, in: query, name: api_key }, sid: { type: apiKey, in: cookie, name: sid }, okta: { type: apiKey, in: header, name: Authorization, description: \"SSWS and\\n the token\" }, other: { type: http, scheme: bearer } }\n", 1)
		switch name {
		case "nobody says it":
			text = tc.more + string(spec)
		case "an operation names another":
			text = strings.Replace(text, "operationId: orgs/get,", "operationId: orgs/get, security: [{ other: [] }],", 1)
		}
		if strings.Contains(text, "securitySchemes") == (name == "nobody says it") {
			t.Fatal("the specification is not what the test wants")
		}
		plan, online := planOf(t, text)
		data, err := os.ReadFile(plan)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plan, []byte(strings.Replace(string(data), "kind: pat", "kind: api-key", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		root, stderr := pluginRepo(t), new(output)
		err = run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
		said := stderr.String()
		if err != nil {
			said += err.Error()
		}
		if exitCode(err) != tc.code || !strings.Contains(said, tc.want) {
			t.Errorf("%s: exit code %d with %s", name, exitCode(err), said)
			continue
		}
		if config := contents(t, root)["emulator/harness.yaml"]; tc.code == 0 && (!strings.Contains(config, tc.config) || (tc.config == "") != !strings.Contains(config, "apiKeyHeaders")) {
			t.Errorf("%s: %s", name, config)
		}
	}
}

// The harness takes Bearer for a token. A vendor that takes another word is asked for in the plan.
func TestInitEmulatorWithAnotherWord(t *testing.T) {
	spec, err := os.ReadFile("../../specs/testdata/orgs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for scheme, want := range map[string]string{
		"type: http, scheme: bearer": "",
		"type: http, scheme: Token":  "rest: the specification has the word Token before the token, and the plan says pat, for which the harness takes Bearer. When the vendor refuses Bearer, the plan's kind is api-key, and harness.yaml has apiKeyHeaders: { Authorization: \"Token \" }",
		"type: http, scheme: bearer, description: 'Authorization: Token abc'": "It says of it: \"Authorization: Token abc\"",
	} {
		plan, online := planOf(t, "security: [{ it: [] }]\n"+strings.Replace(string(spec), "components:\n", "components:\n  securitySchemes: { it: { "+scheme+" } }\n", 1))
		root, stderr := pluginRepo(t), new(output)
		err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
		if said := stderr.String(); err != nil || strings.Contains(said, "before the token") != (want != "") || !strings.Contains(said, want) {
			t.Errorf("%s: %v with %s", scheme, err, said)
		}
	}
}

// The specification can be a file of the repo that the plan is in, and its licence too.
func TestInitEmulatorFromAFile(t *testing.T) {
	spec, err := os.ReadFile("../../specs/testdata/orgs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const file, text = "plugins/plugin-github-settings/contract/orgs.yaml", "plugins/plugin-github-settings/docs/LICENSE"
	old, _ := planOf(t, string(spec))
	data, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	for name, content := range map[string]string{
		file: string(spec), text: exampleLicence, "plugins/plugin-github-settings/scope.yaml": strings.Replace(string(data), vendorRepo+"orgs.yaml", file, 1),
	} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0o755), os.WriteFile(filepath.Join(home, name), []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	plan := filepath.Join(home, "plugins/plugin-github-settings/scope.yaml")
	for name, tc := range map[string]struct {
		flags []string
		code  int
		want  string
	}{
		"with the licence":    {[]string{"--licence-text", "rest=" + text}, 0, "harness: wrote "},
		"without it":          {nil, 2, "with --licence-text rest=https://..., or say vendored: false in the plan"},
		"a flag without a id": {[]string{"--licence-text", text}, 2, "must be the id of a specification"},
	} {
		root, stderr := pluginRepo(t), new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: web{}}
		err := run(append([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", "orgs/get", "--harness", "../.."}, tc.flags...), e)
		said := stderr.String()
		if err != nil {
			said += err.Error()
		}
		if exitCode(err) != tc.code || !strings.Contains(said, tc.want) {
			t.Errorf("%s: exit code %d with %s", name, exitCode(err), said)
		}
		if tc.code != 0 {
			continue
		}
		dir := filepath.Join(root, "emulator")
		if lock := contents(t, dir)["spec.lock"]; !strings.Contains(lock, "file: "+file) || strings.Contains(lock, home) || strings.Contains(lock, "https://") {
			t.Errorf("the lock is %s", lock)
		}
		for _, args := range [][]string{{"spec", "verify", "--dir", dir}, {"spec", "verify", "--dir", dir, "--upstream", "--source-root", home}, {"spec", "fetch", "--dir", dir}, {"spec", "pin", "--dir", dir, "--source-root", home},
			{"scope", "check", "--dir", dir, "--manifest", plan, "--operations", "orgs/get"}} {
			if err := run(args, e); err != nil {
				t.Errorf("%v: %v", args, err)
			}
		}
		// Somebody works on the file, and the plan has all that the pin needs. It says the new hash when the plan has the old one.
		edited := append(slices.Clone(spec), "# edited\n"...)
		if err := os.WriteFile(filepath.Join(home, file), edited, 0o644); err != nil {
			t.Fatal(err)
		}
		pin := []string{"spec", "pin", "--dir", dir, "--manifest", plan}
		if err := run(pin, e); exitCode(err) != 1 || !strings.Contains(err.Error(), contract.Sum(edited)) {
			t.Errorf("a plan with the old hash: %v", err)
		}
		planned, err := os.ReadFile(plan)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plan, []byte(strings.Replace(string(planned), contract.Sum(spec), contract.Sum(edited), 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{pin, append(slices.Clone(pin), "--spec", "rest"), {"spec", "verify", "--dir", dir, "--upstream", "--source-root", home}} {
			if err := run(args, e); err != nil {
				t.Errorf("%v: %v", args, err)
			}
		}
		if lock := contents(t, dir)["spec.lock"]; !strings.Contains(lock, contract.Sum(edited)) || !strings.Contains(lock, "file: "+text) {
			t.Errorf("the lock is %s", lock)
		}
		for flags, want := range map[string]string{"--url https://example.com/x --spec rest": "the plan has the address", "--spec other": "no specification other", "--licence-text x": "for the one of --spec"} {
			if err := run(append(slices.Clone(pin), strings.Fields(flags)...), e); exitCode(err) != 2 || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", flags, err)
			}
		}
		if err := run([]string{"spec", "verify", "--dir", dir, "--upstream"}, e); exitCode(err) != 2 || !strings.Contains(err.Error(), "--source-root") {
			t.Errorf("without a root: %v", err)
		}
	}
}

// A plan does not have the address of the newest version. What somebody set stays as long as the plan's address does, and
// when it goes it goes with a word.
func TestSpecPinByThePlanKeepsTheNewestAddress(t *testing.T) {
	plan, online := smallPlan(t, smallSpec)
	const moves, newer = "https://raw.githubusercontent.com/example/api-next/HEAD/things.yaml", "https://raw.githubusercontent.com/example/api/3333333333333333333333333333333333333333/things.yaml"
	online[newer], online[strings.TrimSuffix(newer, "things.yaml")+"LICENSE"] = smallSpec, exampleLicence
	root, stderr := t.TempDir(), new(output)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
	dir := filepath.Join(root, "emulator")
	do := func(args ...string) {
		t.Helper()
		if err := run(args, e); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stderr)
		}
	}
	do("init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../..")
	do("spec", "pin", "--dir", dir, "--spec", "rest", "--url", vendorRepo+"things.yaml", "--version", "1", "--licence", "MIT", "--upstream", moves)
	do("spec", "pin", "--dir", dir, "--manifest", plan)
	if lock := contents(t, dir)["spec.lock"]; !strings.Contains(lock, moves) || strings.Contains(stderr.String(), "the address of the newest version") {
		t.Errorf("the lock is %s\n%s", lock, stderr)
	}
	data, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plan, []byte(strings.Replace(string(data), vendorRepo+"things.yaml", newer, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	do("spec", "pin", "--dir", dir, "--manifest", plan)
	if lock := contents(t, dir)["spec.lock"]; !strings.Contains(lock, newer) || !strings.Contains(stderr.String(), "the address of the newest version was "+moves+" and is") {
		t.Errorf("the lock is %s\n%s", lock, stderr)
	}
}

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const examplePlan = "../../contract/testdata/good/github-settings.scope.yaml"

func TestScopeProjectCommand(t *testing.T) {
	out := filepath.Join(t.TempDir(), "emulator", "scope.json")
	commit := strings.Repeat("1", 40)
	project := func(code int, want string, more ...string) *contract.Scope {
		t.Helper()
		got, _, stderr := harness(append([]string{"scope", "project", "--manifest", examplePlan, "--out", out}, more...)...)
		if got != code || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", more, got, stderr, code, want)
		}
		scope, err := readFile(out, contract.ParseScope)
		if code == 0 && err != nil {
			t.Error(err)
		}
		return scope
	}
	project(2, "--commit is required")
	project(2, "the plan has no operation orgs/sso", "--commit", commit, "--operations", "orgs/sso")
	project(2, "manifest.commit: must be a commit", "--commit", "main")
	for _, step := range []struct {
		flags []string
		want  int
	}{
		{[]string{"--operations", ""}, 0},
		{[]string{"--operations", "orgs/get, teams/list"}, 2},
		{[]string{"--operations", ""}, 2},
		{[]string{"--operations", "orgs/list-members"}, 3},
		{nil, 6},
	} {
		if got := project(0, "", append(step.flags, "--commit", commit)...); len(got.Operations) != step.want {
			t.Errorf("%v: %d operations, want %d", step.flags, len(got.Operations), step.want)
		}
	}
	plan, err := os.ReadFile(examplePlan)
	if err != nil {
		t.Fatal(err)
	}
	if got := project(0, "", "--commit", commit).Manifest; got != (contract.ScopeSource{Commit: commit, SHA256: contract.Sum(plan)}) {
		t.Errorf("the scope names %+v", got)
	}
}

// The checks.json of a policy repo, from the plan and back.
func TestScopeOfAPolicyRepo(t *testing.T) {
	const repo = "plugin-github-settings-policies"
	out, commit := filepath.Join(t.TempDir(), "scenarios", "checks.json"), strings.Repeat("3", 40)
	project := []string{"scope", "project", "--manifest", examplePlan, "--commit", commit}
	check := []string{"scope", "check", "--manifest", examplePlan}
	do := func(code int, want string, args []string, more ...string) {
		t.Helper()
		if got, _, stderr := harness(append(slices.Clone(args), more...)...); got != code || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", more, got, stderr, code, want)
		}
	}
	do(2, "--policies names a policy repo", project, "--out", out, "--policies", "")
	do(2, "does not go with --operations", project, "--out", out, "--policies", repo, "--operations", "")
	do(2, "the plan has no policy repo plugin-x-policies", project, "--out", out, "--policies", "plugin-x-policies")
	if _, err := os.Stat(out); err == nil {
		t.Error("a command that was refused wrote the file")
	}
	do(0, "", project, "--out", out, "--policies", repo)
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	do(0, "", project, "--out", out, "--policies", repo)
	if again, err := os.ReadFile(out); err != nil || string(again) != string(first) {
		t.Errorf("made twice it is another file: %v", err)
	}
	do(0, "", check, "--policies", repo, "--checks", out)
	for _, more := range [][]string{{"--checks", out}, {"--policies", repo}, {"--policies", "", "--checks", out}, {"--policies", repo, "--checks", out, "--dir", "."}, {"--policies", repo, "--checks", out, "--operations", ""}} {
		do(2, "--policies and --checks go together", check, more...)
	}
	do(2, "--policies and --checks go together", []string{"scope", "check"}, "--policies", repo, "--checks", out)
	do(1, "check gh_org_public_repos: violations is public_repos_present in the plan and other in the file", check, "--policies", repo, "--checks", replaced(t, out, "public_repos_present", "other"))
	do(2, "checks[1].id: gh_org_mfa_enabled is there twice", check, "--policies", repo, "--checks", replaced(t, out, "gh_org_public_repos", "gh_org_mfa_enabled"))
}

// twoOperations is the example with a second operation.
var twoOperations = strings.Replace(exampleSpec, `"paths": {`, `"paths": {"/b": {"get": {"operationId": "b/get", "responses": {"200": {"description": "ok"}}}},`, 1)

func TestScopeCheckCommand(t *testing.T) {
	dir := specFolder(t)
	lock := []string{"spec", "pin", "--dir", dir, "--spec", "rest", "--url", "https://example.com/1.json", "--version", "1", "--licence", "MIT", "--licence-text", "https://example.com/LICENSE"}
	if err := run(lock, env{stderr: new(strings.Builder), transport: web{"https://example.com/1.json": twoOperations, "https://example.com/LICENSE": exampleLicence}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "give --dir, --manifest or both"},
		{[]string{"--dir", dir, "--operations", ""}, 2, "--operations needs both"},
		{[]string{"--manifest", examplePlan, "--operations", "orgs/get"}, 2, "--operations needs both"},
		{[]string{"--dir", dir}, 0, ""},
		{[]string{"--dir", dir, "--manifest", examplePlan}, 2, "the scope is of plugin-x and the plan of plugin-github-settings"},
	} {
		code, _, stderr := harness(append([]string{"scope", "check"}, tc.args...)...)
		if code != tc.code || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, stderr, tc.code, tc.want)
		}
	}
	scope := filepath.Join(dir, "scope.json")
	data, err := os.ReadFile(scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scope, []byte(strings.Replace(string(data), `"a/get"`, `"c/get"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := harness("scope", "check", "--dir", dir); code != 1 || !strings.Contains(stderr, "c/get is not in the specification rest") {
		t.Errorf("an operation that does not exist: exit code %d and %q", code, stderr)
	}

	// One that the specification has, and that was added to the scope without a new pin.
	added := strings.Replace(string(data), `"operations": [`, `"operations": [{"id": "b/get", "spec": "rest", "use": "read", "docs": "https://example.com", "pagination": "none", "errors": []}, `, 1)
	if err := os.WriteFile(scope, []byte(added), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := harness("scope", "check", "--dir", dir); code != 1 || !strings.Contains(stderr, "spec/rest.json: does not have b/get") {
		t.Errorf("an operation that was not pinned: exit code %d and %q", code, stderr)
	}
}

// An emulator of the plan with no operation yet, which needs no download, checked with the command.
func TestScopeCheckOfAFolderAndItsPlan(t *testing.T) {
	dir := t.TempDir()
	config := `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [], requiredResponseHeaders: [], undeclaredParams: [],
 errorEnvelope: {schema: "#/components/schemas/error", template: {message: "{{.Message}}"}}, rateLimit: {status: 429, headers: {limit: a, remaining: b, reset: c}}}`
	if err := os.WriteFile(filepath.Join(dir, "harness.yaml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"scope", "project", "--manifest", examplePlan, "--commit", strings.Repeat("1", 40), "--out", filepath.Join(dir, "scope.json"), "--operations", ""}, 0, ""},
		{[]string{"spec", "pin", "--dir", dir}, 0, ""},
		{[]string{"scope", "check", "--dir", dir, "--manifest", examplePlan, "--operations", ""}, 0, ""},
		{[]string{"scope", "check", "--dir", dir, "--manifest", examplePlan}, 1, "orgs/get of the plan is missing"},
	} {
		if code, _, stderr := harness(tc.args...); code != tc.code || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, stderr, tc.code, tc.want)
		}
	}
}

const smallSpec = `
openapi: 3.0.3
info: { title: t, version: "1" }
servers: [{ url: "https://api.vendor.invalid/v2" }]
paths: { "/things": { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { $ref: "#/components/schemas/Thing" } } } } } } } } }
components:
  schemas: { Thing: { type: object, properties: { name: { type: string } } } }
`

// smallPlan is a plan with one operation, on a specification that it finds at vendorRepo.
func smallPlan(t *testing.T, spec string, changes ...string) (name string, online web) {
	t.Helper()
	const plan = `
apiVersion: plugins.ccf.dev/v1alpha1
kind: PluginScope
metadata: { name: plugin-things, category: observability, mode: new }
vendor:
  product: Things
  docs: [{ title: The API, url: "https://vendor.invalid/docs" }]
  specs: [{ id: rest, format: openapi, url: "SPEC", version: "1", sha256: SUM, licence: MIT, vendored: true }]
  auth: [{ kind: bearer, configKeys: [token] }]
  sdk: { language: go, modules: [] }
  guidance: []
repos: { plugin: { name: plugin-things, create: true }, policies: [{ name: plugin-things-policies, subject: account, create: true }] }
config:
  - { key: base_url, type: string, role: endpoint, required: true, default: "https://api.vendor.invalid/v2", description: The address }
  - { key: token, type: string, role: auth, required: true, secret: true, description: A token }
emulator:
  path: emulator
  operations: [{ id: listThings, spec: rest, use: read, docs: "https://vendor.invalid/docs", pagination: none, errors: [] }]
  faults: []
subjects:
  - type: account
    template: { name: things-account, title: "{{ .account }}", description: "{{ .account }}", purpose: An account, labels: [{ key: account, description: The name of the account }] }
    identityLabels: [account]
    input: { schema: schemas/input/account.schema.json, goldens: testdata/golden/account }
    fields: [{ path: "things[].name", type: string, from: [listThings] }]
checks:
  - id: things_named
    repo: plugin-things-policies
    subject: account
    title: Every thing has a name
    practice: access
    why: Nobody finds it otherwise
    inputs: ["things[].name"]
    violations: [{ id: unnamed, when: One has none }]
    cwe: [CWE-269]
    risk: { likelihood: moderate, impact: high }
    parameters: []
    scenarios: { pass: All have one, fail: One has none }
skipped: []
fidelityRisks: []
`
	text := strings.NewReplacer("SPEC", vendorRepo+"things.yaml", "SUM", contract.Sum([]byte(spec))).Replace(plan)
	for i := 0; i+1 < len(changes); i += 2 {
		if !strings.Contains(text, changes[i]) {
			t.Fatalf("the plan has no %q", changes[i])
		}
		text = strings.Replace(text, changes[i], changes[i+1], 1)
	}
	name = filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return name, web{vendorRepo + "things.yaml": spec, vendorRepo + "LICENSE": exampleLicence}
}

// The check of a plan alone says everything that harness init emulator would refuse. Silence would read as a word that
// the plan can be built.
func TestScopeCheckTellsWhatInitWouldRefuse(t *testing.T) {
	t.Parallel()
	inQuery := strings.Replace(strings.Replace(smallSpec, "components:", "components:\n  securitySchemes: { key: { type: apiKey, in: query, name: api_key } }", 1), "paths:", "security: [{ key: [] }]\npaths:", 1)
	gone := func(w web) {
		for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "LICENCE.txt", "COPYING"} {
			w[vendorRepo+name] = "something else"
		}
	}
	for name, tc := range map[string]struct {
		spec   string
		plan   []string // what is replaced in it
		online func(web)
		code   int
		want   []string
	}{
		"a plan that can be built":          {smallSpec, nil, nil, 0, nil},
		"keys with a hyphen":                {smallSpec, []string{"configKeys: [token]", "configKeys: [api-token]", "{ key: token,", "{ key: api-token,"}, nil, 0, nil},
		"a kind of auth that is not there":  {smallSpec, []string{"kind: bearer", "kind: sigv4"}, nil, 1, []string{"harness init emulator would refuse this plan", "sigv4 is how clients of AWS sign in"}},
		"a key in the query":                {inQuery, []string{"kind: bearer", "kind: api-key"}, nil, 0, []string{"the error 401 for listThings"}},
		"a key in a cookie":                 {strings.Replace(inQuery, "in: query, name: api_key", "in: cookie, name: sid", 1), []string{"kind: bearer", "kind: api-key"}, nil, 1, []string{"harness init emulator would refuse this plan", "wants the API key in the cookie sid, which the harness does not support"}},
		"a specification that is not valid": {strings.Replace(smallSpec, "info: {", "info: { extra: 1,", 1), nil, nil, 1, []string{"harness init emulator would refuse this plan", "the subset is not a valid OpenAPI document"}},
		"an address that cannot be one":     {smallSpec, []string{"https://api.vendor.invalid/v2", "https://api_x.vendor.invalid"}, nil, 1, []string{"has a host or a path that harness.yaml cannot have"}},
		"two things at once":                {smallSpec, []string{"kind: bearer", "kind: sigv4", "id: listThings", "id: listOthers", "from: [listThings]", "from: [listOthers]"}, nil, 1, []string{"operation listOthers: is not in the specification rest", "sigv4"}},
		"a licence without its text":        {smallSpec, nil, gone, 1, []string{"no text of the licence MIT was found", "--licence-text rest=https://"}},
		"a specification out of reach":      {smallSpec, nil, func(w web) { delete(w, vendorRepo+"things.yaml") }, 3, nil},
	} {
		plan, online := smallPlan(t, tc.spec, tc.plan...)
		if tc.online != nil {
			tc.online(online)
		}
		stderr := new(output)
		err := run([]string{"scope", "check", "--manifest", plan}, env{ctx: t.Context(), stdout: stderr, stderr: stderr, transport: online})
		said := stderr.String()
		if err != nil {
			said += err.Error()
		}
		if exitCode(err) != tc.code {
			t.Errorf("%s: exit code %d with %s", name, exitCode(err), said)
		}
		for _, want := range tc.want {
			if !strings.Contains(said, want) {
				t.Errorf("%s: %q is not in %s", name, want, said)
			}
		}
		// What the check says is what init does.
		root := t.TempDir()
		built := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
		if (built == nil) != (tc.code == 0) {
			t.Errorf("%s: the check gives %d, and init %v", name, tc.code, built)
		}
	}
}

// A specification can have 50 MB, and several steps read it.
func TestASpecificationIsDownloadedOnce(t *testing.T) {
	plan, online := smallPlan(t, smallSpec)
	for _, args := range [][]string{{"scope", "check", "--manifest", plan}, {"init", "emulator", "--root", t.TempDir(), "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}} {
		c := &counting{next: online, asked: map[string]int{}}
		if err := run(args, env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: new(output), stderr: new(output), transport: c}); err != nil {
			t.Fatal(err)
		}
		if n := c.asked[vendorRepo+"things.yaml"]; n != 1 {
			t.Errorf("%v: it is asked for %d times", args[:2], n)
		}
	}
}

type counting struct {
	next  http.RoundTripper
	asked map[string]int
}

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	c.asked[r.URL.String()]++
	return c.next.RoundTrip(r)
}

// Nothing but the pin looks at the hash of a GraphQL schema.
func TestInitOfASchemaWithAnotherHash(t *testing.T) {
	const schema = "type Query { things: [Thing!]! }\ntype Thing { name: String! }\n"
	plan, online := smallPlan(t, schema, "format: openapi", "format: graphql", "id: listThings", "id: Query.things, fields: [Query.things]", "from: [listThings]", "from: [Query.things]")
	for want, change := range map[string]string{"": "", "has the SHA-256": "# another\n"} {
		online[vendorRepo+"things.yaml"] = schema + change
		stderr := new(output)
		err := run([]string{"init", "emulator", "--root", t.TempDir(), "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
		if (err == nil) != (want == "") || err != nil && (exitCode(err) != 1 || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v with %s", change, err, stderr)
		}
	}
}

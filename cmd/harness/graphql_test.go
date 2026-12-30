package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
)

const thingsSchema = `
type Query { things(first: Int, after: String, last: Int, before: String): ThingConnection! }
type ThingConnection { nodes: [Thing!]!, pageInfo: PageInfo!, totalCount: Int! }
type Thing { name: String!, size: Int }
type PageInfo { hasNextPage: Boolean!, hasPreviousPage: Boolean!, startCursor: String, endCursor: String }
`

// graphChanges make smallPlan one of a GraphQL API.
var graphChanges = []string{"format: openapi", "format: graphql", "id: rest", "id: graph", "spec: rest", "spec: graph", "id: listThings", "id: Query.things, fields: [Query.things]",
	"pagination: none", "pagination: graphql-connection", "errors: []", "errors: [401], errorDocs: \"https://vendor.invalid/docs\"", "from: [listThings]", "from: [Query.things]"}

// What init emulator writes for an API that is GraphQL only, and what a person adds, is an emulator that conforms.
func TestInitEmulatorForGraphQL(t *testing.T) {
	t.Parallel()
	plan, online := smallPlan(t, thingsSchema, graphChanges...)
	root := pluginRepo(t)
	checkout, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	stderr := new(output)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
	if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", checkout}, e); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if want := "note: graph: the plan does not say where GraphQL is served, and harness.yaml has /v2, which is a guess"; !strings.Contains(stderr.String(), want) {
		t.Errorf("got %s", stderr)
	}
	dir := filepath.Join(root, "emulator")
	stdout := new(output)
	if err := run([]string{"init", "conformance", "--dir", dir}, env{ctx: t.Context(), environ: offline(), stdout: stdout, stderr: stderr}); err != nil || !strings.Contains(stdout.String(), "nothing is proposed for Query.things.") {
		t.Errorf("the proposal: %v, %s", err, stdout)
	}
	conform := func() (int, string) {
		out := new(output)
		err := run([]string{"conformance", "run", "--dir", dir}, env{ctx: t.Context(), environ: offline(), stdout: out, stderr: out})
		return exitCode(err), out.String()
	}
	if code, text := conform(); code != 1 || !strings.Contains(text, "0 of ") {
		t.Errorf("as it is written: exit code %d with %s", code, text)
	}
	change := func(name string, pairs ...string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for i := 0; i+1 < len(pairs); i += 2 {
			if !strings.Contains(text, pairs[i]) {
				t.Fatalf("%s has no %q:\n%s", name, pairs[i], text)
			}
			text = strings.Replace(text, pairs[i], pairs[i+1], 1)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	change("harness.yaml", "resources: []", "resources: [{ name: thing, schema: Thing, key: [name] }]")
	change("scenarios/baseline.yaml", "state: {}", `state: { thing: [{ repeat: 3, object: { name: "thing-{{n}}", size: 3 } }] }`)
	change("handlers/handlers.go", `import "github.com/compliance-framework/ccf-plugin-harness/kit"`, "import (\n\"github.com/compliance-framework/ccf-plugin-harness/kit\"\n\"github.com/compliance-framework/ccf-plugin-harness/kit/gql\"\n)",
		"//	Query.things	https://vendor.invalid/docs\n", "", "func Register(_ *kit.Server) {}", `func Register(s *kit.Server) {
	s.Field("Query.things", func(r *kit.Request, _ kit.Object, args map[string]any) (any, error) { return gql.Connection(r.Store.List("thing", ""), args) })
}`)
	change("conformance/suite_test.go", `	// "Query.things": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {},`,
		"\"Query.things\": conformance.Query[client](`query($n: Int, $c: String) { things(first: $n, after: $c) { nodes { name size } pageInfo { hasNextPage endCursor } totalCount } }`),")
	change("conformance/cases.yaml", "operations: {}", "operations:\n  Query.things: { params: { first: 50 }, expect: { resource: thing }, paginate: { pageSize: 2, repeat: 5, resource: thing } }")
	if code, text := conform(); code != 0 || !strings.Contains(text, "1 of 1 operations were exercised") {
		t.Errorf("with what a person adds: exit code %d with %s", code, text)
	}
}

// A plan with a REST API and a GraphQL one gives one emulator with a route, a list to write and a suite for both.
func TestInitEmulatorForBothAPIs(t *testing.T) {
	t.Parallel()
	const schema = `type Query { organization(login: String!): Organization }
type Organization { login: String!, samlIdentityProvider: Provider, ipAllowListEntries(first: Int, after: String): Entries! }
type Provider { id: ID! }
type Entries { nodes: [Provider], pageInfo: PageInfo! }
type PageInfo { hasNextPage: Boolean!, endCursor: String }
`
	plan, online := vendorPlan(t)
	data, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	m, err := contract.ParseManifest(plan, data)
	if err != nil {
		t.Fatal(err)
	}
	graph := m.Vendor.Specs[1]
	online[vendorRepo+"schema.graphql"] = schema
	text := strings.NewReplacer(graph.URL, vendorRepo+"schema.graphql", graph.SHA256, contract.Sum([]byte(schema)), "licence: CC-BY-4.0", "licence: MIT").Replace(string(data))
	if err := os.WriteFile(plan, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	checkout, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	stderr := new(output)
	write := func() string {
		root := pluginRepo(t)
		stderr = new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
		if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", restOperations + ",Query.organization", "--harness", checkout}, e); err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		return filepath.Join(root, "emulator")
	}
	const guess = "note: graphql: the plan does not say where GraphQL is served, and harness.yaml has /graphql"
	dir := write()
	if !strings.Contains(stderr.String(), guess) {
		t.Errorf("got %s", stderr)
	}
	got := contents(t, dir)
	for file, wants := range map[string][]string{
		"harness.yaml":              {`- { spec: "rest", hosts: ["api.github.com"], prefix: "/" }`, `- { spec: "graphql", hosts: ["api.github.com"], path: "/graphql" }`, "schema: Team"},
		"handlers/handlers.go":      {"with s.Handle:\n//\n//\torgs/get", "with s.Field,", "//\tQuery.organization\t", "//\tOrganization.ipAllowListEntries\n", "The kit answers apps/create-installation-access-token itself"},
		"conformance/suite_test.go": {`// "Query.organization": func`, "conformance.Query[client]"},
		"conformance/cases.yaml":    {"#   Query.organization:"},
	} {
		for _, want := range wants {
			if !strings.Contains(got[file], want) {
				t.Errorf("%s has no %q:\n%s", file, want, got[file])
			}
		}
	}
	out := new(output)
	if err := run([]string{"conformance", "run", "--dir", dir}, env{ctx: t.Context(), environ: offline(), stdout: out, stderr: out}); exitCode(err) != 1 || !strings.Contains(out.String(), "0 of 6 cases passed") {
		t.Errorf("exit code %d with %s", exitCode(err), out)
	}
	// An endpoint that says where GraphQL is served says nothing else of the API beside it.
	if err := os.WriteFile(plan, []byte(strings.Replace(text, "https://api.github.com/\"", "https://api.github.com/graphql\"", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	config := contents(t, write())["harness.yaml"]
	if !strings.Contains(config, `prefix: "/" }`) || !strings.Contains(config, `path: "/graphql" }`) || strings.Contains(stderr.String(), guess) {
		t.Errorf("with the address of GraphQL: %s and %s", stderr, config)
	}
}

func TestGraphPath(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		rest     bool
		want     string
		guessed  bool
	}{
		{"/", false, "/graphql", true}, {"/", true, "/graphql", true}, {"/v2", false, "/v2", true}, {"/v2", true, "/v2/graphql", true},
		{"/api/graphql", false, "/api/graphql", false}, {"/graphql", true, "/graphql", false},
	} {
		if got, guessed := graphPath(tc.endpoint, tc.rest); got != tc.want || guessed != tc.guessed {
			t.Errorf("%+v: got %s, %v", tc, got, guessed)
		}
	}
}

// graphServed starts the emulator of the made-up vendor, which has GraphQL, and a REST API too when both is true.
func graphServed(t *testing.T, both bool) (dir string, flags []string) {
	t.Helper()
	v := madeup.GraphQL()
	if both {
		rest := thing(contract.AuthBearer)
		v.Spec, v.Operations = strings.Replace(rest.Spec, "[{ api: [], app: [] }]", "[{ token: [] }]", 1), append(v.Operations, rest.Operations...)
		v.More += "  - { name: thing, schema: \"#/components/schemas/Thing\", key: [id] }\n"
		v.Baseline = strings.TrimSuffix(v.Baseline, "}") + "  thing: [{ object: { id: a } }] }"
	}
	dir = madeup.Folder(t, v)
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	s.Field("Query.org", func(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
		if o, ok := r.Store.Get("org", args["login"].(string)); ok {
			return o, nil
		}
		return nil, kit.FieldError("there is no "+args["login"].(string), nil)
	})
	s.Field("Org.teams", func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
		return gql.Connection(r.Store.List("team", org["login"].(string)), args)
	})
	s.Field("Team.members", func(r *kit.Request, team kit.Object, args map[string]any) (any, error) {
		return gql.Connection(r.Store.List("user", "acme/"+team["name"].(string)), args)
	})
	if both {
		s.Handle("getThing", func(r *kit.Request) (*kit.Response, error) {
			if o, ok := r.Store.Get("thing", r.Path["id"]); ok {
				return kit.JSON(http.StatusOK, o), nil
			}
			return nil, kit.NotFound()
		})
	}
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	return dir, []string{"--contract", dir, "--upstream", server.URL, "--creds", creds}
}

// A run of a client of GraphQL has the same verdicts and exit code at every level, for a vendor with GraphQL alone and for
// one with both. What the client wrote or was told is in the files at debug, and nowhere at the others.
func TestRunOfAGraphQLClient(t *testing.T) {
	t.Parallel()
	const teams = `teams(first: 9) { nodes { name members(first: 9) { nodes { login } } } }`
	send := func(document string, variables map[string]any) string {
		data, err := json.Marshal(map[string]any{"query": document, "variables": variables})
		if err != nil {
			t.Fatal(err)
		}
		return `curl -sS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" -H "Content-Type: application/json" --data-raw '` + string(data) + `' "$EMU_GRAPHQL_URL"; `
	}
	good := send(`query($l: String!) { hiddenAlias: org(login: $l) { login `+teams+` } }`, map[string]any{"l": "acme"})
	for name, tc := range map[string]struct {
		script string
		code   int
		want   string
		says   string // what the files have at debug
	}{
		"right":                        {good, 0, "1 exchanges", "hiddenAlias"},
		"errors at the end":            {good + send(`{ org(login: "hidden-org") { login } }`, nil), 1, "errors: the last answer of Query.org had one error with the status 200 (record 2)", "hidden-org"},
		"errors, and then right":       {send(`query($l: String!) { org(login: $l) { login } }`, map[string]any{"l": "hidden-org"}) + good, 0, "had errors", "hidden-org"},
		"nothing but errors":           {send(`{ org(login: "hidden-org") { login } }`, nil), 1, "errors: the last answer of Query.org", "hidden-org"},
		"a field that is no field":     {good + send(`{ org(login: "hidden-org") { hiddenField } }`, nil) + good, 1, "request-violation: Query.org", "hidden-org"},
		"a variable of a wrong type":   {good + send(`query($l: String!) { org(login: $l) { login } }`, map[string]any{"l": map[string]any{"hiddenKey": 1}}) + good, 1, "req.variable-invalid", "hiddenKey"},
		"a field out of the scope":     {good + send(`{ org(login: "acme") { login hiddenAlias: guests(first: 1) { totalCount } } }`, nil) + good, 1, "unscoped-operation: Query.org", "hiddenAlias"},
		"an unknown field of the root": {good + send(`{ hiddenAlias: orgz(login: "acme") { login } }`, nil) + good, 1, "unknown-operation", "hiddenAlias"},
	} {
		for _, both := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, both %v", name, both), func(t *testing.T) {
				t.Parallel()
				var first []string // the verdicts at the first level
				for _, level := range []string{"debug", "info", "warn"} {
					_, flags := graphServed(t, both)
					script := tc.script
					if both {
						script = `curl -sS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/things/a"; ` + script
					}
					out := filepath.Join(t.TempDir(), "out")
					stderr := new(output)
					err := run(append(append([]string{"run", "--out", out, "--log-level", level}, flags...), "--", "sh", "-c", script), env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: stderr, stderr: stderr})
					want := tc.want
					if both {
						want = strings.NewReplacer("1 exchanges", "2 exchanges", "(record 2)", "(record 3)").Replace(want)
					}
					if exitCode(err) != tc.code || level != "warn" && !strings.Contains(stderr.String(), want) {
						t.Errorf("%s, both %v, %s: exit code %d with %s", name, both, level, exitCode(err), stderr)
					}
					var verdicts []string
					all := stderr.String()
					for file, text := range contents(t, out) {
						all += file + text
					}
					for line := range strings.Lines(transcriptOf(t, out)) {
						var r struct{ Op, Verdict string }
						if err := json.Unmarshal([]byte(line), &r); err != nil {
							t.Fatal(err)
						}
						verdicts = append(verdicts, r.Op+" "+r.Verdict)
					}
					if first == nil {
						first = verdicts
					}
					if strings.Join(first, ";") != strings.Join(verdicts, ";") || len(verdicts) == 0 {
						t.Errorf("%s, both %v: %s has the verdicts %q, and debug %q", name, both, level, verdicts, first)
					}
					if level == "debug" && !strings.Contains(all, tc.says) {
						t.Errorf("%s: debug does not have %s", name, tc.says)
					}
					if level == "debug" {
						continue
					}
					for _, value := range []string{"hidden", "acme", "team-1", "user-1", "there is no"} {
						if i := strings.Index(all, value); i >= 0 {
							t.Errorf("%s, both %v: %s has %q in %q", name, both, level, value, all[max(0, i-150):min(len(all), i+80)])
						}
					}
				}
			})
		}
	}
}

// A client can put its token where a field belongs. The name of an unknown field is in the reports, and a token is not, at
// every level.
func TestATokenAsAField(t *testing.T) {
	const ghToken = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
	for _, level := range []string{"debug", "info", "warn"} {
		_, flags := graphServed(t, false)
		out, stderr := filepath.Join(t.TempDir(), "out"), new(output)
		err := run(append(append([]string{"run", "--out", out, "--log-level", level}, flags...), "--", "sh", "-c",
			`curl -sS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" -H "Content-Type: application/json" --data-raw '{"query": "{ `+ghToken+`(id: 1) { login } }"}' "$EMU_GRAPHQL_URL"`),
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: stderr, stderr: stderr})
		if exitCode(err) != 1 || !strings.Contains(stderr.String(), "the schema has no Query.[redacted]") {
			t.Errorf("%s: exit code %d with %s", level, exitCode(err), stderr)
		}
		all := stderr.String()
		for file, text := range contents(t, out) {
			all += file + text
		}
		if strings.Contains(all, ghToken) {
			t.Errorf("%s: the token is there", level)
		}
	}
}

func TestScenarioCheckForGraphQL(t *testing.T) {
	t.Parallel()
	dir, _ := graphServed(t, true)
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\nextends: baseline\nstate: "
	for state, want := range map[string]string{
		"{ team: [{ key: acme/team-1, merge: { kind: SECRET } }], thing: [{ object: { id: b } }] }": "",
		"{ org: [{ key: acme, merge: { plan: null } }] }":                                           "",
		"{ team: [{ key: acme/team-1, merge: { kind: OTHER } }] }":                                  "kind",
		"{ org: [{ key: acme, merge: { login: null } }] }":                                          "login",
		"{ org: [{ key: acme, merge: { size: 1 } }] }":                                              "size",
		"{ team: [{ key: acme/none, merge: { kind: OPEN } }] }":                                     "none",
	} {
		file := filepath.Join(t.TempDir(), "x.yaml")
		if err := os.WriteFile(file, []byte(head+state+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := harness("scenario", "check", "--contract", dir, file)
		if (code == 0) != (want == "") || code > 1 || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit code %d with %s", state, code, stderr)
		}
	}
}

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// No GraphQL schema can say where an API key goes, and some of REST do not. A plan with one can be built, and nothing runs
// before a person wrote the header.
func TestAnAPIKeyThatNoSpecificationPlaces(t *testing.T) {
	t.Parallel()
	key := []string{"{ kind: bearer, configKeys: [token] }", "{ kind: bearer, configKeys: [token] }, { kind: api-key, configKeys: [token] }"}
	for name, spec := range map[string][]string{"graphql": append(slices.Clone(graphChanges), key...), "rest": key, "rest with a token": key} {
		text := map[string]string{"graphql": thingsSchema, "rest": smallSpec, "rest with a token": strings.Replace(smallSpec, "components:", "security: [{ token: [] }]\ncomponents:\n  securitySchemes: { token: { type: http, scheme: bearer } }", 1)}[name]
		plan, online := smallPlan(t, text, spec...)
		root, out := pluginRepo(t), new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdin: strings.NewReader(""), stdout: out, stderr: out, transport: online, patience: time.Millisecond}
		if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil {
			t.Errorf("%s: the check of the plan: %v", name, err)
			continue
		}
		if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
			t.Errorf("%s: init: %v", name, err)
			continue
		}
		const wants = `harness.yaml: apiKeyHeaders still has what harness init emulator wrote`
		if _, last, _ := strings.Cut(out.String(), "harness: wrote "); !strings.Contains(last, wants) || !strings.Contains(last, `{ X-Api-Key: "" }`) {
			t.Errorf("%s: the last lines are %s", name, last)
		}
		dir := filepath.Join(root, "emulator")
		starts := func() (refused int) {
			for _, args := range [][]string{{"scope", "check", "--dir", dir}, {"run", "--contract", dir, "--upstream", "http://127.0.0.1:1", "--creds", "none", "--out", filepath.Join(t.TempDir(), "out"), "--", "true"}} {
				if err := run(args, e); err != nil && strings.Contains(err.Error(), wants) && strings.Contains(err.Error(), `{ X-Api-Key: "" }`) {
					refused++
				}
			}
			return refused
		}
		if n := starts(); n != 2 {
			t.Errorf("%s: with the line that init wrote %d of 2 were refused", name, n)
		}
		config := filepath.Join(dir, "harness.yaml")
		data, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("No specification says it: write the")) {
			t.Errorf("%s: %s", name, data)
		}
		if err := os.WriteFile(config, bytes.Replace(data, []byte(contract.KeyHeaderToWrite), []byte("X-Vendor-Key"), 1), 0o644); err != nil {
			t.Fatal(err)
		}
		if n := starts(); n != 0 {
			t.Errorf("%s: with the header %d of 2 were refused", name, n)
		}
	}
}

// Every field that the comment in handlers.go lists can have a resolver. That of an interface has none: each of its types
// has one.
func TestTheResolversThatInitLists(t *testing.T) {
	t.Parallel()
	const schema = `type Query { account(slug: String!): Account }
interface Account { id: ID!, members: Members!, parent: Account }
type Collective implements Account { id: ID!, members: Members!, parent: Account, balance: Balance! }
type Individual implements Account { id: ID!, members: Members!, parent: Account }
type Members { nodes: [Member!]! }
type Member { id: ID!, account: Account }
type Balance { value: Int! }
`
	const fields = "[Query.account, Account.members, Members.nodes, Member.account, Collective.members]"
	plan, online := smallPlan(t, schema, append(slices.Clone(graphChanges), "id: Query.things, fields: [Query.things]", "id: Query.account, fields: "+strings.Replace(fields, "Query.account, ", "", 1),
		"pagination: graphql-connection", "pagination: none", "from: [Query.things]", "from: [Query.account]")...)
	root, out := pluginRepo(t), new(output)
	if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."},
		env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: out, stderr: out, transport: online}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_, list, _ := strings.Cut(contents(t, root)["emulator/handlers/handlers.go"], "with s.Field,")
	var listed []string
	for line := range strings.SplitSeq(list, "\n") {
		if one, is := strings.CutPrefix(line, "//\t"); is {
			field, _, _ := strings.Cut(one, "\t")
			listed = append(listed, field)
		}
	}
	if want := []string{"Query.account", "Collective.members", "Individual.members", "Members.nodes", "Member.account"}; !slices.Equal(listed, want) {
		t.Errorf("got %q, want %q", listed, want)
	}
	s, err := kit.New(os.DirFS(filepath.Join(root, "emulator")))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range listed { // it panics for one that it does not take
		s.Field(field, func(*kit.Request, kit.Object, map[string]any) (any, error) { return nil, nil })
	}
}

// The plan that docs/graphql.md shows is one that can be built, and its file is what the hash says.
func TestThePlanOfTheDocs(t *testing.T) {
	t.Parallel()
	const schema = `type Query { organization(login: String!): Organization }
type Organization { login: String!, teams(first: Int, after: String): TeamConnection! }
type TeamConnection { nodes: [Team!]!, pageInfo: PageInfo!, totalCount: Int! }
type Team { slug: String!, privacy: String!, members(first: Int, after: String): UserConnection! }
type UserConnection { nodes: [User!]!, pageInfo: PageInfo! }
type User { login: String! }
type PageInfo { hasNextPage: Boolean!, endCursor: String }
`
	page, err := os.ReadFile("../../docs/graphql.md")
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(page), "```yaml\napiVersion: plugins.ccf.dev/")
	text, _, _ = strings.Cut(text, "```\n")
	plan := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(plan, []byte("apiVersion: plugins.ccf.dev/"+text), 0o644); err != nil {
		t.Fatal(err)
	}
	root, out := pluginRepo(t), new(output)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: out, stderr: out, transport: web{vendorRepo + "schema.graphql": schema, vendorRepo + "LICENSE": exampleLicence}}
	if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-teams", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if handlers := contents(t, root)["emulator/handlers/handlers.go"]; !strings.Contains(handlers, "//\tOrganization.teams\n//\tTeam.members\n") {
		t.Errorf("got %s", handlers)
	}
}

// Nothing can check the pages of GraphQL but for connections, so a plan with others is refused before it is built.
func TestAPlanWithPagesThatNothingChecks(t *testing.T) {
	t.Parallel()
	plan, online := smallPlan(t, thingsSchema, append(slices.Clone(graphChanges), "pagination: graphql-connection", "pagination: page-param")...)
	err := run([]string{"scope", "check", "--manifest", plan}, env{ctx: t.Context(), stdout: io.Discard, stderr: io.Discard, transport: online})
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "Query.things has the pagination page-param") || !strings.Contains(err.Error(), "write pagination: none") {
		t.Errorf("exit code %d, %v", exitCode(err), err)
	}
}

// A list with limit and offset is no connection. Without a line in the scope nobody can ask for it, and the check says so.
func TestAListWithNothingBelowIt(t *testing.T) {
	t.Parallel()
	const schema = `
type Query { things(limit: Int, offset: Int): ThingCollection! }
type ThingCollection { limit: Int, offset: Int, totalCount: Int, nodes: [Thing] }
type Thing { name: String!, size: Int, parts: [Part] }
type Part { name: String }
`
	const note = "harness: note: Query.things: nothing under fields is of ThingCollection, so its list is not in the scope: list ThingCollection.nodes too when the plugin reads it\n"
	for fields, want := range map[string]int{"Query.things": 1, "ThingCollection.nodes": 0} {
		changes := slices.Clone(graphChanges)
		for i, c := range changes {
			changes[i] = strings.ReplaceAll(strings.ReplaceAll(c, "fields: [Query.things]", "fields: ["+fields+"]"), "graphql-connection", "none")
		}
		plan, online := smallPlan(t, schema, changes...)
		root, out := pluginRepo(t), new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: out, stderr: out, transport: online}
		if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil || strings.Count(out.String(), note) != want {
			t.Errorf("%s: the plan: %v, %s", fields, err, out)
		}
		if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
			t.Errorf("%s: init: %v", fields, err)
			continue
		}
		out = new(output)
		e.stdout, e.stderr = out, out
		if err := run([]string{"scope", "check", "--dir", filepath.Join(root, "emulator")}, e); err != nil || strings.Count(out.String(), note) != want {
			t.Errorf("%s: the folder: %v, %s", fields, err, out)
		}
	}
}

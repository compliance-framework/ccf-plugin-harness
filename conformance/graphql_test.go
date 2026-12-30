package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// graphHandlers answer the made-up vendor of GraphQL, with other resolvers for some fields.
func graphHandlers(others map[string]kit.Resolver) func(*kit.Server) {
	return func(s *kit.Server) {
		for field, resolve := range map[string]kit.Resolver{"Query.org": orgOf, "Org.teams": teamsOf, "Team.members": membersOf} {
			if other := others[field]; other != nil {
				resolve = other
			}
			s.Field(field, resolve)
		}
	}
}

func orgOf(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
	o, ok := r.Store.Get("org", args["login"].(string))
	if !ok {
		return nil, kit.FieldError("Could not resolve to an Org with that login", nil)
	}
	return o, nil
}

func teamsOf(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
	return gql.Connection(slices.DeleteFunc(r.Store.List("team", org["login"].(string)), func(t kit.Object) bool { return args["kind"] != nil && args["kind"] != t["kind"] }), args)
}

func membersOf(r *kit.Request, team kit.Object, args map[string]any) (any, error) {
	return gql.Connection(r.Store.List("user", "acme/"+team["name"].(string)), args)
}

const orgQuery = `query($login: String!, $size: Int, $page: String, $kind: Kind) {
  o: org(login: $login) {
    name: login
    teams(first: $size, after: $page, kind: $kind) {
      edges { node { __typename id name kind members(first: 50) { nodes { login } } } }
      pageInfo { hasNextPage endCursor }
      totalCount
    }
  }
}`

const orgCases = `
  Query.org:
    params: { login: acme, Org.teams.kind: OPEN }
    expect: { resource: team, parent: acme, where: { kind: OPEN }, fields: { login: acme } }
    notFound: { login: no-such-org }
    paginate: { pageSize: 2, repeat: 5, resource: team }
`

// graphSuite is a suite for the made-up vendor, with a document in the place of a client.
func graphSuite(t *testing.T, cases string, call conformance.Call[caller], register func(*kit.Server), change ...func(*madeup.Vendor)) conformance.Suite[caller] {
	t.Helper()
	v := madeup.GraphQL()
	for _, c := range change {
		c(&v)
	}
	return ofVendor(t, v, cases, register, map[string]conformance.Call[caller]{"Query.org": call})
}

func ids(r *contract.ConformanceResult) string {
	var out, others []string
	for _, c := range r.Cases {
		if id, is := strings.CutPrefix(c.ID, "Query.org/"); is {
			out = append(out, id)
		} else {
			others = append(others, strings.TrimPrefix(c.ID, "Mutation.addTeam/"))
		}
	}
	slices.Sort(out)
	slices.Sort(others)
	return strings.Join(out, " ") + "; " + strings.Join(others, " ")
}

// membersNote is what a suite says of a list that hangs on the objects of a list and that nobody stores with them.
const membersNote = "/members: the emulator stores no such field of the team, so it was not compared; as in expect can say which one it is"

func TestGraphQLConformance(t *testing.T) {
	t.Parallel()
	add := func(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
		team := kit.Object{"id": kit.NodeID("team", "x"), "name": args["name"], "kind": args["kind"]}
		if err := r.Store.Put("team", args["org"].(string), team); err != nil {
			return nil, kit.FieldError("there is no such organization", nil)
		}
		return kit.Object{"team": team}, nil
	}
	s := graphSuite(t, orgCases+`
  Mutation.addTeam:
    params: { org: acme, name: new }
    notFound: { org: none }
    unchecked: { name: Any text is a name, kind: The answer has no kind }
`, conformance.Query[caller](orgQuery), func(s *kit.Server) { graphHandlers(nil)(s); s.Field("Mutation.addTeam", add) }, func(v *madeup.Vendor) {
		v.Faults = []string{contract.FaultServerError}
		v.Operations = append(v.Operations, contract.ScopeOperation{ID: "Mutation.addTeam", Use: contract.UseSeed, Fields: []string{"AddTeamPayload.team"}, Errors: []int{401}})
	})
	s.Bindings["Mutation.addTeam"] = conformance.Query[caller](`mutation($org: String!, $name: String!, $kind: Kind) { addTeam(org: $org, name: $name, kind: $kind) { team { name } } }`)
	r := isGreen(t, "a document", s)
	if got := ids(r); got != "effect/Org.teams.kind error/401 error/errors error/not-found fault/server-error invalid/Org.teams.after invalid/Org.teams.before invalid/Org.teams.first invalid/Org.teams.kind invalid/Org.teams.last invalid/Team.members.after invalid/Team.members.first invalid/login optional/Org.teams.kind paginated valid/bearer; error/401 error/errors error/not-found fault/server-error invalid/kind invalid/name invalid/org optional/kind valid/bearer" {
		t.Errorf("the cases are %s", got)
	}
	if got := strings.Join(r.Unused["Query.org"], " "); got != "Org.teams.last Org.teams.before Team.members.first Team.members.after" {
		t.Errorf("unused are %s", got)
	}
	told := false
	for _, c := range r.Cases {
		for _, note := range append(slices.Clone(c.Wary), c.Notes...) {
			told = told || note == membersNote
			if strings.Contains(note, "not compared") && !strings.Contains(note, "the binding gives no value") && !strings.HasPrefix(note, "/login: beside the list") && note != membersNote {
				t.Errorf("%s: %s", c.ID, note)
			}
		}
	}
	if !told {
		t.Error("nothing says that the members were not compared")
	}
}

// graphCall is a client's own call. It gives the number of errors beside the data.
func graphCall(ctx context.Context, c caller, document string, variables map[string]any, into any) (errs int, err error) {
	body, err := json.Marshal(map[string]any{"query": document, "variables": variables})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.GraphQLURL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Auth.Token)
	resp, err := c.Transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New("the vendor refuses")
	}
	var answer struct {
		Data   json.RawMessage
		Errors []any
	}
	if err := json.Unmarshal(data, &answer); err != nil {
		return 0, err
	}
	if len(answer.Data) > 0 {
		err = json.Unmarshal(answer.Data, into)
	}
	return len(answer.Errors), err
}

type orgAnswer struct {
	O *struct {
		Name  string `json:"name"`
		Teams struct {
			Edges []struct {
				Node struct {
					Typename string `json:"__typename"`
					ID       string `json:"id"`
					Name     string `json:"name"`
					Kind     string `json:"kind"`
					Members  struct {
						Nodes []struct {
							Login string `json:"login"`
						} `json:"nodes"`
					} `json:"members"`
				} `json:"node"`
			} `json:"edges"`
			PageInfo struct {
				HasNextPage bool   `json:"hasNextPage"`
				EndCursor   string `json:"endCursor"`
			} `json:"pageInfo"`
			TotalCount int `json:"totalCount"`
		} `json:"teams"`
	} `json:"o"`
}

// typedOrg is a binding with types. A lax client does not look at the errors.
func typedOrg(lax bool, change func(*orgAnswer)) conformance.Call[caller] {
	return func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		variables := map[string]any{"login": in.Value("login"), "size": in.Value("Org.teams.first"), "page": in.Value("Org.teams.after"), "kind": in.Value("Org.teams.kind")}
		var out orgAnswer
		errs, err := graphCall(ctx, c, orgQuery, variables, &out)
		if err != nil {
			return conformance.Output{}, err
		}
		if errs > 0 && !lax {
			return conformance.Output{}, errors.New("the answer has errors")
		}
		if out.O == nil {
			return conformance.Output{}, nil
		}
		if change != nil {
			change(&out)
		}
		return conformance.Out(out, conformance.NextPage(out.O.Teams.PageInfo)), nil
	}
}

func TestGraphQLConformanceFinds(t *testing.T) {
	t.Parallel()
	r := isGreen(t, "a client with types", graphSuite(t, orgCases, typedOrg(false, nil), graphHandlers(nil)))
	for _, c := range r.Cases {
		if c.ID == "Query.org/valid/bearer" && !strings.Contains(c.Reason, "no value was tried for Org.teams.last, Org.teams.before") {
			t.Errorf("got %q", c.Reason)
		}
	}
	changed := func(resolve kit.Resolver, change func(kit.Object)) kit.Resolver {
		return func(r *kit.Request, parent kit.Object, args map[string]any) (any, error) {
			v, err := resolve(r, parent, args)
			if err == nil {
				change(v.(kit.Object))
			}
			return v, err
		}
	}
	without := func(resolve kit.Resolver, name string) kit.Resolver {
		return func(r *kit.Request, parent kit.Object, args map[string]any) (any, error) {
			args[name] = nil
			return resolve(r, parent, args)
		}
	}
	document := conformance.Query[caller](orgQuery)
	inner := func(of func(*orgAnswer) any) conformance.Call[caller] {
		return func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
			out, err := typedOrg(false, nil)(ctx, c, in)
			if answer, ok := out.Value.(orgAnswer); ok {
				out.Value = of(&answer)
			}
			return out, err
		}
	}
	const differs = "the client reads something else than the answer has: /name"
	const other = differs + ". The answer has no such field there, and no other answer of the case has it with that value for the same object"
	const around = differs + ". The value fits what the answer has under o: conformance.Out takes it with the root field around it, such as struct{ O any }{value}"
	const taken = "the client takes an error with the status 200 for an answer"
	for name, tc := range map[string]struct {
		call   conformance.Call[caller]
		others map[string]kit.Resolver
		want   map[string]string // what the reason of each failing case begins with
	}{
		"a client that does not look at the errors": {typedOrg(true, nil), nil, map[string]string{"error/errors": taken, "error/not-found": taken}},
		"a client that reads something else": {typedOrg(false, func(o *orgAnswer) { o.O.Name = "x" }), nil, map[string]string{
			"valid/bearer": "the client reads something else than the answer has: /o/name", "paginated": "the client reads something else than the answer has: /o/name"}},
		"a value without the root field":       {inner(func(o *orgAnswer) any { return o.O }), nil, map[string]string{"valid/bearer": around, "paginated": around}},
		"a wrong value without the root field": {inner(func(o *orgAnswer) any { o.O.Name = "x"; return o.O }), nil, map[string]string{"valid/bearer": other, "paginated": other}},
		"a filter that is ignored": {document, map[string]kit.Resolver{"Org.teams": without(teamsOf, "kind")}, map[string]string{
			"valid/bearer": "the answer has 4 objects, and the emulator holds 3", "effect/Org.teams.kind": "the answer has the same objects without Org.teams.kind", "paginated": "the 3 pages that the client followed have 6 objects together, and the emulator holds 5"}},
		"a cursor that is ignored": {document, map[string]kit.Resolver{"Org.teams": without(teamsOf, "after")}, map[string]string{"paginated": "record "}},
		"one organization for all": {document, map[string]kit.Resolver{"Query.org": func(r *kit.Request, p kit.Object, _ map[string]any) (any, error) {
			return orgOf(r, p, map[string]any{"login": "acme"})
		}}, map[string]string{"error/not-found": "the answer has no error, and something in it that is not there"}},
		"a field that fails": {typedOrg(true, nil), map[string]kit.Resolver{"Org.teams": func(*kit.Request, kit.Object, map[string]any) (any, error) {
			return nil, kit.FieldError("no", nil)
		}}, map[string]string{"valid/bearer": taken, "paginated": taken, "error/errors": taken, "error/not-found": taken, "effect/Org.teams.kind": taken, "optional/Org.teams.kind": "the value OPEN is refused with an error with the status 200"}},
		"another count": {document, map[string]kit.Resolver{"Org.teams": changed(teamsOf, func(c kit.Object) { c["totalCount"] = 99 })}, map[string]string{
			"valid/bearer": "/teams.totalCount is not the number of objects, which is 3", "paginated": "/teams.totalCount is not the number of objects, which is 5"}},
		"another value": {document, map[string]kit.Resolver{"Org.teams": changed(teamsOf, func(c kit.Object) {
			for _, one := range c["edges"].([]any) {
				one.(map[string]any)["node"].(kit.Object)["name"] = "team-1"
			}
		})}, map[string]string{"valid/bearer": "what is stored is not what is read back: /name", "paginated": "what is stored is not what is read back: /name"}},
	} {
		fails, _, _ := failing(t, graphSuite(t, orgCases, tc.call, graphHandlers(tc.others)))
		for id, reason := range fails {
			if want := tc.want[strings.TrimPrefix(id, "Query.org/")]; want == "" || !strings.HasPrefix(reason, want) || want == other && reason != other {
				t.Errorf("%s: %s: got %q, want %q", name, id, reason, want)
			}
		}
		if len(fails) != len(tc.want) {
			t.Errorf("%s: %d cases fail, and not %d", name, len(fails), len(tc.want))
		}
	}
}

func TestGraphQLBindingsAndCases(t *testing.T) {
	t.Parallel()
	document := conformance.Query[caller](orgQuery)
	for name, tc := range map[string]struct {
		call  conformance.Call[caller]
		cases string
		id    string
		want  string
	}{
		"HTTP":              {conformance.HTTP[caller], orgCases, "valid/bearer", "the client made no call of the operation: the client has an error: GraphQL answers with what a document asks for"},
		"a wrong document":  {conformance.Query[caller](`{ org { login } }`), orgCases, "valid/bearer", "the client made no call of the operation: the client has an error: the document breaks GraphQL's rule ProvidedRequiredArguments"},
		"a wrong parameter": {document, strings.Replace(orgCases, "login: acme,", "login: acme, first: 1,", 1), "params/cases", "the specification does not allow these parameters, so nothing else was tried: first is no argument of Query.org"},
		"a wrong type":      {document, strings.Replace(orgCases, "Org.teams.kind: OPEN", "Org.teams.kind: SHUT", 1), "params/cases", "the specification does not allow these parameters"},
		"no list there":     {document, strings.Replace(orgCases, "fields:", "at: /owner, fields:", 1), "paginated", "no one connection with first and after is known to have the resource team"},
		"no effect":         {document, strings.Replace(orgCases, "    notFound: { login: no-such-org }\n", "", 1), "effect/login", "only one login was tried"},
		"another name":      {document, strings.Replace(orgCases, "fields:", "as: { name: id, kind: none }, fields:", 1), "valid/bearer", "what is stored is not what is read back: /name"},
		"nothing in common": {conformance.Query[caller](`query($login: String!) { org(login: $login) { teams(first: 9, kind: OPEN) { nodes { members { totalCount } } } login } }`), orgCases, "valid/bearer", "nothing that the answer has of the team is stored under the same name"},
	} {
		fails, _, _ := failing(t, graphSuite(t, tc.cases, tc.call, graphHandlers(nil)))
		if got := fails["Query.org/"+tc.id]; !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: got %q of %q, want %q", name, got, fails, tc.want)
		}
	}
	_, _, r := failing(t, graphSuite(t, strings.Replace(orgCases, "    notFound: { login: no-such-org }\n", "", 1), document, graphHandlers(nil)))
	for _, c := range r.Cases {
		if c.ID == "Query.org/valid/bearer" && !strings.Contains(c.Reason, "without notFound in cases.yaml the resolver is never asked for something that is not there") {
			t.Errorf("got %q", c.Reason)
		}
	}
	// Query is for GraphQL alone.
	v := thing("{ b: { type: http, scheme: bearer } }", "security: [{ b: [] }]")
	fails, _, _ := failing(t, ofVendor(t, v, "  getThing:\n    params: { id: a }\n", func(*kit.Server) {}, map[string]conformance.Call[caller]{"getThing": conformance.Query[caller]("{ x }")}))
	if got := fails["getThing/valid/bearer"]; !strings.Contains(got, "conformance.Query is for an operation of GraphQL") {
		t.Errorf("got %q", got)
	}
}

// An operation can have several connections. The type of a resource says which one is meant, and each has a case of its own
// for its pages.
func TestTwoConnections(t *testing.T) {
	t.Parallel()
	suite := graphSuite(t, orgCases, conformance.Query[caller](`query($login: String!, $size: Int, $page: String, $kind: Kind, $guests: Int, $next: String) {
  org(login: $login) {
    login
    teams(first: $size, after: $page, kind: $kind) { nodes { id name members(first: 50) { nodes { login } } } pageInfo { hasNextPage endCursor } }
    guests(first: $guests, after: $next) { nodes { id login } pageInfo { hasNextPage endCursor } }
  }
}`), func(s *kit.Server) {
		graphHandlers(nil)(s)
		s.Field("Org.guests", func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
			return gql.Connection(r.Store.List("user", org["login"].(string)+"/team-1"), args)
		})
	}, func(v *madeup.Vendor) { v.Operations[0].Fields = append(v.Operations[0].Fields, "Org.guests") })
	suite.Cases.(fstest.MapFS)["cases/guests.yaml"] = &fstest.MapFile{Data: []byte(`apiVersion: harness.ccf.dev/v1alpha1
kind: ConformanceCases
operations:
  Query.org:
    params: { login: acme }
    expect: { resource: user, parent: acme/team-1 }
    paginate: { pageSize: 2, repeat: 5, resource: user }
`)}
	r := isGreen(t, "two connections", suite)
	if got := ids(r); !strings.Contains(got, "paginated paginated/guests") {
		t.Errorf("the cases are %s", got)
	}
	if got := strings.Join(r.Unused["Query.org"], " "); strings.Contains(got, "guests") {
		t.Errorf("unused are %s", got)
	}
}

// A list in the items of another has pages of its own: the binding goes through those of the first team.
func TestAListInAList(t *testing.T) {
	t.Parallel()
	const cases = `
  Query.org:
    params: { login: acme, Team.members.first: 50 }
    expect: { resource: user, parent: acme/team-1, at: /teams/nodes/0/members/nodes }
    notFound: { login: no-such-org }
    paginate: { pageSize: 2, repeat: 5, resource: user }
`
	call := conformance.Query[caller](`query($login: String!, $n: Int, $m: String) {
  org(login: $login) { teams(first: 1) { nodes { name members(first: $n, after: $m) { nodes { login } pageInfo { hasNextPage endCursor } } } } }
}`)
	if got := ids(isGreen(t, "a list in a list", graphSuite(t, cases, call, graphHandlers(nil)))); !strings.Contains(got, "paginated") {
		t.Errorf("the cases are %s", got)
	}
	members := func(change func(args map[string]any), found func([]kit.Object) []kit.Object) map[string]kit.Resolver {
		return map[string]kit.Resolver{"Team.members": func(r *kit.Request, team kit.Object, args map[string]any) (any, error) {
			change(args)
			return gql.Connection(found(r.Store.List("user", "acme/"+team["name"].(string))), args)
		}}
	}
	all := func(l []kit.Object) []kit.Object { return l }
	for name, tc := range map[string]struct {
		others map[string]kit.Resolver
		id     string
		want   string
	}{
		"a cursor that is ignored": {members(func(args map[string]any) { args["after"] = nil }, all), "paginated", "res.pagination at /data/org/teams/nodes/0/members"},
		"no members":               {members(func(map[string]any) {}, func([]kit.Object) []kit.Object { return nil }), "valid/bearer", "the answer has 0 objects, and the emulator holds 3"},
	} {
		fails, _, _ := failing(t, graphSuite(t, cases, call, graphHandlers(tc.others)))
		if got := fails["Query.org/"+tc.id]; !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q of %q, want %q", name, got, fails, tc.want)
		}
	}
}

// Edges that say something else than the nodes beside them fail a suite, and so does a page that cannot be. What a query
// asks of the edges alone is told.
func TestEdgesBesideNodes(t *testing.T) {
	t.Parallel()
	query := func(edges string) conformance.Call[caller] {
		return conformance.Query[caller](strings.Replace(orgQuery, "edges { node { __typename id name kind members(first: 50) { nodes { login } } } }",
			"nodes { id name kind members(first: 50) { nodes { login } } } edges { "+edges+" }", 1))
	}
	call := conformance.Query[caller](`query($login: String!, $size: Int, $page: String, $kind: Kind) {
  org(login: $login) { login teams(first: $size, after: $page, kind: $kind) { nodes { id name kind members(first: 50) { nodes { login } } } edges { cursor node { id name } } pageInfo { hasNextPage hasPreviousPage startCursor endCursor } totalCount } }
}`)
	change := func(change func(c kit.Object)) map[string]kit.Resolver {
		return map[string]kit.Resolver{"Org.teams": func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
			v, err := teamsOf(r, org, args)
			if err == nil {
				change(v.(kit.Object))
			}
			return v, err
		}}
	}
	info := func(name string, v any) map[string]kit.Resolver {
		return change(func(c kit.Object) { c["pageInfo"].(map[string]any)[name] = v })
	}
	isGreen(t, "edges and nodes", graphSuite(t, orgCases, call, graphHandlers(nil)))
	for want, others := range map[string]map[string]kit.Resolver{
		"has other objects in edges than in nodes": change(func(c kit.Object) {
			for _, e := range c["edges"].([]any) {
				e.(map[string]any)["node"] = kit.Object{"id": "x", "name": "x"}
			}
		}),
		"has another startCursor than the cursor of the first edge": change(func(c kit.Object) {
			for _, e := range c["edges"].([]any) {
				e.(map[string]any)["cursor"] = "same"
			}
		}),
		"has another endCursor than the cursor of the last edge": info("endCursor", "x"),
		"has a previous page, and it is the first one":           info("hasPreviousPage", true),
	} {
		fails, _, _ := failing(t, graphSuite(t, orgCases, call, graphHandlers(others)))
		if got := fails["Query.org/valid/bearer"]; !strings.Contains(got, want) {
			t.Errorf("got %q of %q, want %q", got, fails, want)
		}
	}
	const only = "/teams/edges/node/members: the query asks for it in edges alone, and what stands there is held against the nodes only, so it was not compared"
	for edges, want := range map[string]bool{"cursor node { id members(first: 1) { totalCount } }": true, "node { id }": false} {
		r := isGreen(t, edges, graphSuite(t, orgCases, query(edges), graphHandlers(nil)))
		for _, c := range r.Cases {
			if c.ID == "Query.org/valid/bearer" && slices.Contains(c.Wary, only) != want {
				t.Errorf("%s: got %q", edges, c.Wary)
			}
		}
	}
}

// A vendor can answer with a null for what is not there, and the plugin has to look for it.
func TestANullForWhatIsNotThere(t *testing.T) {
	t.Parallel()
	null := map[string]kit.Resolver{"Query.org": func(r *kit.Request, p kit.Object, args map[string]any) (any, error) {
		if o, err := orgOf(r, p, args); err == nil {
			return o, nil
		}
		return nil, nil
	}}
	r := isGreen(t, "a null", graphSuite(t, orgCases, conformance.Query[caller](orgQuery), graphHandlers(null)))
	for _, c := range r.Cases {
		if c.ID == "Query.org/error/not-found" && !strings.Contains(c.Reason, "the answer is null, and the client has no error") {
			t.Errorf("got %q", c.Reason)
		}
	}
}

// A vendor can have both, and one store for them. The two do not call a field the same.
func TestAVendorWithBothAPIs(t *testing.T) {
	t.Parallel()
	v := madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
security: [{ b: [] }]
paths:
  /orgs/{org}:
    get:
      operationId: getOrg
      parameters: [{ name: org, in: path, required: true, schema: { type: string } }]
      responses:
        "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Org" } } } }
        "401": { description: no }
        "404": { description: no }
components:
  securitySchemes: { b: { type: http, scheme: bearer } }
  schemas: { Org: { type: object, required: [login, id, node_id], properties: { login: { type: string }, id: { type: integer }, node_id: { type: string }, plan: { type: string } } } }
`, GraphQL: madeup.Schema,
		Operations: []contract.ScopeOperation{{ID: "getOrg"}, {ID: "Query.org", Errors: []int{401}}},
		More:       "resources: [{ name: org, schema: \"#/components/schemas/Org\", key: [login] }]\n",
		Baseline:   "{ org: [{ object: { login: acme, id: { $id: acme }, node_id: { $id: acme }, plan: pro } }, { object: { login: other, id: 1, node_id: { $id: other }, plan: free } }] }",
	}
	register := func(s *kit.Server) {
		s.Handle("getOrg", func(r *kit.Request) (*kit.Response, error) {
			if o, ok := r.Store.Get("org", r.Path["org"]); ok {
				return kit.JSON(http.StatusOK, o), nil
			}
			return nil, kit.NotFound()
		})
		s.Field("Query.org", func(r *kit.Request, p kit.Object, args map[string]any) (any, error) {
			o, err := orgOf(r, p, args)
			if err == nil {
				o.(kit.Object)["id"] = o.(kit.Object)["node_id"]
			}
			return o, err
		})
	}
	cases := func(as string) string {
		return `
  getOrg: { params: { org: acme }, expect: { resource: org, key: acme }, notFound: { org: no } }
  Query.org: { params: { login: acme }, expect: { resource: org, key: acme` + as + ` }, notFound: { login: no } }
`
	}
	calls := map[string]conformance.Call[caller]{"Query.org": conformance.Query[caller](`query($l: String!) { org(login: $l) { login id plan } }`)}
	suite := ofVendor(t, v, cases(", as: { id: node_id }"), register, calls)
	suite.Cases.(fstest.MapFS)["cases/rest.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  getOrg: { params: { org: other }, expect: { resource: org, key: other } }\n  Query.org: { params: { login: other }, expect: { resource: org, key: other, as: { id: node_id } } }\n")}
	suite.Cases.(fstest.MapFS)["cases/one.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  getOrg: { params: { org: other }, expect: { resource: org, key: other } }\n")} // which says nothing of the other
	both := isGreen(t, "both", suite)
	for _, c := range both.Cases {
		if strings.HasPrefix(c.ID, "getOrg") {
			continue
		}
		if strings.Contains(c.Reason, "without notFound") || strings.Contains(c.Reason, "query/") {
			t.Errorf("%s: %s", c.ID, c.Reason)
		}
	}
	fails, _, _ := failing(t, ofVendor(t, v, cases(""), register, calls))
	if fails, _, _ := failing(t, ofVendor(t, v, strings.Replace(cases(", as: { id: node_id }"), "key: acme }", "key: acme, as: { id: node_id } }", 1), register, calls)); !strings.HasPrefix(fails["getOrg/valid/bearer"], "as in expect is for an operation of GraphQL") {
		t.Errorf("as for REST: got %q", fails)
	}
	if got := fails["Query.org/valid/bearer"]; len(fails) != 1 || got != "what is stored is not what is read back: /id" {
		t.Errorf("without as: got %q", fails)
	}
}

// At the level info no value of a request or an answer is in what a run writes, nor a name that the client made up.
func TestNoValueOfGraphQLAtInfo(t *testing.T) {
	t.Parallel()
	broken := map[string]kit.Resolver{"Org.teams": func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
		return nil, kit.FieldError("no teams for hidden-login", nil)
	}}
	call := conformance.Query[caller](strings.NewReplacer("o: org", "hiddenAlias: org", "$page", "$hiddenPage").Replace(orgQuery))
	dir := t.TempDir() + "/out"
	result, reasons, err := conformance.ExecuteAt(t.Context(), graphSuite(t, orgCases, call, graphHandlers(broken)), dir, report.Info)
	if err != nil {
		t.Fatal(err)
	}
	if result.Summary.Failed == 0 {
		t.Error("nothing fails")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(reasons, "\n")
	for _, e := range entries {
		data, err := os.ReadFile(dir + "/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		all += string(data)
	}
	for _, value := range []string{"hidden", "acme", "team-1", "no-such-org"} {
		if i := strings.Index(all, value); i >= 0 {
			t.Errorf("%s is in %s", value, all[max(0, i-200):min(len(all), i+100)])
		}
	}
}

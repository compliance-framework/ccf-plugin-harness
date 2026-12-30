package kit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func organization(r *Request, _ Object, args map[string]any) (any, error) {
	o, ok := r.Store.Get("org", args["login"].(string))
	if !ok {
		return nil, FieldError("Could not resolve to an Organization with the login of "+args["login"].(string), map[string]any{"type": "NOT_FOUND"})
	}
	return o, nil
}

// graphServer is an emulator of a vendor that has GraphQL alone.
func graphServer(t *testing.T, operations []contract.ScopeOperation, options ...Option) *Server {
	t.Helper()
	s, err := New(os.DirFS(madeup.Folder(t, madeup.GraphQL(operations...))), append(options, WithLogLevel(report.Info))...)
	if err != nil {
		t.Fatal(err)
	}
	knownToken = s.Creds().Bearer
	return s
}

// graph sends a document as a client does.
func graph(t *testing.T, h http.Handler, text string, variables map[string]any) (answer string, header http.Header) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"query": text, "variables": variables})
	if err != nil {
		t.Fatal(err)
	}
	w := send(t, h, "POST /graphql", string(body))
	if w.Code != http.StatusOK {
		t.Errorf("%s: status %d", text, w.Code)
	}
	return strings.TrimSpace(w.Body.String()), w.Header()
}

// A mutation that the plan does not seed with is a gap, also when the emulator has a resolver for it.
func TestAMutationThatNothingSeedsWith(t *testing.T) {
	for use, want := range map[contract.Use]string{contract.UseRead: "0 not-implemented; op=Mutation.dropTeam; fields=Mutation.dropTeam", contract.UseSeed: "1 "} {
		calls := 0
		s := graphServer(t, []contract.ScopeOperation{{ID: "Query.org"}, {ID: "Mutation.dropTeam", Use: use}})
		s.Field("Mutation.dropTeam", func(*Request, Object, map[string]any) (any, error) { calls++; return true, nil })
		_, header := graph(t, s.Handler(), `mutation { dropTeam(id: "x") }`, nil)
		if got := fmt.Sprint(calls, " ", header.Get(contract.GapHeader)); got != want {
			t.Errorf("%s: got %s, want %s", use, got, want)
		}
	}
}

func TestGraphQL(t *testing.T) {
	scope := []contract.ScopeOperation{
		{ID: "Query.org", Fields: []string{"Org.teams", "Org.owner"}, Errors: []int{401}}, {ID: "Query.node", Fields: []string{"Org.owner"}}, {ID: "Query.search"}, {ID: "Query.orgs"},
		{ID: "Mutation.addTeam", Use: contract.UseSeed, Fields: []string{"AddTeamPayload.team"}}, {ID: "Mutation.dropTeam"},
	}
	var log []string
	s := graphServer(t, scope, WithLog(func(line string) { log = append(log, line) }))
	s.Field("Query.org", organization)
	s.Field("Org.teams", func(r *Request, parent Object, args map[string]any) (any, error) {
		return gql.Connection(r.Store.List("team", parent["login"].(string)), args)
	})
	s.Field("Org.owner", func(_ *Request, parent Object, _ map[string]any) (any, error) {
		switch parent["login"] {
		case "acme":
			return nil, Forbidden()
		case "other":
			return nil, errors.New("no hahaha")
		}
		panic("no hahaha")
	})
	s.Field("Query.search", func(_ *Request, _ Object, args map[string]any) (any, error) {
		if args["text"] == nil {
			return []Object{{"login": "x"}}, nil
		}
		return []Object{{"__typename": "User", "login": func() {}}}, nil
	})
	s.Field("Mutation.addTeam", func(r *Request, _ Object, args map[string]any) (any, error) {
		team := Object{"id": NodeID("team", "x"), "name": args["name"], "kind": args["kind"]}
		if err := r.Store.Put("team", args["org"].(string), team); err != nil {
			return nil, err
		}
		if args["name"] == "refused" {
			return nil, Forbidden()
		}
		return Object{"team": team}, nil
	})
	h := s.Handler()
	id := NodeID("org", "acme")
	for _, tc := range []struct{ name, query, want, gap, broken string }{
		{"objects and pages", `{ org(login: "acme") { login plan teams(first: 1) { nodes { name kind } totalCount pageInfo { hasNextPage } } } }`, `{"data":{"org":{"login":"acme","plan":"pro","teams":{"nodes":[{"kind":"OPEN","name":"team-1"}],"pageInfo":{"hasNextPage":true},"totalCount":4}}}}`, "", ""},
		{"a cursor from nowhere", `{ org(login: "acme") { login teams(first: 1, after: "x") { totalCount } } }`, `{"data":{"org":null},"errors":[{"message":"the cursor is not one that this list gave","path":["org","teams"]}]}`, "", ""},
		{"an error of the vendor", `{ org(login: "none") { login } }`, `{"data":{"org":null},"errors":[{"message":"Could not resolve to an Organization with the login of none","path":["org"],"type":"NOT_FOUND"}]}`, "", ""},
		{"a refusal of one field", `{ org(login: "acme") { login owner { login } } }`, `{"data":{"org":{"login":"acme","owner":null}},"errors":[{"message":"Forbidden","path":["org","owner"]}]}`, "", ""},
		{"a null of the store", `{ org(login: "other") { plan createdAt } }`, `{"data":{"org":{"createdAt":null,"plan":null}}}`, "", ""},

		{"a node", `{ node(id: "` + id + `") { __typename id ... on Org { login } } }`, `{"data":{"node":{"__typename":"Org","id":"` + id + `","login":"acme"}}}`, "", ""},
		{"no such node", `{ node(id: "x") { id } }`, `{"data":{"node":null},"errors":[{"message":"Could not resolve to a node with that id","path":["node"]}]}`, "", ""},

		{"a mutation", `mutation { addTeam(org: "acme", name: "new") { team { name kind } } }`, `{"data":{"addTeam":{"team":{"kind":"OPEN","name":"new"}}}}`, "", ""},
		{"one that fails beside one that does not", `mutation { a: addTeam(org: "other", name: "one") { team { name } } b: addTeam(org: "other", name: "refused") { team { name } } }`, `{"data":{"a":{"team":{"name":"one"}},"b":null},"errors":[{"message":"Forbidden","path":["b"]}]}`, "", ""},
		{"what it left", `{ org(login: "other") { teams { nodes { name } } } }`, `{"data":{"org":{"teams":{"nodes":[{"name":"one"}]}}}}`, "", ""},
		{"a mutation that nothing seeds with", `mutation { dropTeam(id: "x") }`, `{"errors":[{"message":"Mutation.dropTeam is not implemented"}]}`, "not-implemented; op=Mutation.dropTeam; fields=Mutation.dropTeam", ""},

		{"no resolver", `{ orgs { totalCount } }`, `{"errors":[{"message":"Query.orgs is not implemented"}]}`, "not-implemented; op=Query.orgs; fields=Query.orgs", ""},
		{"a leaf that nothing has", `{ org(login: "acme") { avatar(size: 1) teams { nodes { id } } } }`, `{"errors":[{"message":"Org.avatar is not implemented"}]}`, "not-implemented; op=Query.org; fields=Org.avatar", ""},
		{"not in the scope", `{ org(login: "acme") { teams { nodes { members { totalCount } } } } version }`, `{"errors":[{"message":"Team.members is not implemented"}]}`, "not-implemented; op=Query.org+Query.version; fields=Team.members", ""},
		{"not in the scope at all", `{ version }`, `{"errors":[{"message":"Query.version is not implemented"}]}`, "not-implemented; op=Query.version", ""},

		{"not in the schema", `{ nothing }`, `{"errors":[{"message":"the schema has no Query.nothing"}]}`, "", ""},
		{"a wrong field", `{ org(login: "acme") { nothing } }`, `{"errors":[{"message":"body/query/1:24 breaks GraphQL's rule FieldsOnCorrectType"}]}`, "", ""},
	} {
		got, header := graph(t, h, tc.query, nil)
		if got != tc.want || header.Get(contract.GapHeader) != tc.gap || header.Get(contract.ErrorHeader) != tc.broken {
			t.Errorf("%s:\n got %s, gap %q, broken %q\nwant %s, gap %q", tc.name, got, header.Get(contract.GapHeader), header.Get(contract.ErrorHeader), tc.want, tc.gap)
		}
	}
	if len(log) > 0 {
		t.Errorf("the log says %q", log)
	}
	for text, want := range map[string]string{
		`{ org(login: "other") { owner { login } } }`:                 "error at kit/graphql_test.go:",
		`{ search { __typename } }`:                                   "typename at kit/graphql_test.go:",
		`{ search(text: "x") { ... on User { login } } }`:             "no-json",
		`mutation { addTeam(org: "none", name: "x") { __typename } }`: "error at kit/graphql_test.go:",
	} {
		log = nil
		body, _ := json.Marshal(map[string]any{"query": text})
		w := send(t, h, "POST /graphql", string(body))
		if got := w.Header().Get(contract.ErrorHeader); w.Code != http.StatusInternalServerError || !strings.HasPrefix(got, want) || decode(t, w)["message"] != "Server Error" {
			t.Errorf("%s: got %d %s with %q", text, w.Code, w.Body, got)
		}
		if all := strings.Join(log, "\n"); all == "" || strings.Contains(all, "hahaha") {
			t.Errorf("%s: the log says %q", text, all)
		}
	}
	if w := send(t, h, "GET /graphql", ""); w.Code != http.StatusNotFound {
		t.Errorf("a GET: %d", w.Code)
	}
	if w := send(t, h, "POST /graphql", `{"query": "{ org(login: \"acme\") { login } }"}`, "Authorization: Bearer no"); w.Code != http.StatusUnauthorized || decode(t, w)["message"] == nil {
		t.Errorf("a wrong token: %d %s", w.Code, w.Body)
	}
	if got, missing := s.missing(); strings.Join(got, " ") != "Mutation.addTeam Query.node Query.org Query.search" || strings.Join(missing, " ") != "Mutation.dropTeam Query.orgs" {
		t.Errorf("got %q, and missing %q", got, missing)
	}
}

func TestAPanicOfAResolver(t *testing.T) {
	s := graphServer(t, nil)
	s.Field("Query.org", func(*Request, Object, map[string]any) (any, error) { panic("x") })
	w := send(t, s.Handler(), "POST /graphql", `{"query": "{ org(login: \"acme\") { login } }"}`)
	if got := w.Header().Get(contract.ErrorHeader); w.Code != http.StatusInternalServerError || !strings.HasPrefix(got, "panic at kit/graphql_test.go:") {
		t.Errorf("got %d with %q", w.Code, got)
	}
}

// A handler of a GraphQL operation answers whole documents, and only those of this one operation.
func TestAHandlerOfGraphQL(t *testing.T) {
	s := graphServer(t, []contract.ScopeOperation{{ID: "Query.org"}, {ID: "Query.version"}})
	s.Handle("Query.org", func(r *Request) (*Response, error) {
		return JSON(http.StatusOK, map[string]any{"data": map[string]any{"org": nil, "asked": r.Body["query"]}}), nil
	})
	s.Field("Query.version", func(*Request, Object, map[string]any) (any, error) { return "1", nil })
	h := s.Handler()
	const alone = `{ org(login: "acme") { login } }`
	if got, _ := graph(t, h, alone, nil); got != `{"data":{"asked":"{ org(login: \"acme\") { login } }","org":null}}` {
		t.Errorf("got %s", got)
	}
	if got, header := graph(t, h, `{ org(login: "acme") { login } version }`, nil); header.Get(contract.GapHeader) != "not-implemented; op=Query.org+Query.version; fields=Query.org" {
		t.Errorf("beside another: got %s", got)
	}
}

func TestFieldRefusesMistakes(t *testing.T) {
	nothing := func(*Request, Object, map[string]any) (any, error) { return nil, nil }
	s := graphServer(t, nil)
	s.Field("Query.org", organization)
	for coordinate, want := range map[string]string{
		"Query.org":     "has a resolver already",
		"Query.version": "is no GraphQL field that the scope has",
		"Org.nothing":   "is no GraphQL field that the scope has",
		"Nothing.a":     "is no GraphQL field that the scope has",
		"Node.id":       "is a field of the interface Node, and the kit asks for one resolver for each type that it stands for: Org.id, Team.id, User.id",
		"Node.none":     "is no GraphQL field that the scope has",
		"Owner.id":      "is no GraphQL field that the scope has",
	} {
		func() {
			defer func() {
				if p, _ := recover().(string); !strings.Contains(p, want) {
					t.Errorf("%s: %q", coordinate, p)
				}
			}()
			s.Field(coordinate, nothing)
		}()
	}
	for name, register := range map[string]func(*Server){
		"has a resolver already": func(s *Server) { s.Field("Query.org", nothing); s.Handle("Query.org", noHandler) },
		"has a handler already":  func(s *Server) { s.Handle("Query.org", noHandler); s.Field("Query.org", nothing) },
	} {
		func() {
			defer func() {
				if p, _ := recover().(string); !strings.Contains(p, name) {
					t.Errorf("%s: %q", name, p)
				}
			}()
			register(graphServer(t, nil))
		}()
	}
}

func TestFaultsOfGraphQL(t *testing.T) {
	s := graphServer(t, []contract.ScopeOperation{{ID: "Query.org"}, {ID: "Query.version", Errors: []int{502}}})
	s.Field("Query.org", organization)
	s.Field("Query.version", func(*Request, Object, map[string]any) (any, error) { return "1", nil })
	h := s.Handler()
	const both = `{"query": "{ version org(login: \"acme\") { login } }"}`
	for name, tc := range map[string]struct {
		fault  string
		refuse string
		status [3]int
		header string
		body   string // of the second
	}{
		"errors":                   {`{"kind": "query-error", "op": "Query.org", "after": 1, "times": 1}`, "", [3]int{200, 200, 200}, "query-error", `{"data":null,"errors":[{"message":"Something went wrong while executing your query"}]}`},
		"errors for all":           {`{"kind": "query-error", "op": "*", "after": 1, "times": 1}`, "", [3]int{200, 200, 200}, "query-error", `{"data":null,"errors":[{"message":"Something went wrong while executing your query"}]}`},
		"a status":                 {`{"kind": "server-error", "op": "Query.version", "after": 1, "times": 1, "status": 502}`, "", [3]int{200, 502, 200}, "server-error", `{"message":"Bad Gateway"}`},
		"a status nobody lists":    {`{"kind": "server-error", "op": "Query.org", "status": 502}`, "Query.org does not list the status 502, and the scope does not list the fault", [3]int{}, "", ""},
		"of no operation":          {`{"kind": "query-error", "op": "Query.nothing"}`, "Query.nothing is not in the scope", [3]int{}, "", ""},
		"with what is not its own": {`{"kind": "query-error", "op": "Query.org", "status": 500}`, "does not belong to query-error", [3]int{}, "", ""},
	} {
		w := send(t, h, "PUT /_emu/faults", `{"faults": [`+tc.fault+`]}`)
		if tc.refuse != "" {
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.refuse) {
				t.Errorf("%s: got %d %s", name, w.Code, w.Body)
			}
			continue
		}
		for i, want := range tc.status {
			w = send(t, h, "POST /graphql", both)
			if got := w.Header().Get(contract.FaultHeader); w.Code != want || (got != "") != (i == 1) || i == 1 && (got != tc.header || strings.TrimSpace(w.Body.String()) != tc.body) {
				t.Errorf("%s: call %d: got %d %s, fault %q", name, i, w.Code, w.Body, got)
			}
		}
	}
	// It is for GraphQL alone.
	rest := newServer(t, nil)
	w := send(t, rest.Handler(), "PUT /_emu/faults", `{"faults": [{"kind": "query-error", "op": "orgs/get"}]}`)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "orgs/get is no GraphQL operation") {
		t.Errorf("for REST: %d %s", w.Code, w.Body)
	}
}

// What a scenario stores is held against the type that harness.yaml names.
func TestStoredObjectsOfAType(t *testing.T) {
	for name, tc := range map[string]struct{ state, want string }{
		"right":                             {`org: [{ object: { id: x, login: x, plan: null, seats: 2, owner: { login: x, id: x } } }]`, ""},
		"another type":                      {`org: [{ object: { __typename: Team, login: x } }]`, "state.org[0].__typename: is not the type of the object"},
		"no field":                          {`org: [{ object: { login: x, nothing: 1 } }]`, "state.org[0].nothing: is no field of Org"},
		"a wrong leaf":                      {`org: [{ object: { login: x, seats: many } }]`, "state.org[0].seats: is no Int"},
		"a null":                            {`org: [{ object: { login: x, seats: null } }]`, "state.org[0].seats: must not be null"},
		"an object below":                   {`org: [{ object: { login: x, owner: { seats: 1 } } }]`, "state.org[0].owner.seats: is no field of User"},
		"a text for one":                    {`org: [{ object: { login: x, owner: x } }]`, "state.org[0].owner: must be an object"},
		"a wrong enum":                      {`team: [{ parent: acme, object: { name: x, kind: x } }]`, "state.team[0].kind: is not a value of Kind"},
		"a list":                            {`org: [{ object: { login: x, teams: { nodes: [{ name: 1 }] } } }]`, "state.org[0].teams.nodes.0.name: is no String"},
		"no list":                           {`org: [{ object: { login: x, teams: { nodes: { name: x } } } }]`, "state.org[0].teams.nodes: must be a list"},
		"merged with a null":                {`org: [{ key: acme, merge: { plan: null } }]`, ""},
		"merged with a null that cannot be": {`org: [{ key: acme, merge: { seats: null } }]`, ""},
	} {
		v := madeup.GraphQL(contract.ScopeOperation{ID: "Query.org", Fields: []string{"Org.teams", "Org.owner"}})
		err := CheckScenario(os.DirFS(madeup.Folder(t, v)), "x.yaml", []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: x }\nextends: baseline\nstate: { "+tc.state+" }\n"))
		if (err == nil) != (tc.want == "") || err != nil && !strings.HasSuffix(err.Error(), tc.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	s := graphServer(t, nil)
	s.Field("Query.org", organization)
	h := s.Handler()
	if w := send(t, h, "POST /_emu/seed", `{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "Scenario", "metadata": {"name": "x", "description": "x"}, "extends": "baseline", "state": {"org": [{"key": "acme", "merge": {"plan": null, "seats": null}}]}}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// The null is there, and what cannot be null is gone.
	if got, _ := graph(t, h, `{ org(login: "acme") { plan } }`, nil); got != `{"data":{"org":{"plan":null}}}` {
		t.Errorf("got %s", got)
	}
	if got, header := graph(t, h, `{ org(login: "acme") { seats } }`, nil); header.Get(contract.GapHeader) != "not-implemented; op=Query.org; fields=Org.seats" {
		t.Errorf("got %s", got)
	}
}

// A panic inside the kit has the place of the resolver that led there, if it has one: a method of a value has none.
func TestAPanicBelowAResolver(t *testing.T) {
	s := graphServer(t, nil)
	if _, _, broken := s.resolved(s.node, &Request{}, gql.Field{}); broken == nil || broken.Error() != "panic" {
		t.Errorf("got %v", broken)
	}
}

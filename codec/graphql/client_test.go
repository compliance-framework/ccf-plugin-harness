package graphql

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func document(t *testing.T, req *codec.Request) string {
	t.Helper()
	var body struct {
		Query     string
		Variables map[string]any
	}
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatal(err)
	}
	return body.Query + " with " + jsonOf(t, body.Variables)
}

func TestParams(t *testing.T) {
	c := standard(t)
	var names []string
	byName := map[string]codec.Param{}
	for _, p := range c.Params("Query.shop") {
		names, byName[p.Name] = append(names, p.Name), p
	}
	if got := strings.Join(names, " "); got != "name country Shop.goods.first Shop.goods.after Shop.goods.last Shop.goods.before Shop.goods.order Shop.people.first Shop.people.after" {
		t.Errorf("got %s", got)
	}
	for name, want := range map[string]string{
		"name":             `{name body/variables true [] [true] []}`,
		"country":          `{country body/variables false [NL BR] [NO_SUCH_VALUE] []}`,
		"Shop.goods.first": `{Shop.goods.first body/variables false [] [no number] []}`,
		"Shop.goods.order": `{Shop.goods.order body/variables false [] [no object] []}`,
	} {
		if got := fmt.Sprint(byName[name]); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
	// A scope can list the root's field among the fields, and it has its arguments once.
	itself := op("Query.shop")
	itself.Fields = []string{"Root.shop", "Shop.goods"}
	listed := newCodec(t, []byte("schema { query: Root }\ntype Root { shop(name: String!): Shop }\ntype Shop { goods(first: Int): Int }\n"), itself)
	if got := listed.Params("Query.shop"); len(got) != 2 || got[0].Name != "name" || got[1].Name != "Shop.goods.first" {
		t.Errorf("a root's field that is listed: got %v", got)
	}
	// Every wrong value is one, and every right one is none.
	other := newCodec(t, []byte("scalar Time\nenum E { A B }\ntype Query { a(ids: [ID!], yes: Boolean, es: [[E]], at: Time, f: Float, n: Int! = 1): Int }\n"), op("Query.a"))
	for c, id := range map[*Codec]string{c: "Query.shop", other: "Query.a"} {
		for _, p := range c.Params(id) {
			for _, list := range []struct {
				values []any
				wrong  bool
			}{{p.Valid, false}, {p.Invalid, true}} {
				for _, v := range list.values {
					if got := c.Misfit(id, map[string]any{"name": "a", p.Name: v}); (len(got) > 0) != list.wrong && id == "Query.shop" {
						t.Errorf("%s: %v gives %q", p.Name, v, got)
					} else if got := c.Misfit(id, map[string]any{p.Name: v}); (len(got) > 0) != list.wrong && id == "Query.a" {
						t.Errorf("%s: %v gives %q", p.Name, v, got)
					}
				}
			}
		}
	}
	if got := fmt.Sprint(other.Params("Query.a")); got != "[{ids body/variables false [] [[true]] []} {yes body/variables false [true false] [no boolean] []} {es body/variables false [[[A]] [[B]]] [[[NO_SUCH_VALUE]]] []} {at body/variables false [] [] []} {f body/variables false [] [no number] []} {n body/variables false [] [no number] []}]" {
		t.Errorf("got %s", got)
	}
	if got := strings.Join(other.Untried("Query.a"), " "); got != "query/ids query/at query/f query/n" {
		t.Errorf("got %s", got)
	}
	if got := strings.Join(c.Untried("Query.shop"), " "); !strings.HasPrefix(got, "query/Shop.goods.first ") {
		t.Errorf("got %s", got)
	}
	if !c.Needs("Query.shop") || c.Needs("Query.search") || other.Needs("Query.a") || c.Params("Query.node") != nil {
		t.Error("what an operation needs is wrong")
	}
}

func TestBuild(t *testing.T) {
	c := standard(t)
	for name, tc := range map[string]struct {
		op     string
		params map[string]any
		want   string
		misfit string
	}{
		"the least":      {"Query.search", nil, `query  { search { __typename } } with {}`, ""},
		"of the root":    {"Query.shop", map[string]any{"name": "a", "country": "BR"}, `query ($name: String!, $country: Country) { shop(name: $name, country: $country) { __typename } } with {"country":"BR","name":"a"}`, ""},
		"of a field":     {"Query.shop", map[string]any{"name": "a", "Shop.goods.first": 2, "Shop.goods.after": "x"}, `query ($name: String!, $Shop_goods_first: Int, $Shop_goods_after: String) { shop(name: $name) { __typename ... on Shop { goods(first: $Shop_goods_first, after: $Shop_goods_after) { __typename } } } } with {"Shop_goods_after":"x","Shop_goods_first":2,"name":"a"}`, ""},
		"a mutation":     {"Mutation.close", map[string]any{"input": map[string]any{"shop": "1"}}, `mutation ($input: CloseInput!) { close(input: $input) { __typename } } with {"input":{"shop":"1"}}`, ""},
		"a missing one":  {"Query.shop", nil, "", "name is missing"},
		"an unknown one": {"Query.shop", map[string]any{"name": "a", "first": 1}, "", "first is no argument of Query.shop, nor of a field that the scope lists with it, such as Organization.teams.first"},
		"a wrong type":   {"Query.shop", map[string]any{"name": "a", "Shop.goods.first": "x"}, "", "Shop_goods_first is no Int"},
		"a wrong text":   {"Query.shop", map[string]any{"name": json.Number("5")}, "", "name is no String"},
	} {
		if tc.misfit != "" {
			if got := strings.Join(c.Misfit(tc.op, tc.params), "; "); !strings.HasPrefix(got, strings.Fields(tc.misfit)[0]+" ") || !strings.HasPrefix(got, tc.misfit) && !strings.Contains(tc.misfit, " is no ") {
				t.Errorf("%s: got %q, want %q", name, got, tc.misfit)
			}
			continue
		}
		req, err := c.Build(tc.op, tc.params)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := document(t, req); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
		if m := c.Identify(req); m.Op != tc.op || m.Status != codec.Scoped {
			t.Errorf("%s: it is %+v", name, m)
		}
		if got := c.Misfit(tc.op, tc.params); len(got) > 0 {
			t.Errorf("%s: does not fit: %q", name, got)
		}
		for param, want := range tc.params {
			if got, was := c.Sent(tc.op, req, param); !was || fmt.Sprint(got) != fmt.Sprint(want) && param != "input" {
				t.Errorf("%s: sends %v, %v as %s", name, got, was, param)
			}
		}
		if _, was := c.Sent(tc.op, req, "Shop.people.first"); was {
			t.Errorf("%s: sends what it does not have", name)
		}
	}
	if _, was := c.Sent("Query.search", post(`{ shop(name: "a") { id } search { __typename } }`), "name"); was {
		t.Error("the argument of another operation is taken for this one's")
	}
	if _, err := c.Build("Query.shop", map[string]any{"nothing": 1}); err == nil {
		t.Error("an argument that is not there is sent")
	}
	if _, err := c.Build("Query.node", nil); err == nil {
		t.Error("an operation that is not in the scope is built")
	}
}

// The way to a field leads through interfaces, unions and the pages of a connection, and what is on it keeps its own
// arguments.
func TestTheWayToAField(t *testing.T) {
	c := newCodec(t, []byte(`
type Query { any: U, loop: A }
union U = B | A
interface N { b(of: Int!): B }
type A implements N { b(of: Int!): B, a: A }
type B { all(first: Int, after: String): AC, s(size: Int): String }
type AC { edges: [AE], pageInfo: PageInfo! }
type AE { cursor: String!, node: A }
type PageInfo { endCursor: String, hasNextPage: Boolean! }
`), op("Query.any", "B.all", "A.b"), op("Query.loop", "A.a", "A.b"))
	params := map[string]any{"B.all.first": 1, "A.b.of": 2}
	req, err := c.Build("Query.any", params)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Identify(req); got.Status != codec.Scoped {
		t.Errorf("got %+v", got)
	}
	if _, _, problems := c.Prepare(req); len(problems) > 0 {
		t.Errorf("%s: %v", document(t, req), problems)
	}
	for name, want := range params {
		if got, was := c.Sent("Query.any", req, name); !was || got != want {
			t.Errorf("%s: %v, %v in %s", name, got, was, document(t, req))
		}
	}
	if c.Needs("Query.any") {
		t.Error("an argument of a field that nobody has to ask for is needed")
	}
	if got := c.PagingAt("Query.any", "/all/nodes"); got.Cursor != "" {
		t.Errorf("a union has no field: %+v", got)
	}
	if got := c.Places("Query.loop", "A", false); fmt.Sprint(got) != "[]" && got[0] != "" {
		t.Errorf("got %q", got)
	}
}

// Two fields on one way keep the arguments of what is on it, and a field that nothing leads to is told.
func TestTwoFieldsOnOneWay(t *testing.T) {
	c := newCodec(t, []byte("type Query { a: A, c: C }\ntype A { a(n: Int): A, b(n: Int): B, d(n: Int): B }\ntype B { b(n: Int): B, i: Int }\ntype C { x(n: Int): B }\n"), op("Query.a", "A.a", "A.b", "A.d", "B.b"), op("Query.c", "C.x"))
	req, err := c.Build("Query.a", map[string]any{"A.b.n": 1, "B.b.n": 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, problems := c.Prepare(req); len(problems) > 0 {
		t.Errorf("%s: %v", document(t, req), problems)
	}
	c.operations["Query.a"] = op("Query.a", "A.a", "A.b", "A.d", "B.b", "C.x") // which harness spec pin refuses
	if _, err := c.Build("Query.a", map[string]any{"C.x.n": 1}); err == nil || err.Error() != "the scope of Query.a has no way to C.x" {
		t.Errorf("got %v", err)
	}
	if got := c.Misfit("Query.a", map[string]any{"C.x.n": 1}); len(got) != 1 {
		t.Errorf("got %q", got)
	}
}

func TestDocument(t *testing.T) {
	c := standard(t)
	given := map[string]any{"name": "a", "Shop.goods.first": 2}
	var asked []string
	value := func(name string) (any, bool) {
		asked = append(asked, name)
		v, there := given[name]
		return v, there
	}
	req, err := c.Document("Query.shop", `query($n: String!, $f: Int, $c: String) { shop(name: $n) { goods(first: $f, after: $c, order: {by: NAME}) { nodes { sku } } } }`, value)
	if err != nil {
		t.Fatal(err)
	}
	if got := document(t, req); !strings.HasSuffix(got, ` with {"f":2,"n":"a"}`) {
		t.Errorf("got %s", got)
	}
	slices.Sort(asked)
	if got := strings.Join(asked, " "); got != "Shop.goods.after Shop.goods.first name" {
		t.Errorf("asked for %s", got)
	}
	for text, want := range map[string]string{
		`{ secret`:        "the text is no GraphQL document with one operation",
		`{ shop { id } }`: "the document breaks GraphQL's rule ProvidedRequiredArguments, at 1:3",
		`query($z: String) { shop(name: "a") { since(zone: $z) } }`:                            "the variable $z is no whole argument of Query.shop",
		`query($o: OrderBy!) { shop(name: "a") { goods(order: {by: $o}) { nodes { sku } } } }`: "the variable $o is no whole argument of Query.shop",
	} {
		if _, err := c.Document("Query.shop", text, value); err == nil || !strings.HasPrefix(said.Show(err.Error(), true), want) {
			t.Errorf("%s: got %v", text, err)
		}
	}
}

func TestPlaces(t *testing.T) {
	c := standard(t)
	for _, tc := range []struct {
		op, kind string
		list     bool
		want     string
	}{
		{"Query.shop", "Shop", false, `["","/owner"]`},
		{"Query.shop", "Person", false, `["/owner"]`},
		{"Query.shop", "Person", true, `["/people/nodes"]`},
		{"Query.shop", "Good", true, `["/goods/nodes"]`},
		{"Query.shop", "", true, `["/goods/nodes","/people/nodes"]`},
		{"Query.shop", "Box", false, `[]`},
		{"Query.search", "Shop", true, `[""]`},
		{"Mutation.close", "Shop", false, `["/shop"]`},
	} {
		if got := jsonOf(t, c.Places(tc.op, tc.kind, tc.list)); got != tc.want {
			t.Errorf("%s of %s: got %s, want %s", tc.kind, tc.op, got, tc.want)
		}
	}
	for place, want := range map[string]string{"/goods/nodes": "Shop.goods.after Shop.goods.first", "/people/nodes/0": "Shop.people.after Shop.people.first", "/people/nodes/0/x": " ", "/owner": " ", "/none/nodes": " ", "": " "} {
		if got := c.PagingAt("Query.shop", place); got.Cursor+" "+got.Size != want {
			t.Errorf("%s: got %+v", place, got)
		}
	}
	other := newCodec(t, []byte("type Query { all(first: Int, after: String): AC, some: AC }\ntype AC { edges: [AE], pageInfo: PageInfo! }\ntype AE { cursor: String!, node: A }\ntype A { i: Int }\ntype PageInfo { endCursor: String, hasNextPage: Boolean! }\n"), op("Query.all"), op("Query.some"))
	if got := other.PagingAt("Query.all", "/nodes"); got.Cursor != "after" || got.Size != "first" {
		t.Errorf("of the root: %+v", got)
	}
	// Of a list in a list the inner one counts, and what is no list of a connection has no pages.
	inner := newCodec(t, []byte("type Query { org: Org }\ntype Org { teams(first: Int, after: String): TC, bare: TC, tight: EC }\ntype EC { edges: [EE], pageInfo: PageInfo! }\ntype EE { cursor: String!, node: T }\ntype TC { nodes: [T], pageInfo: PageInfo! }\ntype T { users(first: Int, after: String): UC, some: UC, list: [U], lead: U }\ntype UC { nodes: [U], pageInfo: PageInfo! }\ntype U { i: Int }\ntype PageInfo { endCursor: String, hasNextPage: Boolean! }\n"),
		op("Query.org", "Org.teams", "Org.bare", "Org.tight", "T.users", "T.some", "T.list", "T.lead"))
	for place, want := range map[string]string{
		"/teams/nodes": "Org.teams.after", "/teams/nodes/0/users/nodes": "T.users.after", "/bare/nodes/0/users/nodes": "T.users.after", "/tight/nodes/0/users/nodes": "T.users.after",
		"/teams/nodes/0/some/nodes": "", "/teams/nodes/0/list": "", "/teams/nodes/0/lead": "", "/teams/nodes/0/users": "",
	} {
		if got := inner.PagingAt("Query.org", place); got.Cursor != want {
			t.Errorf("%s: got %+v, want %q", place, got, want)
		}
	}
	// An answer has no type in its places, so below an interface the operation has to have the field of one type only.
	node := func(fields ...string) *Codec {
		return newCodec(t, []byte("type Query { node: Node }\ninterface Node { id: ID }\ntype A implements Node { id: ID, users(first: Int, after: String): UC }\ntype B implements Node { id: ID, users(first: Int, after: String): UC }\ntype UC { nodes: [U], pageInfo: PageInfo! }\ntype U { i: Int, friends(first: Int, after: String): UC }\ntype PageInfo { endCursor: String, hasNextPage: Boolean! }\n"),
			op("Query.node", fields...))
	}
	for place, want := range map[string]string{"/users/nodes": "A.users.after A.users.first", "/users/nodes/0/friends/nodes": "U.friends.after U.friends.first", "/none/nodes": " "} {
		if got := node("A.users", "U.friends").PagingAt("Query.node", place); got.Cursor+" "+got.Size != want {
			t.Errorf("below an interface, %s: %+v", place, got)
		}
	}
	for name, c := range map[string]*Codec{"of two types": node("A.users", "B.users"), "not in the scope": node("B.id")} {
		if got := c.PagingAt("Query.node", "/users/nodes"); got.Cursor != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := other.PagingAt("Query.some", "/nodes"); got.Cursor != "" {
		t.Errorf("without arguments: %+v", got)
	}
	if got := jsonOf(t, other.Places("Query.all", "A", true)); got != `["/nodes"]` {
		t.Errorf("behind edges: %s", got)
	}
}

// What stands in edges and is not compared with the nodes is named, or nobody would know.
func TestLookNamesWhatOnlyEdgesHave(t *testing.T) {
	c := newCodec(t, []byte(`
type Query { all(first: Int): AC }
type AC { nodes: [A], edges: [AE], pageInfo: PageInfo! }
type AE { cursor: String!, node: A, role: String }
type A { i: Int, j: Int, all(first: Int): AC, b: A }
type PageInfo { startCursor: String, endCursor: String, hasNextPage: Boolean! }
`), op("Query.all", "A.all", "A.b"))
	for query, want := range map[string]string{
		`nodes { i } edges { node { x: i } }`:                                            "[]",
		`nodes { i } edges { cursor node { i } } pageInfo { startCursor endCursor }`:     "[]",
		`nodes { i } edges { cursor node { i } } pageInfo { endCursor }`:                 "[]",
		`nodes { i } edges { cursor node { i } } pageInfo { hasNextPage }`:               "[/edges/cursor]",
		`nodes { i } edges { __typename r: role node { i y: j } }`:                       "[/edges/role /edges/node/j]",
		`edges { role node { i } }`:                                                      "[/edges/role]",
		`nodes { i b { i } } edges { node { b { i j } } }`:                               "[/edges/node/b/j]",
		`nodes { all(first: 1) { nodes { i } } } edges { node { all { nodes { i } } } }`: "[/edges/node/all]",
		`nodes { b { all { edges { role } } } }`:                                         "[/nodes/b/all/edges/role]",
	} {
		view, err := c.Look("Query.all", post(`{ all { `+query+` } }`), []byte(`{"data": {"all": {}}}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(view.Apart); got != want {
			t.Errorf("%s: got %s, want %s", query, got, want)
		}
	}
}

func TestLook(t *testing.T) {
	c := standard(t)
	for name, tc := range map[string]struct{ query, body, want string }{
		"names":           {`{ x: shop(name: "a") { __typename i: id owner { ... on Person { n: name } ... on Shop { id } } } }`, `{"data": {"x": {"__typename": "Shop", "i": "1", "owner": {"id": "2"}}}}`, `{"id":"1","owner":{"id":"2"}} map[] 0`},
		"by the type":     {`{ search { __typename ... on Person { a: name } ... on Shop { b: id } } }`, `{"data": {"search": [{"__typename": "Shop", "b": "1"}, {"__typename": "Person", "a": "p"}, null]}}`, `[{"id":"1"},{"name":"p"},null] map[] 0`},
		"nodes":           {`{ shop(name: "a") { goods { nodes { sku } totalCount pageInfo { hasNextPage endCursor } } } }`, `{"data": {"shop": {"goods": {"nodes": [{"sku": "1"}], "totalCount": 2, "pageInfo": {"hasNextPage": true, "endCursor": "c"}}}}}`, `{"goods":{"nodes":[{"sku":"1"}],"totalCount":2}} map[Shop.goods.after:c] 0`},
		"edges":           {`{ shop(name: "a") { goods { edges { cursor node { sku } } pageInfo { hasNextPage endCursor } } } }`, `{"data": {"shop": {"goods": {"edges": [{"cursor": "c", "node": {"sku": "1"}}, null], "pageInfo": {"hasNextPage": false, "endCursor": "c"}}}}}`, `{"goods":{"nodes":[{"sku":"1"},null]}} map[] 0`},
		"both":            {`{ shop(name: "a") { goods { nodes { sku } edges { cursor } } } }`, `{"data": {"shop": {"goods": {"nodes": [{"sku": "1"}], "edges": [{"cursor": "c"}]}}}}`, `{"goods":{"nodes":[{"sku":"1"}]}} map[] 0`},
		"twice":           {`{ shop(name: "a") { since x: since(zone: "Z") } }`, `{"data": {"shop": {"since": "1", "x": "2"}}}`, `{"since":"1","x":"2"} map[] 0`},
		"another's field": {`{ search { __typename } shop(name: "a") { id } }`, `{"data": {"search": [], "shop": {"id": "1"}}}`, `{"id":"1"} map[] 0`},
		"errors":          {`{ shop(name: "a") { id } }`, `{"data": {"shop": null}, "errors": [{"message": "x"}, {"message": "y"}]}`, `null map[] 2`},
		"wrong errors":    {`{ shop(name: "a") { id } }`, `{"errors": 1}`, `null map[] 1`},
		"of a wrong call": {`{ shop { id } }`, `{"data": {"shop": {"id": "1"}}}`, `null map[] 0`},
	} {
		id := "Query.shop"
		if strings.HasPrefix(tc.query, "{ search { __typename ...") {
			id = "Query.search"
		}
		got, err := c.Look(id, post(tc.query), []byte(tc.body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if text := fmt.Sprint(jsonOf(t, got.Value), " ", got.Next, " ", got.Errors); text != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, text, tc.want)
		}
	}
	if _, err := c.Look("Query.shop", post(`{ shop(name: "a") { id } }`), []byte(`no`)); err == nil {
		t.Error("what is no JSON is an answer")
	}
}

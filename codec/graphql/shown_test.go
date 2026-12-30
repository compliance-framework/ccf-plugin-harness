package graphql

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Only a right answer without an error shows an operation, and only what it holds shows a field.
func TestShown(t *testing.T) {
	c := standard(t)
	const goods = `query($c: String) { shop(name: "a") { goods(after: $c) { nodes { sku } } owner { __typename } } search { __typename } }`
	all := `{"shop": {"goods": {"nodes": []}, "owner": {"__typename": "Person"}}, "search": []}`
	for name, tc := range map[string]struct {
		status int
		body   string
		cursor any
		want   string
	}{
		"everything":                {200, `{"data": ` + all + `}`, nil, "[Query.search Query.shop] [{Query.shop Shop.goods} {Query.shop Shop.owner}] [] 0"},
		"a page after the first":    {200, `{"data": ` + all + `}`, "x", "[Query.search Query.shop] [{Query.shop Shop.goods} {Query.shop Shop.owner}] [Query.shop] 0"},
		"a null for a field":        {200, `{"data": {"shop": {"goods": {"nodes": []}, "owner": null}, "search": []}}`, nil, "[Query.search Query.shop] [{Query.shop Shop.goods}] [] 0"},
		"a null in the way":         {200, `{"data": {"shop": null, "search": []}}`, nil, "[Query.search] [] [] 0"},
		"data beside an error":      {200, `{"data": ` + all + `, "errors": [{"message": "no"}, {"message": "no"}]}`, nil, "[] [] [] 2"},
		"an error alone":            {200, `{"errors": [{"message": "no"}, {"message": "no"}]}`, nil, "[] [] [] 2"},
		"an error of the transport": {401, `{"data": ` + all + `}`, nil, "[] [] [] 0"},
	} {
		req := post(goods, "variables", map[string]any{"c": tc.cursor})
		got := c.Shown(req, c.Identify(req), answer(tc.status, tc.body))
		slices.SortFunc(got.Fields, func(a, b codec.ShownField) int { return strings.Compare(a.Field, b.Field) })
		if s := fmt.Sprint(got.Ops, " ", got.Fields, " ", got.Paged, " ", got.Errors); s != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, s, tc.want)
		}
	}
}

// An answer says of each connection by itself whether there is more, and a request asks for the next page of each by itself.
func TestTheNextPageOfEachConnection(t *testing.T) {
	none := paged("Query.plain", "Shop.goods")
	none.Pagination = contract.PaginationNone
	c := newCodec(t, []byte(`type Query { shops(first: Int, after: String, last: Int, before: String): SC, shop: Shop, any: Has, plain: Shop }
interface Has { goods(first: Int, after: String): GC }
type Shop implements Has { goods(first: Int, after: String): GC }
type Yard implements Has { goods(first: Int, after: String): GC }
type SC { nodes: [Shop], pageInfo: PageInfo! }
type GC { nodes: [Good], pageInfo: PageInfo! }
type Good { sku: ID! }
type PageInfo { endCursor: String, startCursor: String, hasNextPage: Boolean!, hasPreviousPage: Boolean! }
`), paged("Query.shops", "Shop.goods"), paged("Query.shop", "Shop.goods"), paged("Query.any", "Has.goods"), none)
	const goods = `goods(first: 1) { nodes { sku } pageInfo { hasNextPage } }`
	full := func(more bool) string {
		return fmt.Sprintf(`{"nodes": [{"sku": "1"}], "pageInfo": {"hasNextPage": %v}}`, more)
	}
	for name, tc := range map[string]struct{ query, data, asks, more string }{
		"the root":                    {`{ shops(first: 1) { pageInfo { hasNextPage } } }`, `{"shops": {"pageInfo": {"hasNextPage": true}}}`, "[]", "[{Query.shops Query.shops}]"},
		"the last page":               {`{ shops(first: 1, after: "x") { pageInfo { hasNextPage } } }`, `{"shops": {"pageInfo": {"hasNextPage": false}}}`, "[Query.shops]", "[]"},
		"a list in a list":            {`{ shops(first: 1) { nodes { ` + goods + ` } pageInfo { hasNextPage } } }`, `{"shops": {"nodes": [{"goods": ` + full(false) + `}, {"goods": ` + full(true) + `}], "pageInfo": {"hasNextPage": false}}}`, "[]", "[{Query.shops Shop.goods}]"},
		"an inner one is asked for":   {`{ shop { goods(after: "x") { nodes { sku } } } }`, `{"shop": {"goods": {"nodes": []}}}`, "[Shop.goods]", "[]"},
		"under another name":          {`{ s: shop { g: ` + goods + ` } }`, `{"s": {"g": ` + full(true) + `}}`, "[]", "[{Query.shop Shop.goods}]"},
		"in a fragment":               {`query($c: String = "x") { shop { ...F } } fragment F on Shop { goods(after: $c) { nodes { sku } pageInfo { hasNextPage } } }`, `{"shop": {"goods": ` + full(true) + `}}`, "[Shop.goods]", "[{Query.shop Shop.goods}]"},
		"of an interface":             {`{ any { __typename ` + goods + ` } }`, `{"any": {"__typename": "Yard", "goods": ` + full(true) + `}}`, "[]", "[{Query.any Yard.goods}]"},
		"asked by an interface":       {`{ any { goods(after: "x") { nodes { sku } } } }`, `{"any": {"goods": {"nodes": []}}}`, "[Has.goods Shop.goods Yard.goods]", "[]"},
		"of a type that nobody tells": {`{ any { ` + goods + ` } }`, `{"any": {"goods": ` + full(true) + `}}`, "[]", "[{Query.any Shop.goods}]"},
		"backwards":                   {`{ shops(last: 1) { pageInfo { hasNextPage hasPreviousPage } } }`, `{"shops": {"pageInfo": {"hasNextPage": false, "hasPreviousPage": true}}}`, "[]", "[{Query.shops Query.shops}]"},
		"backwards, at the start":     {`{ shops(last: 1, before: "x") { pageInfo { hasNextPage hasPreviousPage } } }`, `{"shops": {"pageInfo": {"hasNextPage": true, "hasPreviousPage": false}}}`, "[Query.shops]", "[]"},
		"without pages in the plan":   {`{ plain { ` + goods + ` } }`, `{"plain": {"goods": ` + full(true) + `}}`, "[]", "[]"},
	} {
		req := post(tc.query)
		m := c.Identify(req)
		got := c.Shown(req, m, answer(200, `{"data": `+tc.data+`}`))
		var lists []string
		var next []codec.ShownField
		for _, one := range m.Pages {
			lists = append(lists, one.List)
		}
		for _, one := range got.Pages {
			if one := (codec.ShownField{Op: one.Op, Field: one.List}); !slices.Contains(next, one) && moreOf(got.Pages, one) {
				next = append(next, one)
			}
		}
		if asks, more := fmt.Sprint(lists), fmt.Sprint(next); asks != tc.asks || more != tc.more || m.NextPage != (tc.asks != "[]") {
			t.Errorf("%s: asks for %s, and more of %s; want %s and %s", name, asks, more, tc.asks, tc.more)
		}
	}
	// Whether there is more is said when the query asks for it, for one of the connections.
	for query, silent := range map[string]string{
		`{ shops(first: 1) { nodes { ` + goods + ` } } }`:                              "[]",
		`{ shops(first: 1) { nodes { goods(first: 1) { nodes { sku } } } } }`:          "[Query.shops]",
		`{ shops(first: 1) { nodes { goods(first: 1) { pageInfo { endCursor } } } } }`: "[Query.shops]",
		`{ shops(last: 1) { pageInfo { hasNextPage } } }`:                              "[Query.shops]",
		`{ shops(last: 1) { pageInfo { hasPreviousPage } } }`:                          "[]",
		`{ shop { __typename } }`:                                                      "[]",
		`{ plain { goods(first: 1) { nodes { sku } } } }`:                              "[]",
	} {
		req := post(query)
		all := `{"nodes": [{"sku": "1"}], "pageInfo": {"hasNextPage": false, "hasPreviousPage": false, "endCursor": "x"}}`
		data := `{"shops": {"nodes": [{"goods": ` + all + `}], "pageInfo": {"hasNextPage": false, "hasPreviousPage": false}}, "shop": {"__typename": "Shop"}, "plain": {"goods": ` + all + `}}`
		if got := c.Shown(req, c.Identify(req), answer(200, `{"data": `+data+`}`)); fmt.Sprint(got.Silent) != silent {
			t.Errorf("%s: silent are %v", query, got.Silent)
		}
	}
	// An answer with errors says nothing.
	req := post(`{ shops(first: 1) { pageInfo { hasNextPage } } }`)
	if got := c.Shown(req, c.Identify(req), answer(200, `{"data": {"shops": {"pageInfo": {"hasNextPage": true}}}, "errors": [{"message": "no"}]}`)); len(got.Pages) > 0 {
		t.Errorf("beside errors: %v", got.Pages)
	}
}

func moreOf(pages []codec.ShownPage, of codec.ShownField) bool {
	return slices.ContainsFunc(pages, func(p codec.ShownPage) bool { return p.More && p.Op == of.Op && p.List == of.Field })
}

// What an answer gives to go on with is what the next request says, for each connection by itself.
func TestTheCursorOfTheNextPage(t *testing.T) {
	c := newCodec(t, []byte(`type Query { shops: [Shop] }
type Shop { goods(first: Int, after: String, last: Int, before: String): GC }
type GC { nodes: [Good], edges: [GE], pageInfo: PageInfo! }
type GE { cursor: String!, node: Good }
type Good { sku: ID! }
type PageInfo { endCursor: String, startCursor: String, hasNextPage: Boolean!, hasPreviousPage: Boolean! }
`), paged("Query.shops", "Shop.goods"))
	const end, start = `{"hasNextPage": true, "endCursor": "e"}`, `{"hasPreviousPage": true, "startCursor": "s"}`
	for name, tc := range map[string]struct{ asks, has, next string }{
		"forwards":          {`first: 1) { pageInfo { hasNextPage endCursor } }`, `{"pageInfo": ` + end + `}`, `{"after":"e"}`},
		"backwards":         {`last: 1) { pageInfo { hasPreviousPage startCursor } }`, `{"pageInfo": ` + start + `}`, `{"before":"s"}`},
		"of the edges":      {`first: 2) { edges { c: cursor } pageInfo { hasNextPage } }`, `{"edges": [{"c": "1"}, {"c": "2"}], "pageInfo": {"hasNextPage": true}}`, `{"after":"2"}`},
		"of the edges back": {`last: 2) { edges { cursor } pageInfo { hasPreviousPage } }`, `{"edges": [{"cursor": "1"}, {"cursor": "2"}], "pageInfo": {"hasPreviousPage": true}}`, `{"before":"1"}`},
		"not asked for":     {`first: 1) { nodes { sku } pageInfo { hasNextPage } }`, `{"nodes": [{"sku": "1"}], "pageInfo": {"hasNextPage": true}}`, ""},
		"the last page":     {`first: 1) { pageInfo { hasNextPage endCursor } }`, `{"pageInfo": {"hasNextPage": false, "endCursor": "e"}}`, ""},
	} {
		req := post(`{ shops { goods(` + tc.asks + ` } }`)
		got := c.Shown(req, c.Identify(req), answer(200, `{"data": {"shops": [{"goods": `+tc.has+`}, {"goods": `+tc.has+`}]}}`)).Pages
		if len(got) != 2 || got[0].Next != tc.next || got[1].Next != tc.next || got[0].Place != "/shops/0" || got[1].Place != "/shops/1" || got[0].In != "/shops" {
			t.Fatalf("%s: got %+v", name, got)
		}
		if tc.next == "" {
			continue
		}
		var arguments map[string]string
		if err := json.Unmarshal([]byte(tc.next), &arguments); err != nil {
			t.Fatal(err)
		}
		for argument, cursor := range arguments {
			if m := c.Identify(post(`{ shops { goods(` + argument + `: "` + cursor + `") { nodes { sku } } } }`)); len(m.Pages) != 1 || m.Pages[0].At != tc.next {
				t.Errorf("%s: the next request has %+v", name, m.Pages)
			}
		}
	}
}

func paged(id string, fields ...string) contract.ScopeOperation {
	one := op(id, fields...)
	one.Pagination = contract.PaginationConnection
	return one
}

// What an object could be, and is not, is not shown.
func TestShownOfAnObjectWithoutItsType(t *testing.T) {
	c := newCodec(t, []byte("type Query { any: Any }\nunion Any = A | B\ntype A { x: X }\ntype B { x: X }\ntype X { i: Int, j: Int }\n"), op("Query.any", "A.x", "B.x"))
	req := post(`{ any { ... on A { x { i } } ... on B { x { j } } } }`)
	resp := answer(200, `{"data": {"any": {"x": {"j": 1}}}}`)
	if got := fmt.Sprint(text(c.CheckResponse(req, c.Identify(req), resp)), c.Shown(req, c.Identify(req), resp).Fields); got != "[{Query.any B.x}]" {
		t.Errorf("got %s", got)
	}
	// The scope can name the field of the root itself.
	root := newCodec(t, []byte("schema { query: Root }\ntype Root { list: [Int] }\n"), op("Query.list", "Root.list"))
	list := post(`{ list }`)
	for body, want := range map[string]string{`{"data": {"list": [1]}}`: "[{Query.list Root.list}]", `{"data": {"list": null}}`: "[]"} {
		if got := fmt.Sprint(root.Shown(list, root.Identify(list), answer(200, body)).Fields); got != want {
			t.Errorf("%s: got %s, want %s", body, got, want)
		}
	}
	// The scope can name the field of an interface.
	c = newCodec(t, []byte("type Query { any: Any }\ninterface Any { x: X }\ntype A implements Any { x: X }\ntype X { i: Int }\n"), op("Query.any", "Any.x"))
	req = post(`{ any { x { i } } }`)
	if got := fmt.Sprint(c.Shown(req, c.Identify(req), answer(200, `{"data": {"any": {"x": {"i": 1}}}}`)).Fields); got != "[{Query.any Any.x}]" {
		t.Errorf("an interface: %s", got)
	}
}

// A list of nothing but nulls is what a vendor answers with to ids that nobody has.
func TestAListOfNulls(t *testing.T) {
	c := newCodec(t, []byte("type Query { nodes(ids: [ID!]!): [Node]!, lists: [[Int]] }\ninterface Node { id: ID! }\ntype A implements Node { id: ID! }\n"), op("Query.nodes"), op("Query.lists"))
	for body, want := range map[string]string{
		`{"data": {"nodes": [null, null], "lists": [[null], null]}}`: "[]",
		`{"data": {"nodes": [null, {"id": "1"}], "lists": [[1]]}}`:   "[Query.lists Query.nodes]",
		`{"data": {"nodes": [], "lists": [[]]}}`:                     "[Query.lists Query.nodes]",
	} {
		req := post(`{ nodes(ids: ["x", "y"]) { id } lists }`)
		if got := fmt.Sprint(c.Shown(req, c.Identify(req), answer(200, body)).Ops); got != want {
			t.Errorf("%s: got %s, want %s", body, got, want)
		}
	}
}

// What a plan reads is looked for by the names of the schema, whatever a query calls it and whichever way it asks for a list.
func TestReadsAndWhatAnAnswerHas(t *testing.T) {
	c := newCodec(t, []byte(`
type Query { org: Org, any: Any, other: Org, loop: Loop }
type Org { login: String, plan: Plan, teams: TeamConnection, secret: Secret, owner: Any }
type Plan { name: String, seats: Int }
type Secret { deep: String }
type TeamConnection { nodes: [Team], edges: [TeamEdge], pageInfo: PageInfo!, totalCount: Int }
type TeamEdge { cursor: String!, node: Team, role: String }
type Team { name: String, mfa: Boolean, org: Org }
type PageInfo { hasNextPage: Boolean!, endCursor: String }
interface Any { plan: Plan }
type A implements Any { plan: Plan, mfa: Boolean }
type Loop { again: Loop, end: Int }
`), op("Query.org", "Org.plan", "Org.teams", "Org.owner"), op("Query.any", "Any.plan"), op("Query.other", "Org.secret"), op("Query.loop", "Loop.again"))
	for names, want := range map[string]string{
		"login": "[/login]", "plan seats": "[/plan/seats]", "plan": "[/plan]", "seats": "[/plan/seats]", "teams": "[/teams]",
		"teams name": "[/teams/nodes/name]", "teams nodes name": "[/teams/nodes/name]", "mfa": "[/owner/mfa]", "teams mfa": "[/teams/nodes/mfa]", "teams role": "[/teams/nodes/role]",
		"nothing": "[]", "secret deep": "[]", "secret": "[]", "teams login": "[]", "ame": "[]",
	} {
		if got := fmt.Sprint(c.Reads("Query.org", strings.Fields(names))); got != want {
			t.Errorf("%s: got %s, want %s", names, got, want)
		}
	}
	if got := fmt.Sprint(c.Reads("Query.any", []string{"plan", "name"}), c.Reads("Query.any", []string{"mfa"}), c.Reads("Query.loop", []string{"again", "again", "end"}), c.Reads("Query.loop", []string{"nothing"}), c.Reads("Query.none", []string{"x"})); got != "[/plan/name] [/mfa] [/again/again/end] [] []" {
		t.Errorf("got %s", got)
	}
	for name, tc := range map[string]struct{ query, body, want string }{
		"nodes":                    {`{ o: org { l: login p: plan { seats } teams { nodes { n: name mfa } } } }`, `{"o": {"l": "x", "p": {"seats": 0}, "teams": {"nodes": [{"n": null, "mfa": null}, {"n": "a", "mfa": null}]}}}`, "/login /plan /plan/seats /teams /teams/nodes /teams/nodes/name"},
		"edges":                    {`{ org { login teams { edges { role node { mfa } } totalCount } } }`, `{"org": {"login": null, "teams": {"edges": [{"role": "x", "node": {"mfa": false}}], "totalCount": 1}}}`, "/teams /teams/nodes /teams/nodes/mfa /teams/nodes/role /teams/totalCount"},
		"a type that nobody tells": {`{ any { ... on A { m: mfa } plan { name } } }`, `{"any": {"m": true, "plan": {"name": "x"}}}`, "/mfa /plan /plan/name"},
		"two operations":           {`{ org { login } any { plan { name } } }`, `{"org": {"login": "x"}, "any": null}`, "/login"},
	} {
		req := post(tc.query)
		var got []string
		for _, one := range c.Shown(req, c.Identify(req), answer(200, `{"data": `+tc.body+`}`)).Has {
			if one.Field != "" {
				got = append(got, one.Field)
			}
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: got %s, want %s", name, s, tc.want)
		}
	}
}

func TestWhyUnknown(t *testing.T) {
	c := standard(t)
	get := post(`{ shop(name: "a") { id } }`)
	get.Method = http.MethodGet
	for want, req := range map[string]*codec.Request{
		"the schema has no Query.nothing":                                                                    post(`{ x: nothing(a: "secret") { id } }`),
		"the schema has no Mutation.nothing":                                                                 post(`mutation { nothing { id } }`),
		"the harness reads GraphQL in the body of a POST only":                                               get,
		"its body holds no GraphQL document, or does not say which operation of it is meant":                 post(`{ shop(name: "secret") `),
		"its body has the hash of a persisted query and no document, and a persisted query is not supported": raw(`{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "secret"}}}`),
		"": post(`{ shop(name: "a") { id } }`),
	} {
		if got := c.WhyUnknown(req); got != want || (c.Identify(req).Status == codec.Unknown) != (want != "") {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Two lists of one connection are told from each other by what the field itself asks for, however a value is written, and two
// pages of one by the cursor.
func TestWhichListAPageIsOf(t *testing.T) {
	c := newCodec(t, []byte(`type Query { shop(name: String): Shop }
type Shop { goods(first: Int, after: String, last: Int, before: String, kind: Kind, tags: [String!], sold: Boolean): GC }
enum Kind { OLD NEW }
type GC { nodes: [Good], pageInfo: PageInfo! }
type Good { sku: ID! }
type PageInfo { endCursor: String, startCursor: String, hasNextPage: Boolean!, hasPreviousPage: Boolean! }
`), paged("Query.shop", "Shop.goods"))
	first := func(arguments string) codec.Page {
		t.Helper()
		req := post(`{ shop(name: "a") { goods(` + arguments + `) { nodes { sku } pageInfo { hasNextPage hasPreviousPage } } } }`)
		got := c.Shown(req, c.Identify(req), answer(200, `{"data": {"shop": {"goods": {"nodes": [{"sku": "1"}], "pageInfo": {"hasNextPage": true, "hasPreviousPage": true}}}}}`))
		if len(got.Pages) != 1 || got.Pages[0].Op != "Query.shop" || got.Pages[0].List != "Shop.goods" || !got.Pages[0].More {
			t.Fatalf("%s: got %+v", arguments, got.Pages)
		}
		return got.Pages[0].Page
	}
	later := func(arguments string, variables map[string]any) codec.Page {
		t.Helper()
		m := c.Identify(post(`query($k: Kind, $n: Int, $c: String, $t: [String!]) { shop(name: "b") { goods(`+arguments+`) { nodes { sku } } } }`, "variables", variables))
		if len(m.Pages) != 1 || !m.NextPage {
			t.Fatalf("%s: got %+v", arguments, m)
		}
		return m.Pages[0]
	}
	of := first(`first: 1, kind: OLD, tags: ["a"]`)
	if of.At != "" || of.Of == "" {
		t.Errorf("the first page: got %+v", of)
	}
	for name, tc := range map[string]struct {
		page codec.Page
		same bool
	}{
		"the same":              {later(`first: 1, kind: OLD, tags: ["a"], after: "x"`, nil), true},
		"with variables":        {later(`first: $n, tags: $t, kind: $k, after: $c`, map[string]any{"n": 5, "k": "OLD", "c": "x", "t": []string{"a"}}), true},
		"with one that is null": {later(`first: 1, kind: OLD, tags: ["a"], sold: null, after: "x"`, nil), true},
		"another value":         {later(`first: 1, kind: NEW, tags: ["a"], after: "x"`, nil), false},
		"a value less":          {later(`first: 1, kind: OLD, after: "x"`, nil), false},
		"a value more":          {later(`first: 1, kind: OLD, tags: ["a"], sold: true, after: "x"`, nil), false},
	} {
		if (tc.page.Of == of.Of) != tc.same || tc.page.At == "" || tc.page.List != of.List {
			t.Errorf("%s: got %+v beside %+v", name, tc.page, of)
		}
	}
	if a, b := later(`first: 1, after: "x"`, nil), later(`first: 1, after: "y"`, nil); a.At == b.At || a.Of != b.Of {
		t.Errorf("two pages of one list: %+v and %+v", a, b)
	}
	if a, b := later(`first: 1, after: "x"`, nil), later(`last: 1, before: "x"`, nil); a.At == b.At {
		t.Errorf("forwards and backwards are one page: %+v", a)
	}
	if a, b := first(`first: 1, after: "x"`), later(`first: 9, after: "x"`, nil); a.In != `/shop{"name":"a"}` || b.In != `/shop{"name":"b"}` {
		t.Errorf("what is around them: %+v and %+v", a, b)
	} else if b.In = a.In; a != b {
		t.Errorf("an answer and its request: %+v and %+v", a, b)
	}
}

// A client has one text for each of several objects, however it writes its values.
func TestTheTextOfAQuery(t *testing.T) {
	c := newCodec(t, []byte(`type Query { shop(name: String): Shop }
type Shop { goods(first: Int, after: String, kind: String): GC }
type GC { nodes: [Good], pageInfo: PageInfo! }
type Good { sku: ID! }
type PageInfo { endCursor: String, hasNextPage: Boolean! }
`), paged("Query.shop", "Shop.goods"))
	const info, one = `pageInfo { hasNextPage }`, `{"goods": {"pageInfo": {"hasNextPage": true}}}`
	text := func(document, data string, variables map[string]any) string {
		t.Helper()
		req := post(document, "variables", variables)
		got := c.Shown(req, c.Identify(req), answer(200, `{"data": `+data+`}`))
		if len(got.Pages) == 0 {
			t.Fatalf("%s: got %+v", document, got)
		}
		return got.Pages[0].Query
	}
	first := text(`{ shop(name: "a") { goods(first: 5) { `+info+` } } }`, `{"shop": `+one+`}`, nil)
	for name, tc := range map[string]struct {
		document, data string
		variables      map[string]any
		same           bool
	}{
		"another value":   {`{ shop(name: "b") { goods(first: 5) { ` + info + ` } } }`, `{"shop": ` + one + `}`, nil, true},
		"a later page":    {`query($c: String) { shop(name: "a") { goods(after: $c, first: 5) { ` + info + ` } } }`, `{"shop": ` + one + `}`, map[string]any{"c": "x"}, true},
		"a variable":      {`query Q($n: String) { shop(name: $n) { goods(first: 5) { ` + info + ` } } }`, `{"shop": ` + one + `}`, map[string]any{"n": "a"}, true},
		"two at once":     {`{ x: shop(name: "a") { goods(first: 5) { ` + info + ` } } y: shop(name: "b") { goods(first: 5) { ` + info + ` } } }`, `{"x": ` + one + `, "y": ` + one + `}`, nil, true},
		"another size":    {`{ shop(name: "a") { goods(first: 1) { ` + info + ` } } }`, `{"shop": ` + one + `}`, nil, false},
		"another filter":  {`{ shop(name: "a") { goods(first: 5, kind: "x") { ` + info + ` } } }`, `{"shop": ` + one + `}`, nil, false},
		"another field":   {`{ shop(name: "a") { goods(first: 5) { nodes { sku } ` + info + ` } } }`, `{"shop": {"goods": {"nodes": [{"sku": "1"}], "pageInfo": {"hasNextPage": true}}}}`, nil, false},
		"with a fragment": {`{ shop(name: "a") { ...F } } fragment F on Shop { goods(first: 5) { ` + info + ` } }`, `{"shop": ` + one + `}`, nil, false},
	} {
		if got := text(tc.document, tc.data, tc.variables); (got == first) != tc.same || strings.Contains(got, "shop") {
			t.Errorf("%s: the same text: %v, want %v", name, got == first, tc.same)
		}
	}
	const parts = `{ shop(name: "a") { ...F } } fragment F on Shop { goods(first: %d) { ` + info + ` } }`
	if text(fmt.Sprintf(parts, 1), `{"shop": `+one+`}`, nil) == text(fmt.Sprintf(parts, 2), `{"shop": `+one+`}`, nil) {
		t.Error("two fragments with other sizes are one text")
	}
}

package graphql

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sdl"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

func folderOf(t testing.TB, schema []byte, ops ...contract.ScopeOperation) *contract.Folder {
	t.Helper()
	d, err := specs.Derive(schema, ops, "")
	if err != nil {
		t.Fatal(err)
	}
	index, err := contract.ParseIndex("index.json", d.Index)
	if err != nil {
		t.Fatal(err)
	}
	return &contract.Folder{
		Scope: &contract.Scope{Operations: ops, Faults: []string{contract.FaultServerError}}, Config: &contract.Config{},
		Specs: map[string]*contract.Spec{"graphql": {LockedSpec: contract.LockedSpec{ID: "graphql", Format: contract.FormatGraphQL}, Index: index, SubsetData: d.Subset}},
	}
}

func newCodec(t testing.TB, schema []byte, ops ...contract.ScopeOperation) *Codec {
	t.Helper()
	c, err := New(folderOf(t, schema, ops...), "graphql")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func op(id string, fields ...string) contract.ScopeOperation {
	return contract.ScopeOperation{ID: id, Spec: "graphql", Fields: fields, Errors: []int{401}}
}

func schemaOfTheShop(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile("../../specs/testdata/shop.graphql")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// standard is a codec for the made-up schema of the specs, with some operations in the scope.
func standard(t testing.TB) *Codec {
	t.Helper()
	return newCodec(t, schemaOfTheShop(t), op("Query.shop", "Shop.goods", "Shop.owner", "Shop.people"), op("Query.search"), op("Mutation.close", "ClosePayload.shop"))
}

// post makes a request of a document, with what else is in the body.
func post(document string, more ...any) *codec.Request {
	body := map[string]any{"query": document}
	for i := 0; i+1 < len(more); i += 2 {
		body[fmt.Sprint(more[i])] = more[i+1]
	}
	data, _ := json.Marshal(body)
	return raw(string(data))
}

func raw(body string) *codec.Request {
	return &codec.Request{Method: http.MethodPost, Path: "/graphql", Body: []byte(body),
		Header: http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer x"}}}
}

func vars(text string) map[string]any {
	out := map[string]any{}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		panic(err)
	}
	return out
}

var names = map[codec.MatchStatus]string{codec.Unknown: "unknown", codec.Unscoped: "unscoped", codec.Scoped: "scoped"}

func TestIdentify(t *testing.T) {
	c := standard(t)
	for name, tc := range map[string]struct {
		req  *codec.Request
		want string
	}{
		"a root field":                    {post(`{ shop(name: "a") { id name } }`), "scoped Query.shop []"},
		"a named operation":               {post(`query A { shop(name: "a") { id } }`), "scoped Query.shop []"},
		"a scoped coordinate":             {post(`{ shop(name: "a") { goods(first: 1) { nodes { sku } } } }`), "scoped Query.shop []"},
		"everything that leads to pages":  {post(`{ shop(name: "a") { goods { totalCount pageInfo { hasNextPage endCursor } edges { cursor node { sku } } } } }`), "scoped Query.shop []"},
		"a page after the first":          {post(`{ shop(name: "a") { goods(after: "x") { nodes { sku } } } }`), "scoped Query.shop [] next"},
		"the same with a variable":        {post(`query($c: String) { shop(name: "a") { goods(after: $c) { nodes { sku } } } }`, "variables", vars(`{"c": "x"}`)), "scoped Query.shop [] next"},
		"a cursor that is null":           {post(`query($c: String) { shop(name: "a") { goods(after: $c) { nodes { sku } } } }`, "variables", vars(`{"c": null}`)), "scoped Query.shop []"},
		"a cursor by default":             {post(`query($c: String = "x") { shop(name: "a") { goods(after: $c) { nodes { sku } } } }`), "scoped Query.shop [] next"},
		"a mutation":                      {post(`mutation { close(input: { shop: "1" }) { done shop { id } } }`), "scoped Mutation.close []"},
		"aliases":                         {post(`{ a: shop(name: "a") { x: id } b: shop(name: "b") { id } }`), "scoped Query.shop []"},
		"several root fields":             {post(`{ shop(name: "a") { id } search { __typename } }`), "scoped Query.search+Query.shop []"},
		"the one of several operations":   {post(`query A { node(id: "1") { id } } query B { shop(name: "a") { id } }`, "operationName", "B"), "scoped Query.shop []"},
		"__typename at the root":          {post(`{ __typename }`), "scoped Query.__typename []"},
		"__typename beside a field":       {post(`{ __typename shop(name: "a") { __typename goods { __typename nodes { __typename } } } }`), "scoped Query.shop []"},
		"a union":                         {post(`{ search { ... on Person { name } ... on Shop { id } } }`), "scoped Query.search []"},
		"a fragment":                      {post(`{ ...R } fragment R on Root { shop(name: "a") { ...S } } fragment S on Shop { goods { nodes { sku } } }`), "scoped Query.shop []"},
		"an unknown field below the root": {post(`{ shop(name: "a") { nothing } }`), "scoped Query.shop []"},

		"a root field outside the scope":      {post(`{ node(id: "1") { id } }`), "unscoped Query.node []"},
		"with what it would need as well":     {post(`{ named { shop { goods { nodes { sku box { width } } } } } }`), "unscoped Query.named [Good.box Named.shop Shop.goods]"},
		"one of two outside the scope":        {post(`{ shop(name: "a") { id } node(id: "1") { id } }`), "unscoped Query.node+Query.shop []"},
		"a coordinate outside the scope":      {post(`{ shop(name: "a") { shop { id } empty { person { name } } } }`), "unscoped Query.shop [Holder.person Shop.empty Shop.shop]"},
		"the same in a fragment":              {post(`{ shop(name: "a") { ...S } } fragment S on Shop { shop { id } }`), "unscoped Query.shop [Shop.shop]"},
		"the same behind an alias":            {post(`{ shop(name: "a") { goods: shop { id } } }`), "unscoped Query.shop [Shop.shop]"},
		"the same, skipped":                   {post(`{ shop(name: "a") { shop @skip(if: true) { id } } }`), "unscoped Query.shop [Shop.shop]"},
		"a field of a connection's own":       {post(`{ shop(name: "a") { goods { shop { id } } } }`), "unscoped Query.shop [GoodConnection.shop]"},
		"another operation's coordinate":      {post(`{ search { ... on Shop { goods { nodes { sku } } } } }`), "unscoped Query.search [Shop.goods]"},
		"introspection":                       {post(`{ __schema { types { name } } }`), "unscoped Query.__schema []"},
		"introspection of a type":             {post(`{ shop(name: "a") { id } __type(name: "Shop") { name } }`), "unscoped Query.__type+Query.shop []"},
		"a subscription":                      {post(`subscription { closed { id } }`), "unscoped Subscription.closed []"},
		"a batch with one that is not scoped": {raw(`[{"query": "{ search { __typename } }"}, {"query": "{ node(id: 1) { id } }"}]`), "unscoped Query.node+Query.search []"},
		"a batch":                             {raw(`[{"query": "{ search { __typename } }"}, {"query": "{ shop(name: 1) { id } }"}]`), "scoped Query.search+Query.shop []"},

		"a root field that nobody has":     {post(`{ nothing { id } }`), "unknown  []"},
		"one of two":                       {post(`{ shop(name: "a") { id } nothing }`), "unknown  []"},
		"a query's name as a mutation":     {post(`mutation { shop(name: "a") { id } }`), "unknown  []"},
		"introspection as a mutation":      {post(`mutation { __schema { types { name } } }`), "unknown  []"},
		"no document":                      {post(`{ shop(`), "unknown  []"},
		"an empty document":                {post(``), "unknown  []"},
		"a fragment alone":                 {post(`fragment S on Shop { id }`), "unknown  []"},
		"a fragment that is not there":     {post(`{ ...S }`), "unknown  []"},
		"no JSON":                          {raw(`{ shop }`), "unknown  []"},
		"no query":                         {raw(`{"extensions": {"persistedQuery": {"sha256Hash": "x"}}}`), "unknown  []"},
		"an empty batch":                   {raw(`[]`), "unknown  []"},
		"several operations and no name":   {post(`query A { shop(name: "a") { id } } query B { search { __typename } }`), "unknown  []"},
		"a name that is not there":         {post(`query A { shop(name: "a") { id } }`, "operationName", "B"), "unknown  []"},
		"a name that is no text":           {post(`query A { shop(name: "a") { id } }`, "operationName", 1), "unknown  []"},
		"a query in the address":           {&codec.Request{Method: http.MethodGet, RawQuery: "query={shop{id}}"}, "unknown  []"},
		"something after the JSON":         {raw(`{"query": "{ search { __typename } }"} {}`), "unknown  []"},
		"too long":                         {post(`{ shop(name: "a") { ` + strings.Repeat("id ", 20000) + `} }`), "unknown  []"},
		"too deep":                         {post(strings.Repeat("{a", 5000) + strings.Repeat("}", 5000)), "unknown  []"},
		"a batch that is too long":         {raw(`[` + strings.Repeat(`{"query": "{ search { __typename } }"},`, 60) + `{"query": "{ search { __typename } }"}]`), "unknown  []"},
		"a batch with one that is unknown": {raw(`[{"query": "{ search { __typename } }"}, {"query": "{ nothing }"}]`), "unknown  []"},
	} {
		m := c.Identify(tc.req)
		got := fmt.Sprintf("%s %s %v", names[m.Status], m.Op, m.Fields)
		if m.NextPage {
			got += " next"
		}
		if got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

// An interface can stand for more types than a subset holds. What is read of one that the scope does not name is
// not in the scope, and no mistake of the query.
func TestIdentifyATypeThatTheSubsetLacks(t *testing.T) {
	schema := "type Query { all: All }\ninterface All { id: ID }\n"
	for i := range 60 {
		schema += fmt.Sprintf("type T%d implements All { id: ID, more: Int }\n", i)
	}
	c := newCodec(t, []byte(schema), op("Query.all", "T3.id"))
	for document, want := range map[string]string{
		`{ all { id ... on T3 { more } } }`:                   "scoped []",
		`{ all { id ... on T4 { more } } }`:                   "unscoped [T4.more]",
		`{ all { id ...F } } fragment F on T4 { __typename }`: "unscoped [T4.__typename]",
		`{ all { id ... on Nothing { more } } }`:              "scoped []",
	} {
		if m := c.Identify(post(document)); fmt.Sprint(names[m.Status], " ", m.Fields) != want {
			t.Errorf("%s: got %+v, want %s", document, m, want)
		}
	}
}

// The codec knows a connection by the index, and the subset was made with the schema. The two have to agree.
func TestPagingIsThatOfTheSubset(t *testing.T) {
	c := standard(t)
	schema, _, err := sdl.Load(schemaOfTheShop(t))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, def := range sdl.Types(schema) {
		if c.pages[def.Name] != sdl.IsConnection(def) {
			t.Errorf("%s is a connection to one of the two", def.Name)
		}
		for _, f := range def.Fields {
			if want := sdl.Paging(schema, def, f.Name); c.paging[def.Name+"."+f.Name] != want && c.index.Fields[def.Name+"."+f.Name] != "" {
				t.Errorf("%s.%s: %v for the subset", def.Name, f.Name, want)
			} else if want {
				found++
			}
		}
	}
	if found < 10 {
		t.Errorf("only %d fields lead through pages", found)
	}
}

func TestNewRefuses(t *testing.T) {
	c := standard(t)
	folder := func(format, subset string) *contract.Folder {
		return &contract.Folder{Config: &contract.Config{}, Scope: &contract.Scope{Operations: []contract.ScopeOperation{op("Query.shop")}},
			Specs: map[string]*contract.Spec{"graphql": {LockedSpec: contract.LockedSpec{Format: format}, Index: c.index, SubsetData: []byte(subset)}}}
	}
	for want, f := range map[string]*contract.Folder{
		"has no GraphQL specification": folder(contract.FormatOpenAPI, ""),
		"Expected Name":                folder(contract.FormatGraphQL, "type {"),
		"does not have Query.shop":     folder(contract.FormatGraphQL, "type Query { a: Int }"),
	} {
		if _, err := New(f, "graphql"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
}

// Documents that are made to take long.
func TestHostileDocuments(t *testing.T) {
	c := standard(t)
	doubling := "{ shop(name: \"a\") { ...F0 } }"
	for i := range 200 {
		doubling += fmt.Sprintf(" fragment F%d on Shop { a%d: owner { ... on Shop { ...F%d } } b%d: owner { ... on Shop { ...F%d ...F%d } } }", i, i, i+1, i, i+1, i+1)
	}
	doubling += " fragment F200 on Shop { id }"
	cycle := "{ shop(name: \"a\") { ...F0 } }"
	for i := range 300 {
		cycle += fmt.Sprintf(" fragment F%d on Shop { ...F%d ...F%d }", i, (i+1)%300, (i+7)%300)
	}
	aliases, deep := "{ ", "{ shop(name: \"a\") "
	for i := range 900 {
		aliases += fmt.Sprintf("a%d: shop(name: \"a\") { id } ", i)
	}
	for range 400 {
		deep += "{ owner { ... on Shop "
	}
	deep += "{ id }" + strings.Repeat(" } }", 400)
	for name, document := range map[string]string{
		"fragments that double":  doubling,
		"cycles":                 cycle,
		"aliases":                aliases + "}",
		"one field over again":   `{ shop(name: "a") {` + strings.Repeat(" id", 9000) + " } }",
		"names that nobody has":  `{ shop(name: "a") {` + strings.Repeat(" nane", 9000) + " } }",
		"arguments over again":   `{ shop(` + strings.Repeat(`name: "a" `, 3000) + ") { id } }",
		"deep":                   deep + " }",
		"a list of lists":        `{ search(filter: ` + strings.Repeat("[", 900) + strings.Repeat("]", 900) + `) { __typename } }`,
		"an object in an object": `{ search(filter: { order: ` + strings.Repeat("{ then: ", 900) + "{ by: NAME }" + strings.Repeat("}", 900) + `}) { __typename } }`,
	} {
		start := time.Now()
		req := post(document)
		m := c.Identify(req)
		findings := c.CheckRequest(req, m)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s takes %v", name, took)
		}
		if len(findings) > maxFindings {
			t.Errorf("%s: %d findings", name, len(findings))
		}
		t.Logf("%s: %s, %d findings in %v", name, names[m.Status], len(findings), time.Since(start))
	}
}

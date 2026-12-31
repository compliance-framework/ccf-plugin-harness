package graphql

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func answer(status int, body string, headers ...string) *codec.Response {
	r := &codec.Response{Status: status, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, Body: []byte(body)}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	return r
}

func text(findings []codec.Finding) string {
	var out []string
	for _, f := range findings {
		out = append(out, strings.TrimSpace(strings.TrimPrefix(f.Kind, "res.")+" "+f.At+" "+f.Rule))
	}
	return strings.Join(out, "; ")
}

func TestCheckResponse(t *testing.T) {
	c := standard(t)
	const (
		leaves = `{ shop(name: "a") { id since kind } }`
		both   = `{ shop(name: "a") { goods(first: 2) { pageInfo { hasPreviousPage startCursor endCursor } nodes { sku price } edges { cursor node { id: sku cost: price } } } } }`
		goods  = `{ shop(name: "a") { goods(first: 2) { totalCount pageInfo { hasNextPage endCursor } nodes { sku price } } } }`
		edges  = `{ shop(name: "a") { goods(first: 2, after: "x") { edges { cursor node { sku } } pageInfo { more: hasNextPage end: endCursor } } } }`
		back   = `{ shop(name: "a") { goods(last: 1, before: "x") { pageInfo { hasPreviousPage startCursor } nodes { sku } } } }`
		union  = `{ search { __typename ... on Person { name } ... on Shop { id kind } } }`
		blind  = `{ search { ... on Person { name } ... on Shop { id kind } } }`
	)
	shop := func(s string) string { return `{"data": {"shop": ` + s + `}}` }
	page := func(s string) string { return shop(`{"goods": ` + s + `}`) }
	// two is a page with two goods, whose edges have these cursors and objects.
	two := func(cursor1, sku1, cursor2, sku2, start, end string, before bool) string {
		return fmt.Sprintf(`{"pageInfo": {"hasPreviousPage": %v, "startCursor": %s, "endCursor": %s}, "nodes": [{"sku": "1", "price": 1}, {"sku": "2", "price": null}], "edges": [{"cursor": %s, "node": {"id": %q, "cost": 1}}, {"cursor": %s, "node": {"id": %q, "cost": null}}]}`, before, start, end, cursor1, sku1, cursor2, sku2)
	}
	for name, tc := range map[string]struct {
		query, body string
		want        string
	}{
		"right":                     {leaves, shop(`{"id": "1", "since": null, "kind": "SMALL"}`), ""},
		"in another order":          {leaves, shop(`{"kind": "SMALL", "id": "1", "since": {"any": 1}}`), ""},
		"a root that is null":       {leaves, shop(`null`), ""},
		"with extensions":           {leaves, `{"data": {"shop": null}, "extensions": {"cost": 1}}`, ""},
		"null in the place of data": {leaves, `{"data": null}`, "body-invalid /data is null, and errors does not say why"},
		"nothing":                   {leaves, `{}`, "body-invalid body has neither data nor errors"},
		"no object":                 {leaves, `[]`, "body-invalid body is no JSON object"},
		"no JSON":                   {leaves, `<html>`, "body-invalid body is no JSON object"},
		"data that is a list":       {leaves, `{"data": []}`, "body-invalid /data must be an object"},
		"another key at the top":    {leaves, `{"data": {"shop": null}, "message": "x"}`, "body-invalid /message is no part of an answer of GraphQL"},
		"null where none may be":    {leaves, shop(`{"id": null, "since": null, "kind": "SMALL"}`), "body-invalid /data/shop/id must not be null"},
		"a field that is missing":   {leaves, shop(`{"id": "1", "kind": "SMALL"}`), "body-invalid /data/shop/since is missing"},
		"one that nobody asked for": {leaves, shop(`{"id": "1", "since": null, "kind": "SMALL", "name": "x"}`), "body-invalid /data/shop/name was not asked for"},
		"no value of an enum":       {leaves, shop(`{"id": "1", "since": null, "kind": "small"}`), "body-invalid /data/shop/kind is not a value of Kind"},
		"an ID that is a number":    {leaves, shop(`{"id": 1, "since": null, "kind": "SMALL"}`), "body-invalid /data/shop/id is no ID"},
		"an object that is a list":  {leaves, shop(`[]`), "body-invalid /data/shop must be an object"},

		"an alias":                  {`{ a: shop(name: "a") { b: id id: name } }`, `{"data": {"a": {"b": "1", "id": "x"}}}`, ""},
		"an alias that is not used": {`{ a: shop(name: "a") { b: id } }`, `{"data": {"a": {"id": "1"}}}`, "body-invalid /data/a/b is missing; body-invalid /data/a/id was not asked for"},
		"a fragment":                {`{ shop(name: "a") { ...F id } } fragment F on Named { name }`, shop(`{"name": "x", "id": "1"}`), ""},
		"a field that is skipped":   {`query($s: Boolean = true) { shop(name: "a") { id name @skip(if: $s) kind @include(if: false) } }`, shop(`{"id": "1"}`), ""},
		"a skipped field is there":  {`{ shop(name: "a") { id name @skip(if: true) } }`, shop(`{"id": "1", "name": "x"}`), "body-invalid /data/shop/name was not asked for"},
		"__typename":                {`{ __typename shop(name: "a") { __typename } }`, `{"data": {"__typename": "Root", "shop": {"__typename": "Shop"}}}`, ""},
		"another __typename":        {`{ shop(name: "a") { __typename } }`, shop(`{"__typename": "Person"}`), "body-invalid /data/shop/__typename is not the type of the object"},
		"a mutation":                {`mutation { close(input: { shop: "1" }) { done } }`, `{"data": {"close": {"done": true}}}`, ""},
		"a Boolean that is a text":  {`mutation { close(input: { shop: "1" }) { done } }`, `{"data": {"close": {"done": "true"}}}`, "body-invalid /data/close/done is no Boolean"},

		"a union":                        {union, `{"data": {"search": [{"__typename": "Person", "name": "x"}, {"__typename": "Shop", "id": "1", "kind": "SMALL"}]}}`, ""},
		"an empty list":                  {union, `{"data": {"search": []}}`, ""},
		"null in a list":                 {union, `{"data": {"search": [null]}}`, "body-invalid /data/search/0 must not be null"},
		"no list":                        {union, `{"data": {"search": {}}}`, "body-invalid /data/search must be a list"},
		"a type that the union has not":  {union, `{"data": {"search": [{"__typename": "Good"}]}}`, "body-invalid /data/search/0/__typename is no type that Owner can be"},
		"the fields of the other type":   {union, `{"data": {"search": [{"__typename": "Person", "id": "1", "kind": "SMALL"}]}}`, "body-invalid /data/search/0/name is missing; body-invalid /data/search/0/id was not asked for; body-invalid /data/search/0/kind was not asked for"},
		"a union without its type":       {blind, `{"data": {"search": [{"name": "x"}, {"id": "1", "kind": "SMALL"}]}}`, ""},
		"the same with a wrong value":    {blind, `{"data": {"search": [{"id": "1", "kind": 5}]}}`, "body-invalid /data/search/0/kind is not a value of Kind"},
		"the same with fields of nobody": {blind, `{"data": {"search": [{"name": "x", "id": "1"}]}}`, "body-invalid /data/search/0 has not the fields that the query asks for of any type that Owner can be"},

		"an error alone":               {leaves, `{"errors": [{"message": "no"}]}`, ""},
		"an error with partial data":   {leaves, `{"data": {"shop": {"id": "1", "since": null, "kind": "SMALL"}}, "errors": [{"message": "no", "path": ["shop", "since"], "locations": [], "type": "X"}]}`, ""},
		"an error of a whole object":   {leaves, `{"data": {"shop": null}, "errors": [{"message": "no", "path": ["shop", "id"]}]}`, ""},
		"an error without a null":      {leaves, `{"data": {"shop": {"id": "1", "since": "x", "kind": "SMALL"}}, "errors": [{"message": "no", "path": ["shop", "since"]}]}`, "body-invalid /errors/0/path does not lead to a null"},
		"an error of nothing":          {leaves, `{"data": {"shop": {"id": "1", "since": "x", "kind": "SMALL"}}, "errors": [{"message": "no", "path": ["shop", "other"]}]}`, "body-invalid /errors/0/path does not lead to a null"},
		"null for a non-null, told":    {leaves, `{"data": {"shop": {"id": null, "since": null, "kind": "SMALL"}}, "errors": [{"message": "no", "path": ["shop", "id"]}]}`, "body-invalid /data/shop/id must not be null"},
		"no errors in errors":          {leaves, `{"data": {"shop": null}, "errors": []}`, "body-invalid /errors must be a list that is not empty"},
		"errors that are null":         {leaves, `{"data": {"shop": null}, "errors": null}`, "body-invalid /errors must be a list that is not empty"},
		"an error without a message":   {leaves, `{"errors": [{"path": ["shop"]}, "no"]}`, "body-invalid /errors/0/message must be a text; body-invalid /errors/1/message must be a text"},
		"an error with a path of none": {leaves, `{"errors": [{"message": "no", "path": "shop"}]}`, "body-invalid /errors/0/path must be a list that is not empty"},

		"a page":                            {goods, page(`{"totalCount": 3, "pageInfo": {"hasNextPage": true, "endCursor": "c"}, "nodes": [{"sku": "1", "price": 1.50}, {"sku": "2", "price": null}]}`), ""},
		"the last page":                     {goods, page(`{"totalCount": 1, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": [{"sku": "1", "price": 1}]}`), ""},
		"more than first":                   {goods, page(`{"totalCount": 3, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": [null, null, null]}`), "pagination /data/shop/goods has more items than first asks for"},
		"more than there are":               {goods, page(`{"totalCount": 1, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": [null, null]}`), "pagination /data/shop/goods has more items than totalCount says"},
		"a next page without a cursor":      {goods, page(`{"totalCount": 3, "pageInfo": {"hasNextPage": true, "endCursor": null}, "nodes": [null, null]}`), "pagination /data/shop/goods has a next page and no endCursor"},
		"a next page after an empty one":    {goods, page(`{"totalCount": 3, "pageInfo": {"hasNextPage": true, "endCursor": "c"}, "nodes": []}`), "pagination /data/shop/goods has a next page after an empty one"},
		"no item is asked for":              {`{ shop(name: "a") { goods(first: 0) { pageInfo { hasNextPage endCursor } nodes { sku } } } }`, page(`{"pageInfo": {"hasNextPage": true, "endCursor": null}, "nodes": []}`), ""},
		"nothing before the first":          {`{ shop(name: "a") { goods(before: "x") { pageInfo { hasNextPage } nodes { sku } } } }`, page(`{"pageInfo": {"hasNextPage": true}, "nodes": []}`), ""},
		"none of the last":                  {`{ shop(name: "a") { goods(last: 0) { pageInfo { hasNextPage } nodes { sku } } } }`, page(`{"pageInfo": {"hasNextPage": true}, "nodes": []}`), ""},
		"a page before without a cursor":    {back, page(`{"pageInfo": {"hasPreviousPage": true, "startCursor": null}, "nodes": [{"sku": "1"}]}`), "pagination /data/shop/goods has a previous page and no startCursor"},
		"the cursor of the page after":      {back, page(`{"pageInfo": {"hasPreviousPage": true, "startCursor": "x"}, "nodes": [{"sku": "1"}]}`), "pagination /data/shop/goods has the cursor of the page itself for the previous one"},
		"a page before":                     {back, page(`{"pageInfo": {"hasPreviousPage": true, "startCursor": "w"}, "nodes": [{"sku": "1"}]}`), ""},
		"more than last":                    {back, page(`{"pageInfo": {"hasPreviousPage": false, "startCursor": "w"}, "nodes": [null, null]}`), "pagination /data/shop/goods has more items than last asks for"},
		"edges beside nodes":                {both, page(two(`"a"`, "1", `"b"`, "2", `"a"`, `"b"`, false)), ""},
		"edges with another object":         {both, page(two(`"a"`, "1", `"b"`, "9", `"a"`, `"b"`, false)), "pagination /data/shop/goods has other objects in edges than in nodes"},
		"no edges":                          {both, page(`{"pageInfo": {"hasPreviousPage": false, "startCursor": null, "endCursor": null}, "nodes": [], "edges": []}`), ""},
		"edges with a null":                 {both, page(`{"pageInfo": {"hasPreviousPage": false, "startCursor": null, "endCursor": null}, "nodes": [{"sku": "1", "price": 1}, null], "edges": [{"cursor": "a", "node": null}, null]}`), "pagination /data/shop/goods has other objects in edges than in nodes"},
		"edges with other cursors":          {both, page(two(`"x"`, "1", `"x"`, "2", `"a"`, `"b"`, false)), "pagination /data/shop/goods has another startCursor than the cursor of the first edge; pagination /data/shop/goods has another endCursor than the cursor of the last edge"},
		"edges and no cursor of the page":   {both, page(two(`"a"`, "1", `"b"`, "2", `null`, `null`, false)), ""},
		"a page before the first":           {both, page(two(`"a"`, "1", `"b"`, "2", `"a"`, `"b"`, true)), "pagination /data/shop/goods has a previous page, and it is the first one"},
		"a page before another":             {strings.Replace(both, "first: 2", `first: 2, after: "z"`, 1), page(two(`"a"`, "1", `"b"`, "2", `"a"`, `"b"`, true)), ""},
		"a page before the last":            {strings.Replace(both, "first: 2", `last: 2`, 1), page(two(`"a"`, "1", `"b"`, "2", `"a"`, `"b"`, true)), ""},
		"a count with a fraction":           {goods, page(`{"totalCount": 1.5, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": []}`), "body-invalid /data/shop/goods/totalCount is no Int"},
		"a count that is too large":         {goods, page(`{"totalCount": 3000000000, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": []}`), "body-invalid /data/shop/goods/totalCount is no Int"},
		"edges, with aliases":               {edges, page(`{"edges": [{"cursor": "y", "node": {"sku": "1"}}], "pageInfo": {"more": true, "end": "y"}}`), ""},
		"the cursor of the page before":     {edges, page(`{"edges": [{"cursor": "y", "node": {"sku": "1"}}], "pageInfo": {"more": true, "end": "x"}}`), "pagination /data/shop/goods has another endCursor than the cursor of the last edge; pagination /data/shop/goods has the cursor of the page itself for the next one"},
		"edges and nodes that do not agree": {`{ shop(name: "a") { goods { edges { cursor } nodes { sku } } } }`, page(`{"edges": [{"cursor": "y"}], "nodes": []}`), "pagination /data/shop/goods nodes and edges have not the same length"},
	} {
		req := post(tc.query)
		m := c.Identify(req)
		if got := c.CheckRequest(req, m); len(got) > 0 || m.Status != codec.Scoped {
			t.Errorf("%s: the request is %s with %v", name, names[m.Status], got)
		}
		if got := strings.ReplaceAll(text(c.CheckResponse(req, m, answer(200, tc.body))), "\n", " "); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
	req := post(leaves)
	if got := text(c.CheckResponse(req, c.Identify(req), answer(200, shop("null"), "Content-Type", "text/html"))); got != "content-type header/content-type is not JSON" {
		t.Errorf("another media type: %s", got)
	}
	req = post(`{ shop(name: "a") { empty { person { name } } } }`)
	if got := c.CheckResponse(req, c.Identify(req), answer(500, "")); got != nil {
		t.Errorf("what is not in the scope is judged: %v", got)
	}
	// What a wrong request gets back nobody can judge.
	req = post(`{ shop(name: "a") { nothing } }`)
	if got := text(c.CheckResponse(req, c.Identify(req), answer(200, shop(`{"x": 1}`)))); got != "" {
		t.Errorf("a wrong request: %s", got)
	}
}

// The errors of the transport have the form that harness.yaml gives as a template.
// Edges and nodes are the same objects as far as the query asks both for the same. A field with arguments can be another one.
func TestEdgesBesideNodes(t *testing.T) {
	c := newCodec(t, []byte(`
type Query { all(first: Int): AC }
type AC { nodes: [A], edges: [AE], pageInfo: PageInfo! }
type AE { cursor: String!, node: A, role: String }
type A { i: Int, tags: [String!], some(first: Int): AC, next: Any, b: B }
type B { i: Int, some: AC }
union Any = A | B
type PageInfo { endCursor: String, hasNextPage: Boolean! }
`), op("Query.all", "A.some", "A.next", "A.b", "B.some"))
	const differ = "pagination /data/all has other objects in edges than in nodes"
	for name, tc := range map[string]struct{ nodes, edges, node, other, want string }{
		"nothing in common":           {"{ i }", "{ role node { tags } }", `{"i": 1}`, `"role": "x", "node": {"tags": []}`, ""},
		"the same list":               {"{ tags }", "{ node { t: tags } }", `{"tags": ["a", "b"]}`, `"node": {"t": ["a", "b"]}`, ""},
		"another list":                {"{ tags }", "{ node { t: tags } }", `{"tags": ["a", "b"]}`, `"node": {"t": ["b", "a"]}`, differ},
		"a shorter list":              {"{ tags }", "{ node { t: tags } }", `{"tags": ["a", "b"]}`, `"node": {"t": ["a"]}`, differ},
		"other arguments":             {"{ some(first: 1) { nodes { i } } }", "{ node { some(first: 2) { nodes { i } } } }", `{"some": {"nodes": [{"i": 1}]}}`, `"node": {"some": {"nodes": [{"i": 1}, {"i": 2}]}}`, ""},
		"an object inside":            {"{ b { i } }", "{ node { b { n: i } } }", `{"b": {"i": 1}}`, `"node": {"b": {"n": 1}}`, ""},
		"another object inside":       {"{ b { i } }", "{ node { b { n: i } } }", `{"b": {"i": 1}}`, `"node": {"b": {"n": 2}}`, differ},
		"another one in a list there": {"{ b { some { nodes { i } } } }", "{ node { b { some { nodes { i } } } } }", `{"b": {"some": {"nodes": [{"i": 1}]}}}`, `"node": {"b": {"some": {"nodes": [{"i": 2}]}}}`, differ},
		"a null inside":               {"{ b { i } }", "{ node { b { i } } }", `{"b": {"i": 1}}`, `"node": {"b": null}`, differ},
		"another type":                {"{ next { __typename } }", "{ node { next { t: __typename } } }", `{"next": {"__typename": "A"}}`, `"node": {"next": {"t": "B"}}`, differ},
		"the same as a union":         {"{ next { ... on A { i } } }", "{ node { next { ... on A { i } ... on B { some { nodes { i } } } } } }", `{"next": {"i": 1}}`, `"node": {"next": {"i": 1}}`, ""},
	} {
		req := post("{ all(first: 1) { nodes " + tc.nodes + " edges " + tc.edges + " } }")
		m := c.Identify(req)
		if got := c.CheckRequest(req, m); len(got) > 0 || m.Status != codec.Scoped {
			t.Errorf("%s: the request is %s with %v", name, names[m.Status], got)
		}
		if got := text(c.CheckResponse(req, m, answer(200, `{"data": {"all": {"nodes": [`+tc.node+`], "edges": [{`+tc.other+`}]}}}`))); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

func TestTheEnvelopeOfTheTransport(t *testing.T) {
	template := map[string]any{"message": "{{.Message}}", "docs": "See {{.DocsURL}}.", "status": "{{.Status}}", "errors": []any{map[string]any{"code": "E{{.Status}}"}}, "ok": false}
	c := standard(t)
	c.config = &contract.Config{ErrorEnvelopes: map[string]contract.SpecEnvelope{"graphql": {Template: template}}, RequiredResponseHeaders: []string{"X-Request-Id"}}
	good := `{"message": "Bad credentials", "docs": "See https://x.", "status": "401", "errors": [{"code": "E401"}], "ok": false}`
	for name, tc := range map[string]struct {
		status       int
		from, to     string
		want         string
		header, kind string
	}{
		"right":                     {status: 401},
		"a status as a number":      {status: 401, from: `"401"`, to: `401`},
		"another status in it":      {status: 401, from: `"401"`, to: `"403"`, want: "error-envelope /status is not as the template has it"},
		"a text that is a number":   {status: 401, from: `"Bad credentials"`, to: `5`, want: "error-envelope /message is not as the template has it"},
		"what stands around":        {status: 401, from: `See https`, to: `https`, want: "error-envelope /docs is not as the template has it"},
		"a field that is missing":   {status: 401, from: `"ok": false`, to: `"no": false`, want: "error-envelope /ok is missing; error-envelope /no is not in the template"},
		"another truth":             {status: 401, from: `"ok": false`, to: `"ok": true`, want: "error-envelope /ok is not as the template has it"},
		"a list without an item":    {status: 401, from: `[{"code": "E401"}]`, to: `[]`, want: "error-envelope /errors must be a list with an item"},
		"an item that is no object": {status: 401, from: `[{"code": "E401"}]`, to: `["x"]`, want: "error-envelope /errors/0 must be an object"},
		"no JSON":                   {status: 401, from: good, to: `<html>`, want: "error-envelope body is not JSON"},
		"no object":                 {status: 401, from: good, to: `[]`, want: "error-envelope body must be an object"},
		"a status nobody lists":     {status: 404, want: "status-undeclared status is not declared"},
		"a fault of the scope":      {status: 503, from: `401`, to: `503`, header: "server-error"},
		"a fault that is not in it": {status: 429, from: `401`, to: `429`, header: "rate-limit", want: "status-undeclared status is not declared"},
	} {
		req := post(`{ search { __typename } shop(name: "a") { id } }`)
		resp := answer(tc.status, strings.ReplaceAll(good, tc.from, tc.to), "X-Request-Id", "1")
		if tc.from == "" {
			resp.Body = []byte(good)
		}
		if tc.header != "" {
			resp.Header.Set(contract.FaultHeader, tc.header)
		}
		if got := text(c.CheckResponse(req, c.Identify(req), resp)); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
	req := post(`{ __typename }`)
	if got := text(c.CheckResponse(req, c.Identify(req), answer(200, `{"data": {"__typename": "Root"}}`))); got != "header-missing header/X-Request-Id is missing" {
		t.Errorf("a header that every answer has: %s", got)
	}
	c.config = &contract.Config{ErrorEnvelopes: map[string]contract.SpecEnvelope{"graphql": {None: true}}}
	req = post(`{ search { __typename } }`)
	if got := text(c.CheckResponse(req, c.Identify(req), answer(401, `anything`))); got != "" {
		t.Errorf("a vendor without a form: %s", got)
	}
}

// An answer in which interfaces stand in interfaces, and nobody asks for their types.
func TestAHostileAnswer(t *testing.T) {
	schema := "type Query { all: All }\ninterface All { next: All, id: ID }\n"
	for i := range 30 {
		schema += fmt.Sprintf("type T%d implements All { next: All, id: ID, f%d: Int! }\n", i, i)
	}
	c := newCodec(t, []byte(schema), op("Query.all", "All.next"))
	query, body, rest := "", "", ""
	for range 25 {
		query += "next { "
		for i := range 30 {
			query += fmt.Sprintf("... on T%d { x: f%d } ", i, i)
		}
		body, rest = body+`{"x": "wrong", "next": `, rest+"}"
	}
	req := post("{ all { " + query + "id" + strings.Repeat(" }", 25) + " } }")
	start := time.Now()
	got := c.CheckResponse(req, c.Identify(req), answer(200, `{"data": {"all": {"next": `+body+`null`+rest+`}}}`))
	// It takes a few seconds with the race detector. If every way through the fragments were tried, it would not end.
	if took := time.Since(start); took > 2*time.Minute || len(got) == 0 {
		t.Errorf("%d findings after %v", len(got), took)
	}
}

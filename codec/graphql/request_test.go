package graphql

import (
	"fmt"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestCheckRequest(t *testing.T) {
	c := standard(t)
	for name, tc := range map[string]struct {
		req  *codec.Request
		want string
	}{
		"good":                 {post(`query($n: String!, $o: Order) { shop(name: $n) { goods(first: 2, order: $o) { nodes { sku } } } }`, "variables", vars(`{"n": "a", "o": {"by": "NAME"}}`)), ""},
		"__typename":           {post(`{ __typename }`), ""},
		"words and commas":     {post("# a comment\n{ shop(name: \"\"\"a\"\"\") { id, } }"), ""},
		"null variables":       {post(`{ search { __typename } }`, "variables", nil, "operationName", nil), ""},
		"a null in an input":   {post(`{ search(filter: { text: null }) { __typename } }`), ""},
		"an argument, skipped": {post(`query($n: Int) { shop(name: "a") { goods(first: $n) @skip(if: true) { nodes { sku } } } }`), ""},

		// What another operation asks is not sent, and the subset does not have to know it.
		"another operation out of the scope": {post(`query A { shop(name: "a") { id } } query B { named { name } }`, "operationName", "A"), ""},
		"another one with other variables":   {post(`query A { shop(name: "a") { id } } query B($n: String!) { ...F } fragment F on Root { shop(name: $n) { id } }`, "operationName", "A"), ""},
		"a fragment that is skipped":         {post(`query($n: String = "a", $s: Boolean!) { search { __typename } ...F @include(if: $s) } fragment F on Root { shop(name: $n) { id } }`, "variables", vars(`{"n": null, "s": false}`)), ""},

		"a field that is not there":        {post(`{ shop(name: "a") { nothing } }`), "req.query-invalid body/query/1:21 breaks GraphQL's rule FieldsOnCorrectType"},
		"an argument that is not there":    {post(`{ shop(name: "a", x: 1) { id } }`), "req.query-invalid body/query/1:3 breaks GraphQL's rule KnownArgumentNames"},
		"a required argument":              {post(`{ shop { id } }`), "req.query-invalid body/query/1:3 breaks GraphQL's rule ProvidedRequiredArguments"},
		"an object without a selection":    {post(`{ shop(name: "a") }`), "req.query-invalid body/query/1:3 breaks GraphQL's rule ScalarLeafs"},
		"a value of another type":          {post(`{ shop(name: 5) { id } }`), "req.query-invalid body/query/1:14 breaks GraphQL's rule ValuesOfCorrectType"},
		"a value of no enum":               {post(`{ shop(name: "a", country: XX) { id } }`), "req.query-invalid body/query/1:28 breaks GraphQL's rule ValuesOfCorrectType"},
		"a number out of range":            {post(`{ shop(name: "a") { goods(first: 3000000000) { nodes { sku } } } }`), "req.variable-invalid body/query/goods(first:) is not a value of Int"},
		"a variable not declared":          {post(`{ shop(name: $n) { id } }`, "variables", vars(`{"n": "a"}`)), "req.query-invalid body/query/1:14 breaks GraphQL's rule NoUndefinedVariables"},
		"a variable not used":              {post(`query($n: String) { search { __typename } }`), "req.query-invalid body/query/1:7 breaks GraphQL's rule NoUnusedVariables"},
		"a nullable variable":              {post(`query($n: String) { shop(name: $n) { id } }`, "variables", vars(`{"n": "a"}`)), "req.query-invalid body/query/1:32 breaks GraphQL's rule VariablesInAllowedPosition"},
		"a fragment cycle":                 {post(`{ shop(name: "a") { ...A } } fragment A on Shop { ...B } fragment B on Shop { ...A }`), "req.query-invalid body/query/1:82 breaks GraphQL's rule NoFragmentCycles"},
		"a directive nobody knows":         {post(`{ shop(name: "a") { goods @defer { nodes { sku } } } }`), "req.query-invalid body/query/1:28 breaks GraphQL's rule KnownDirectives"},
		"two meanings of a name":           {post(`{ shop(name: "a") { id id: name } }`), "req.query-invalid body/query/1:24 breaks GraphQL's rule OverlappingFieldsCanBeMerged"},
		"@defer on a fragment":             {post(`{ shop(name: "a") { id ... @defer { name } } }`), "req.query-invalid body/query/1:29 @defer is not supported"},
		"@defer on a spread, deep":         {post(`{ shop(name: "a") { ...A } } fragment A on Shop { ...B @defer(label: "x") } fragment B on Shop { id }`), "req.query-invalid body/query/1:57 @defer is not supported"},
		"another operation that is wrong":  {post(`query A { shop(name: "a") { id } } query B { nothing }`, "operationName", "A"), "req.query-invalid body/query/1:46 breaks GraphQL's rule FieldsOnCorrectType"},
		"a fragment that nobody uses":      {post(`query A { shop(name: "a") { id } } query B { shop(name: "a") { id } } fragment F on Shop { id }`, "operationName", "A"), "req.query-invalid body/query/1:71 breaks GraphQL's rule NoUnusedFragments"},
		"two operations of one name":       {post(`query A { shop(name: "a") { id } } query A { shop(name: "a") { id } }`, "operationName", "A"), "req.query-invalid body/query/1:36 breaks GraphQL's rule UniqueOperationNames"},
		"an error in the one that is sent": {post(`query A { shop(name: 5) { id } } query B { named { name } }`, "operationName", "A"), "req.query-invalid body/query/1:22 breaks GraphQL's rule ValuesOfCorrectType"},
		"a batch":                          {raw(`[{"query": "{ search { __typename } }"}]`), "req.query-invalid body a batch of documents is not supported"},
		"a persisted query":                {post(`{ search { __typename } }`, "extensions", map[string]any{"persistedQuery": map[string]any{}}), "req.query-invalid body/extensions/persistedQuery a persisted query is not supported"},

		"a variable that is missing":       {post(`query($n: String!) { shop(name: $n) { id } }`), "req.variable-invalid body/variables/n is missing"},
		"a variable that is null":          {post(`query($n: String!) { shop(name: $n) { id } }`, "variables", vars(`{"n": null}`)), "req.variable-invalid body/variables/n must not be null"},
		"a variable of another type":       {post(`query($n: String!) { shop(name: $n) { id } }`, "variables", vars(`{"n": 5}`)), "req.variable-invalid body/variables/n is not a value of String"},
		"a variable that nobody declared":  {post(`{ search { __typename } }`, "variables", vars(`{"n": 5}`)), "req.variable-invalid body/variables/n is not declared by the operation"},
		"variables that are no object":     {post(`{ search { __typename } }`, "variables", []int{1}), "req.variable-invalid body/variables is not an object"},
		"a field of an input not there":    {post(`query($f: Filter) { search(filter: $f) { __typename } }`, "variables", vars(`{"f": {"x": 1}}`)), "req.variable-invalid body/variables/f/x is not a field of Filter"},
		"an enum deep in a variable":       {post(`query($f: Filter) { search(filter: $f) { __typename } }`, "variables", vars(`{"f": {"order": {"by": "SIZE"}}}`)), "req.variable-invalid body/variables/f/order/by is not a value of OrderBy"},
		"null for an argument by variable": {post(`query($n: String = "a") { shop(name: $n) { id } }`, "variables", vars(`{"n": null}`)), "req.variable-invalid body/query/shop(name:) must not be null"},
	} {
		m := c.Identify(tc.req)
		var got []string
		for _, f := range c.CheckRequest(tc.req, m) {
			got = append(got, f.Kind+" "+f.At+" "+f.Rule)
		}
		if s := strings.Join(got, "; "); s != tc.want {
			t.Errorf("%s (%s):\n got %s\nwant %s", name, names[m.Status], s, tc.want)
		}
	}
}

// A slash at the end is another path, as it is for REST.
func TestASlashAtTheEnd(t *testing.T) {
	folder := folderOf(t, schemaOfTheShop(t), op("Query.search"))
	folder.Config.Routes = []contract.Route{{Spec: "graphql", Path: "/graphql"}}
	c, err := New(folder, "graphql")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/graphql": "[]", "/graphql/": "[{req.param-invalid path has a slash at its end, and the declared path is /graphql}]"} {
		req := post(`{ search { __typename } }`)
		req.Path = path
		if got := fmt.Sprint(c.CheckRequest(req, c.Identify(req))); got != want {
			t.Errorf("%s: %s", path, got)
		}
	}
}

func TestCheckTheHeadersOfARequest(t *testing.T) {
	c := standard(t)
	for name, tc := range map[string]struct{ header, value, want string }{
		"another media type": {"Content-Type", "text/plain", "[{req.content-type header/content-type is not JSON}]"},
		"no media type":      {"Content-Type", "", "[{req.content-type header/content-type is missing}]"},
		"a charset":          {"Content-Type", "application/json; charset=utf-8", "[]"},
		"no credential":      {"Authorization", "", "[{req.auth-shape header/authorization is missing}]"},
	} {
		req := post(`{ search { __typename } }`)
		req.Header.Set(tc.header, tc.value)
		if got := fmt.Sprint(c.CheckRequest(req, c.Identify(req))); got != tc.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// A finding says where and which rule, and never what was sent.
func TestFindingsHoldNoValue(t *testing.T) {
	c := standard(t)
	const secret = "hunter2"
	for _, req := range []*codec.Request{
		post(`{ shop(name: "a", country: "` + secret + `") { id } }`),
		post(`query($n: Int!) { shop(name: "a") { goods(first: $n) { nodes { sku } } } }`, "variables", vars(`{"n": "`+secret+`"}`)),
		post(`{ search(filter: "` + secret + `") { __typename } }`),
	} {
		findings := c.CheckRequest(req, c.Identify(req))
		if len(findings) == 0 || strings.Contains(fmt.Sprint(findings), secret) {
			t.Errorf("got %v", findings)
		}
	}
}

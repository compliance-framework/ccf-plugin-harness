package gql

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sdl"
)

const shop = `
type Query { people: [Person], shop(name: String!): Shop, search: [Owner!]!, count(kind: Kind = SMALL): Int! }
type Mutation { close(id: ID!): Shop! }
interface Named { name: String! }
union Owner = Person | Shop
enum Kind { SMALL LARGE }
type Person implements Named { name: String!, boss: Person }
type Shop implements Named { id: ID!, name: String!, kind: Kind, owner: Owner, must: Person!, goods(first: Int, after: String, last: Int, before: String): Goods!, price(in: String): Float }
type Goods { nodes: [Good], edges: [GoodEdge], pageInfo: PageInfo!, totalCount: Int! }
type GoodEdge { cursor: String!, node: Good }
type Good { sku: ID! }
type PageInfo { hasNextPage: Boolean!, hasPreviousPage: Boolean!, startCursor: String, endCursor: String }
`

type object = map[string]any

// run answers a query with resolvers, and gives the body, the gaps and the errors as one text.
func run(t *testing.T, document string, variables object, resolvers map[string]func(Field) (any, error)) string {
	t.Helper()
	schema, _, err := sdl.Load([]byte(shop))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(object{"query": document, "variables": variables})
	if err != nil {
		t.Fatal(err)
	}
	calls, _, err := query.Read(body)
	if err != nil {
		t.Fatal(err)
	}
	values, problems := calls[0].Coerce(schema)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	index := &contract.Index{Possible: map[string][]string{"Owner": {"Person", "Shop"}, "Named": {"Person", "Shop"}}}
	answer, err := Execute(schema, index, calls[0], values, func(f Field) (any, bool, error) {
		r := resolvers[f.Coordinate]
		if r == nil {
			return nil, false, nil
		}
		v, err := r(f)
		return v, true, err
	})
	if err != nil {
		return err.Error()
	}
	out, err := json.Marshal(answer.Body(func(err error) map[string]any { return object{"message": err.Error()} }))
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.Gaps) > 0 {
		return string(out) + " gaps " + strings.Join(answer.Gaps, " ")
	}
	return string(out)
}

func give(v any) func(Field) (any, error) { return func(Field) (any, error) { return v, nil } }

func TestExecute(t *testing.T) {
	person := object{"__typename": "Person", "name": "p"}
	aShop := func(more object) object {
		out := object{"__typename": "Shop", "id": "1", "name": "s", "kind": nil}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	echo := func(f Field) (any, error) { return aShop(object{"name": f.Args["name"]}), nil }
	const inShop = `{ shop(name: "a") { `
	for name, tc := range map[string]struct {
		query     string
		variables object
		resolvers map[string]func(Field) (any, error)
		want      string
	}{
		"a leaf of the object":     {inShop + `id name } }`, nil, map[string]func(Field) (any, error){"Query.shop": echo}, `{"data":{"shop":{"id":"1","name":"a"}}}`},
		"aliases":                  {`{ a: shop(name: "x") { n: name } b: shop(name: "y") { n: name __typename } }`, nil, map[string]func(Field) (any, error){"Query.shop": echo}, `{"data":{"a":{"n":"x"},"b":{"__typename":"Shop","n":"y"}}}`},
		"a variable":               {`query($n: String!) { shop(name: $n) { name } }`, object{"n": "v"}, map[string]func(Field) (any, error){"Query.shop": echo}, `{"data":{"shop":{"name":"v"}}}`},
		"a default of the schema":  {`{ count }`, nil, map[string]func(Field) (any, error){"Query.count": func(f Field) (any, error) { return len(fmt.Sprint(f.Args["kind"])), nil }}, `{"data":{"count":5}}`},
		"a default of the query":   {`query($k: Kind = LARGE) { count(kind: $k) }`, nil, map[string]func(Field) (any, error){"Query.count": func(f Field) (any, error) { return f.Args["kind"].(string), nil }}, `{"data":{"count":"LARGE"}}`},
		"fragments and conditions": {`query($no: Boolean = false) { shop(name: "a") { ...F id @include(if: $no) name @skip(if: $no) ... on Named { again: name } } } fragment F on Shop { kind }`, nil, map[string]func(Field) (any, error){"Query.shop": echo}, `{"data":{"shop":{"again":"a","kind":null,"name":"a"}}}`},
		"a union":                  {`{ search { __typename ... on Person { name } ... on Shop { id } } }`, nil, map[string]func(Field) (any, error){"Query.search": give([]object{person, aShop(nil)})}, `{"data":{"search":[{"__typename":"Person","name":"p"},{"__typename":"Shop","id":"1"}]}}`},
		"an empty list":            {`{ search { __typename } }`, nil, map[string]func(Field) (any, error){"Query.search": give([]object{})}, `{"data":{"search":[]}}`},
		"a null":                   {inShop + `id } }`, nil, map[string]func(Field) (any, error){"Query.shop": give(nil)}, `{"data":{"shop":null}}`},
		"a mutation":               {`mutation { close(id: "1") { id } }`, nil, map[string]func(Field) (any, error){"Mutation.close": give(aShop(nil))}, `{"data":{"close":{"id":"1"}}}`},

		"a subscription":                   {`subscription { count }`, nil, nil, "the schema has no such operation"},
		"a field that the schema has not":  {`{ nothing }`, nil, nil, `{"data":{}} gaps Query.nothing`},
		"no resolver":                      {inShop + `id } }`, nil, nil, `{"data":{"shop":null}} gaps Query.shop`},
		"an object below without one":      {inShop + `id owner { __typename } must { name } } }`, nil, map[string]func(Field) (any, error){"Query.shop": echo}, `{"data":{"shop":{"id":"1","must":null,"owner":null}}} gaps Shop.must Shop.owner`},
		"a leaf that nobody filled":        {inShop + `price } }`, nil, map[string]func(Field) (any, error){"Query.shop": echo}, `{"data":{"shop":{"price":null}}} gaps Shop.price`},
		"an argument that nobody looks at": {inShop + `price(in: "EUR") } }`, nil, map[string]func(Field) (any, error){"Query.shop": give(aShop(object{"price": 1}))}, `{"data":{"shop":{"price":null}}} gaps Shop.price`},

		"an error":                        {inShop + `id owner { __typename } } }`, nil, map[string]func(Field) (any, error){"Query.shop": echo, "Shop.owner": func(Field) (any, error) { return nil, errors.New("no") }}, `{"data":{"shop":{"id":"1","owner":null}},"errors":[{"message":"no","path":["shop","owner"]}]}`},
		"an error of what cannot be null": {inShop + `id must { name } } }`, nil, map[string]func(Field) (any, error){"Query.shop": echo, "Shop.must": func(Field) (any, error) { return nil, errors.New("no") }}, `{"data":{"shop":null},"errors":[{"message":"no","path":["shop","must"]}]}`},
		"up to the root":                  {`{ count }`, nil, map[string]func(Field) (any, error){"Query.count": func(Field) (any, error) { return nil, errors.New("no") }}, `{"data":null,"errors":[{"message":"no","path":["count"]}]}`},
		"an error in an item":             {`{ people { boss { name } name } }`, nil, map[string]func(Field) (any, error){"Query.people": give([]object{person, person}), "Person.boss": func(Field) (any, error) { return object{}, nil }, "Person.name": func(f Field) (any, error) { return nil, errors.New("no") }}, `{"data":{"people":[null,null]},"errors":[{"message":"no","path":["people",0,"boss","name"]},{"message":"no","path":["people",0,"name"]},{"message":"no","path":["people",1,"boss","name"]},{"message":"no","path":["people",1,"name"]}]}`},
		"an error in a needed item":       {`{ search { ... on Person { name } } }`, nil, map[string]func(Field) (any, error){"Query.search": give([]object{person}), "Person.name": func(f Field) (any, error) { return nil, errors.New("no") }}, `{"data":null,"errors":[{"message":"no","path":["search",0,"name"]}]}`},

		// What the schema forbids is written as it is, for the proxy to find.
		"null for what cannot be null": {`{ count }`, nil, map[string]func(Field) (any, error){"Query.count": give(nil)}, `{"data":{"count":null}}`},
		"null in a list":               {`{ search { __typename } }`, nil, map[string]func(Field) (any, error){"Query.search": give([]any{person, nil})}, `{"data":{"search":[{"__typename":"Person"},null]}}`},
		"no list":                      {`{ search { __typename } }`, nil, map[string]func(Field) (any, error){"Query.search": give(person)}, `{"data":{"search":{"__typename":"Person","name":"p"}}}`},
		"a type that cannot be":        {`{ search { __typename } }`, nil, map[string]func(Field) (any, error){"Query.search": give([]object{{"__typename": "Good"}})}, `Query.search: an object for Owner needs a __typename that Owner can be`},
		"one that nobody knows":        {`{ search { __typename } }`, nil, map[string]func(Field) (any, error){"Query.search": give([]object{{}})}, `Query.search: an object for Owner needs a __typename that Owner can be`},
		"a text for an object":         {inShop + `id } }`, nil, map[string]func(Field) (any, error){"Query.shop": give("x")}, `{"data":{"shop":"x"}}`},
	} {
		if got := run(t, tc.query, tc.variables, tc.resolvers); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

// A list in a list in a list has more items than an answer may.
func TestAnAnswerThatIsTooLarge(t *testing.T) {
	people := make([]object, 1000)
	for i := range people {
		people[i] = object{"__typename": "Person", "name": "p"}
	}
	names := ""
	for i := range 250 {
		names += fmt.Sprintf("n%d: name ", i)
	}
	calls := 0
	name := func(Field) (any, error) { calls++; return "p", nil }
	if got := run(t, `{ search { ... on Person { `+names+` } } }`, nil, map[string]func(Field) (any, error){"Query.search": give(people), "Person.name": name}); got != ErrTooLarge.Error() || calls > maxFields {
		t.Errorf("got %.200s after %d calls", got, calls)
	}
}

func at(place int, item any) string {
	c, _ := cursor(place, item)
	return c
}

func TestConnection(t *testing.T) {
	items := []string{"a", "b", "c", "d", "e"}
	for name, tc := range map[string]struct {
		args object
		want string // the items, then whether there is one before and after
	}{
		"all":                      {object{}, "[a b c d e] false false"},
		"the first":                {object{"first": 2}, "[a b] false true"},
		"after a cursor":           {object{"first": 2, "after": at(2, "b")}, "[c d] true true"},
		"the end":                  {object{"first": 2, "after": at(4, "d")}, "[e] true false"},
		"after the last":           {object{"first": 2, "after": at(5, "e")}, "[] true false"},
		"the last":                 {object{"last": 2}, "[d e] true false"},
		"the last before":          {object{"last": 2, "before": at(4, "d")}, "[b c] true true"},
		"before the first":         {object{"before": at(1, "a")}, "[] false true"},
		"first and last":           {object{"first": 3, "last": 1}, "[c] true true"},
		"an empty cursor":          {object{"after": ""}, errCursor.Error()},
		"after and before crossed": {object{"after": at(4, "d"), "before": at(2, "b")}, "[] true true"},
		"none":                     {object{"first": 0}, "[] false true"},
		"more than there are":      {object{"first": 99999}, "[a b c d e] false false"},
		"null is not given":        {object{"first": nil, "after": nil}, "[a b c d e] false false"},
		"an item that moved":       {object{"first": 1, "after": at(9, "b")}, "[c] true true"},
		"below nothing":            {object{"first": -1}, "first must not be below 0"},
		"a cursor from nowhere":    {object{"after": "x"}, errCursor.Error()},
		"one of another list":      {object{"after": at(2, "x")}, errCursor.Error()},
		"one without a number":     {object{"before": "Y3Vyc29yOnYxOng="}, errCursor.Error()},
		"one of something else":    {object{"before": "MTphYzhkODM0MmJiYjIzNjJk"}, errCursor.Error()},
	} {
		c, err := Connection(items, tc.args)
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			info := c["pageInfo"].(object)
			got = fmt.Sprint(c["nodes"], " ", info["hasPreviousPage"], " ", info["hasNextPage"])
			nodes, edges := c["nodes"].([]any), c["edges"].([]any)
			if c["totalCount"] != 5 || len(nodes) != len(edges) || (info["endCursor"] == nil) != (len(nodes) == 0) || len(edges) > 0 && (edges[len(edges)-1].(object)["cursor"] != info["endCursor"] || edges[0].(object)["cursor"] != info["startCursor"]) {
				t.Errorf("%s: %v", name, c)
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
	if _, err := Connection([]any{func() {}}, nil); err == nil {
		t.Error("an item without a JSON form has a cursor")
	}
	// Two items that are alike have a cursor each.
	c, err := Connection([]string{"a", "a", "b"}, object{"first": 1, "after": at(2, "a")})
	if err != nil || fmt.Sprint(c["nodes"]) != "[b]" {
		t.Errorf("got %v, %v", c, err)
	}
}

// A client that follows the cursors sees every item once.
func TestCursorsAreFollowed(t *testing.T) {
	items, seen, args := []int{1, 2, 3, 4, 5, 6, 7}, []any{}, object{"first": 3}
	for range items {
		c, err := Connection(items, args)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, c["nodes"].([]any)...)
		info := c["pageInfo"].(object)
		if info["hasNextPage"] == false {
			break
		}
		args["after"] = info["endCursor"]
	}
	if fmt.Sprint(seen) != "[1 2 3 4 5 6 7]" {
		t.Errorf("got %v", seen)
	}
}

package specs

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func graphDiff(from, to string, scope ...contract.ScopeOperation) (string, error) {
	d, err := Diff(Version{Data: []byte(from)}, Version{Data: []byte(to)}, scope)
	if err != nil {
		return "", err
	}
	var out []string
	for _, c := range d.Scoped {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %v", c.Change, c.At, c.Breaking)))
	}
	return strings.Join(out, "; "), nil
}

// Each change is compared in both directions: what is new one way is gone the other way.
func TestDiffOfSchemasFindsEveryChange(t *testing.T) {
	good := string(testdata(t, "shop.graphql"))
	scope := graph("Query.shop", "Shop.goods", "Shop.owner", "Shop.shop", "Person.boss")
	for name, tc := range map[string]struct {
		from, to   string
		there, bck string
	}{
		"root field":                      {"  shop(name: String!, \"Where.\" country: Country = NL): Shop\n", "", "operation-removed  true", ""},
		"optional argument":               {"shop(name: String!,", "shop(name: String!, more: Int,", "param-added Root.shop(more:) false", "param-removed Root.shop(more:) true"},
		"required argument":               {"shop(name: String!,", "shop(name: String!, more: Int!,", "param-added Root.shop(more:) true", "param-removed Root.shop(more:) true"},
		"required argument with default":  {"shop(name: String!,", "shop(name: String!, more: Int! = 1,", "param-added Root.shop(more:) false", "param-removed Root.shop(more:) true"},
		"argument that may be left out":   {"shop(name: String!,", "shop(name: String,", "param-changed Root.shop(name:) false", "param-changed Root.shop(name:) true"},
		"argument of another type":        {"shop(name: String!,", "shop(name: ID!,", "param-changed Root.shop(name:) true", "param-changed Root.shop(name:) true"},
		"argument that is a list":         {"shop(name: String!,", "shop(name: [String!]!,", "param-changed Root.shop(name:) true", "param-changed Root.shop(name:) true"},
		"another default":                 {"country: Country = NL", "country: Country = BR", "param-changed Root.shop(country:) true", "param-changed Root.shop(country:) true"},
		"no default":                      {"country: Country = NL", "country: Country", "param-changed Root.shop(country:) true", "param-changed Root.shop(country:) true"},
		"a default for what was required": {"shop(name: String!,", "shop(name: String! = \"x\",", "param-changed Root.shop(name:) false", "param-changed Root.shop(name:) true"},
		"argument of a leaf":              {"since(zone: String)", "since(zone: String, at: Int!)", "param-added Shop.since(at:) true", "param-removed Shop.since(at:) true"},
		"argument of a connection":        {"goods(first: Int,", "goods(first: Int!,", "param-changed Shop.goods(first:) true", "param-changed Shop.goods(first:) false"},
		"value of an argument":            {"enum Country { NL BR }", "enum Country { NL BR PT }", "param-changed Country.PT false", "param-changed Country.PT true"},
		"field of an input":               {"then: Order }", "then: Order, down: Boolean }", "param-added Order.down false", "param-removed Order.down true"},
		"required field of an input":      {"then: Order }", "then: Order, down: Boolean! }", "param-added Order.down true", "param-removed Order.down true"},
		"input of another kind":           {"input Order { by: OrderBy! = PRICE, then: Order }", "scalar Order", "param-changed Order true", "param-changed Order true"},
		"leaf":                            {"  kind: Kind!\n", "  kind: Kind!\n  size: Int\n", "response-field-added Shop.size false", "response-field-removed Shop.size true"},
		"leaf with a required argument":   {"  kind: Kind!\n", "  kind: Kind!\n  size(of: Int!): Int\n", "response-field-added Shop.size false", "response-field-removed Shop.size true"},
		"object outside the scope":        {"  kind: Kind!\n", "  kind: Kind!\n  sister: Shop\n", "", ""},
		"object that the scope has":       {"  boss: Person\n", "", "response-field-removed Person.boss true", "response-field-added Person.boss false"},
		"field that may be null":          {"  kind: Kind!\n", "  kind: Kind\n", "response-field-changed Shop.kind true", "response-field-changed Shop.kind true"},
		"field of another type":           {"sku: ID!", "sku: String!", "response-field-changed Good.sku true", "response-field-changed Good.sku true"},
		"list in a list":                  {"nodes: [Good]", "nodes: [Good!]", "response-field-changed GoodConnection.nodes true", "response-field-changed GoodConnection.nodes true"},
		"leaf that is an object now":      {"price: Float", "price: Box", "response-field-changed Good.price true", "response-field-added Good.price false"},
		"field of a connection":           {", totalCount: Int!, shop", ", shop", "response-field-removed GoodConnection.totalCount true", "response-field-added GoodConnection.totalCount false"},
		"field behind a union":            {"  boss: Person\n", "  boss: Person\n  age: Int\n", "response-field-added Person.age false", "response-field-removed Person.age true"},
		"type of a union":                 {"= Person | Shop", "= Person | Shop | Good", "response-field-changed Owner = Good true", "response-field-changed Owner = Good true"},
		"interface of a type":             {"type Person implements Node & Named", "type Person implements Node", "response-field-removed Person implements Named true", "response-field-added Person implements Named false"},
		"field of an interface":           {"interface Node { id: ID! }", "interface Node { id: ID }", "response-field-changed Node.id true", "response-field-changed Node.id true"},
		"value of an answer":              {"enum Kind { SMALL", "enum Kind { TINY SMALL", "response-field-changed Kind.TINY true", "response-field-changed Kind.TINY true"},
		"scalar that is an enum":          {"scalar Date\n", "enum Date { TODAY }\n", "response-field-changed Date true", "response-field-changed Date true"},
		"directive of a type":             {"Owned @topic(name: GOODS)", "Owned @topic(name: PEOPLE)", "response-field-changed Shop true", "response-field-changed Shop true"},
		"directive of a field":            {"sku: ID!", "sku: ID! @topic(name: GOODS)", "response-field-changed Good.sku true", "response-field-changed Good.sku true"},
		"directive of an input":           {"input Order {", "input Order @topic(name: GOODS) {", "param-changed Order true", "param-changed Order true"},
		"what a directive means":          {"directive @topic(name: Topic!", "directive @topic(more: Int = 1, name: Topic!", "response-field-changed @topic true", "response-field-changed @topic true"},
		"name of the root type":           {"Root", "Query", "response-field-changed Root true", "response-field-changed Query true"},

		"words":                         {"\"One shop.\"", "\"\"\"Another text.\"\"\"", "", ""},
		"deprecated":                    {"SMALL LARGE OLD @deprecated", "SMALL @deprecated(reason: \"x\") LARGE OLD", "", ""},
		"values in another order":       {"SMALL LARGE OLD", "OLD SMALL LARGE", "", ""},
		"union in another order":        {"= Person | Shop", "= Shop | Person", "", ""},
		"interfaces in another order":   {"Node & Named & Owned", "Owned & Named & Node", "", ""},
		"something outside the scope":   {"width: Int", "width: String", "", ""},
		"an argument outside the scope": {"node(id: ID!)", "node(id: ID!, x: Int!)", "", ""},
	} {
		other := strings.Replace(good, tc.from, tc.to, 1)
		if name == "name of the root type" {
			other = strings.ReplaceAll(good, tc.from, tc.to)
		}
		if other == good {
			t.Errorf("%s: %q is not in the schema", name, tc.from)
		}
		got, err := graphDiff(good, other, scope)
		if err != nil || got != tc.there {
			t.Errorf("%s: got  %s, %v\nwant %s", name, got, err, tc.there)
		}
		if got, err = graphDiff(other, good, scope); err != nil || got != tc.bck {
			t.Errorf("%s, back: got  %s, %v\nwant %s", name, got, err, tc.bck)
		}
	}
}

func TestDiffOfTheOperationsOfASchema(t *testing.T) {
	good := string(testdata(t, "shop.graphql"))
	other := strings.Replace(strings.Replace(good, "  close(input", "  \"\"\"\n  Shuts\n  it.\n  \"\"\"\n  shut(input", 1), "  named: Named\n", "", 1)
	d, err := Diff(Version{Name: "1", Data: []byte(good)}, Version{Name: "2", Data: []byte(other)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	added, removed := []contract.SpecOperation{{ID: "Mutation.shut", Summary: "Shuts it."}}, []contract.SpecOperation{{ID: "Mutation.close"}, {ID: "Query.named"}}
	if !d.Changed || d.From.Version != "1" || d.To.Version != "2" || !slices.Equal(d.Added, added) || !slices.Equal(d.Removed, removed) {
		t.Errorf("got %+v", d)
	}
}

// What cannot be compared is said, and never called unchanged.
func TestDiffOfSchemasThatIsRefused(t *testing.T) {
	good := string(testdata(t, "shop.graphql"))
	many := "type Query { all: All }\ninterface All { id: ID }\n"
	for i := range maxPossible + 1 {
		many += fmt.Sprintf("type T%d implements All { id: ID }\n", i)
	}
	garden := strings.Replace(good, "  empty: Holder\n", "  empty: Holder\n  garden: Garden\n", 1) + "type Garden { trees: Int, gate: Box }"
	for name, tc := range map[string]struct {
		from, to string
		scope    contract.ScopeOperation
		want     string
	}{
		"another format":                  {good, older, graph("Query.shop"), "the newer version: has the format openapi, and the older one graphql"},
		"a newer version that is broken":  {good, good + "type A { b: Gone }", graph("Query.shop"), "the newer version: "},
		"a field that neither has":        {good, good, graph("Query.shop", "Shop.none"), "Shop.none"},
		"a field that nothing leads to":   {good, good, graph("Query.shop", "Good.shop"), "nothing in its fields leads from the root field to Good.shop"},
		"a new one that nothing leads to": {good, garden, graph("Query.shop", "Garden.gate"), "nothing in its fields leads from the root field to Garden.gate: list Shop.garden too"},
		"an interface of too many":        {many, many, graph("Query.all"), "the scope names none of them"},
	} {
		if got, err := graphDiff(tc.from, tc.to, tc.scope); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %q, %v", name, got, err)
		} else if _, ok := errors.AsType[*UnreadableError](err); !ok && name != "a field that neither has" {
			t.Errorf("%s: got a %T", name, err)
		}
	}
	// Of an interface with too many types those count that the scope names.
	less := strings.Replace(strings.Replace(many, "type T3 implements All { id: ID }", "type T3 { id: ID }", 1), "type T4 implements All { id: ID }", "type T4 { id: ID }", 1) + "type T99 implements All { id: ID }\ntype T98 implements All { id: ID }"
	if got, err := graphDiff(many, less, graph("Query.all", "T3.id")); err != nil || got != "response-field-changed All = T3 true; response-field-removed T3 implements All true" && got != "response-field-changed All = T3 true" {
		t.Errorf("got %s, %v", got, err)
	}
	// A coordinate that comes with the newer version is new, and with a type that comes with it too.
	newer := strings.Replace(good, "  empty: Holder\n", "  empty: Holder\n  garden: Garden\n", 1) + "type Garden { trees: Int, gate: Box }"
	if got, err := graphDiff(good, newer, graph("Query.shop", "Shop.garden", "Garden.gate")); err != nil || got != "response-field-added Shop.garden false" {
		t.Errorf("got %s, %v", got, err)
	}
}

// Types that all refer to each other have more ways through them than anybody can walk.
func TestDiffOfATangleOfTypes(t *testing.T) {
	var scope []string
	tangle := func(leaf string) string {
		b := "type Query { a(in: I0): T0 }\n"
		scope = nil
		for i := range 60 {
			b += fmt.Sprintf("type T%d { leaf: %s", i, leaf)
			in := fmt.Sprintf("input I%d { leaf: %s", i, leaf)
			for j := range 60 {
				b += fmt.Sprintf(", f%d(in: I%d): T%d", j, j, j)
				in += fmt.Sprintf(", f%d: I%d", j, j)
				scope = append(scope, fmt.Sprintf("T%d.f%d", i, j))
			}
			b += " }\n" + in + " }\n"
		}
		return b
	}
	start := time.Now()
	got, err := graphDiff(tangle("Int"), tangle("String"), graph("Query.a", scope...))
	if err != nil || strings.Count(got, "changed") != 120 || time.Since(start) > 30*time.Second {
		t.Errorf("%v, %.100s after %v", err, got, time.Since(start))
	}
}

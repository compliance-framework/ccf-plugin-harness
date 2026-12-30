package specs

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func graph(id string, fields ...string) contract.ScopeOperation {
	return contract.ScopeOperation{ID: id, Spec: "graphql", Fields: fields}
}

// kept lists the types of a subset with their fields, members or values.
func kept(t *testing.T, scope ...contract.ScopeOperation) (map[string]string, *Derived) {
	t.Helper()
	d, err := Derive(testdata(t, "shop.graphql"), scope, "")
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseGraphQL(d.Subset)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name, def := range g.schema.Types {
		if def.BuiltIn {
			continue
		}
		list := slices.Clone(def.Types)
		for _, f := range def.Fields {
			if !strings.HasPrefix(f.Name, "__") {
				list = append(list, f.Name)
			}
		}
		for _, v := range def.EnumValues {
			list = append(list, v.Name)
		}
		out[name] = strings.Join(append(list, def.Interfaces...), " ")
	}
	return out, d
}

func TestSubsetOfASchema(t *testing.T) {
	for name, tc := range map[string]struct {
		scope []contract.ScopeOperation
		want  map[string]string // in what has to be there
		gone  string
	}{
		"a root field and its leaves": {[]contract.ScopeOperation{graph("Query.shop")},
			map[string]string{"Root": "shop", "Shop": "id name opened since kind Node Named", "Kind": "SMALL LARGE OLD", "Country": "NL BR", "Topic": "PEOPLE GOODS", "Weight": "grams", "Date": "", "Named": "id name Node"},
			"Owned Owner Person Good Changes CloseInput Unused PageInfo"},
		"a connection": {[]contract.ScopeOperation{graph("Query.shop", "Shop.goods")},
			map[string]string{"Shop": "id name opened since kind goods Node Named", "GoodConnection": "edges nodes pageInfo totalCount", "GoodEdge": "cursor node", "Good": "sku price", "PageInfo": "endCursor hasNextPage hasPreviousPage startCursor",
				"Order": "by then", "OrderBy": "PRICE NAME"}, "Box NoEdge PersonConnection"},
		"an interface": {[]contract.ScopeOperation{graph("Query.node")},
			map[string]string{"Person": "id name Node Named", "Shop": "id name opened since kind Node Named"}, "Good"},
		"what an interface has, its types have": {[]contract.ScopeOperation{graph("Query.named", "Named.shop")},
			map[string]string{"Named": "id name shop Node", "Person": "id name shop Node Named", "Shop": "id name shop opened since kind Node Named"}, "Owner"},
		"a union": {[]contract.ScopeOperation{graph("Query.shop", "Shop.owner")},
			map[string]string{"Owner": "Person Shop", "Shop": "id name opened since kind owner Node Named", "Person": "id name Node Named"}, "Owned Good"},
		"a list of a union": {[]contract.ScopeOperation{graph("Query.search", "Person.boss")},
			map[string]string{"Owner": "Person Shop", "Person": "id name boss Node Named", "Filter": "text order"}, "Good"},
		"a type without a leaf": {[]contract.ScopeOperation{graph("Query.shop", "Shop.empty")},
			map[string]string{"Holder": "inner"}, "Good"},
		"a mutation": {[]contract.ScopeOperation{graph("Mutation.close", "ClosePayload.shop")},
			map[string]string{"Changes": "close", "ClosePayload": "shop done", "CloseInput": "shop reason", "Root": "id"}, "Subscriptions"},
	} {
		got, d := kept(t, tc.scope...)
		for kind, want := range tc.want {
			if got[kind] != want {
				t.Errorf("%s: %s has %q, want %q", name, kind, got[kind], want)
			}
		}
		for kind := range strings.FieldsSeq(tc.gone) {
			if _, there := got[kind]; there {
				t.Errorf("%s: %s is in the subset", name, kind)
			}
		}
		if d.Format != contract.FormatGraphQL || !slices.Equal(d.Transforms, []string{stripDeprecated}) || strings.Contains(string(d.Subset), "@deprecated") || strings.Contains(string(d.Subset), "@unused") {
			t.Errorf("%s: got %s, %v\n%s", name, d.Format, d.Transforms, d.Subset)
		}
	}
}

// The same scope gives the same bytes, also out of the subset itself, and what comes out is always a schema.
func TestSubsetOfASubset(t *testing.T) {
	data := testdata(t, "shop.graphql")
	g, err := parseGraphQL(data)
	if err != nil {
		t.Fatal(err)
	}
	var coordinates []string
	for name, def := range g.schema.Types {
		for _, f := range def.Fields {
			if (def.Kind == "OBJECT" || def.Kind == "INTERFACE") && !def.BuiltIn && !strings.HasPrefix(f.Name, "__") {
				coordinates = append(coordinates, name+"."+f.Name)
			}
		}
	}
	slices.Sort(coordinates)
	roots := []string{"Query.shop", "Query.node", "Query.named", "Query.search", "Mutation.close"}
	r, derived, hinted := rand.New(rand.NewPCG(1, 2)), 0, 0
	for range 400 {
		var scope []contract.ScopeOperation
		for _, id := range roots {
			if op := graph(id); r.IntN(2) == 0 {
				for _, c := range coordinates {
					if r.IntN(4) == 0 {
						op.Fields = append(op.Fields, c)
					}
				}
				scope = append(scope, op)
			}
		}
		if len(scope) == 0 {
			continue
		}
		first, err := Derive(data, scope, "")
		for err != nil && strings.Contains(err.Error(), "nothing in its fields leads") { // one field less
			id, _, _ := strings.Cut(err.Error(), ":")
			i := slices.IndexFunc(scope, func(op contract.ScopeOperation) bool { return op.ID == id })
			if of, says, _ := strings.Cut(strings.TrimPrefix(err.Error(), id+": nothing in its fields leads from the root field to "), ": list "); says != "" { // what it says is enough
				hinted++
				more := scope[i]
				more.Fields = append(slices.Clone(more.Fields), strings.Split(strings.TrimSuffix(says, " too"), ", ")...)
				if _, err := Derive(data, []contract.ScopeOperation{more}, ""); err != nil && strings.Contains(err.Error(), "root field to "+of+":") {
					t.Fatalf("%v: %v", more, err)
				}
			}
			scope[i].Fields = slices.DeleteFunc(scope[i].Fields, func(f string) bool {
				return strings.Contains(err.Error(), "root field to "+f+":") || strings.HasSuffix(err.Error(), "root field to "+f+", and the schema has no way there")
			})
			first, err = Derive(data, scope, "")
		}
		if err != nil {
			t.Fatalf("%v: %v", scope, err)
		}
		derived++
		if second, err := Derive(first.Subset, scope, ""); err != nil || string(second.Subset) != string(first.Subset) || len(second.Transforms) != 0 {
			t.Fatalf("%v: %v\n%s\nand then\n%s", scope, err, first.Subset, second.Subset)
		}
	}
	if hinted < 300 {
		t.Errorf("only %d fields were missing", hinted)
	}
	if derived < 300 {
		t.Errorf("only %d scopes gave a subset", derived)
	}
}

func TestIndexOfASchema(t *testing.T) {
	_, d := kept(t, graph("Query.shop"))
	x, err := contract.ParseIndex("index.json", d.Index)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"query": "Root", "mutation": "Changes", "subscription": "Subscriptions"}; !maps.Equal(x.Roots, want) {
		t.Errorf("roots: %v", x.Roots)
	}
	for field, want := range map[string]string{"Root.search": "[Owner!]!", "Shop.goods": "GoodConnection!", "Named.shop": "Shop", "Order.by": "", "Root.__schema": "", "Subscriptions.closed": "Shop"} {
		if x.Fields[field] != want {
			t.Errorf("%s is %q, want %q", field, x.Fields[field], want)
		}
	}
	for kind, want := range map[string]string{"Order": "INPUT_OBJECT", "Owner": "UNION", "Date": "SCALAR", "Unused": "ENUM", "String": "", "__Type": ""} {
		if x.Kinds[kind] != want {
			t.Errorf("%s is %q, want %q", kind, x.Kinds[kind], want)
		}
	}
	if got := fmt.Sprint(x.Possible); got != "map[Named:[Person Shop] Node:[Person Root Shop] Owned:[Shop] Owner:[Person Shop]]" {
		t.Errorf("possible: %s", got)
	}
	if lines := strings.Count(string(d.Index), "\n"); lines > len(x.Kinds)+20 {
		t.Errorf("the index has %d lines for %d types", lines, len(x.Kinds))
	}
	for op, what := range map[string]string{"Query.shop": "", "Mutation.close": "", "Query.close": "Query.close", "Root.shop": "Root.shop", "Query.none": "Query.none"} {
		if got, ok := x.Has(graph(op)); got != what || ok != (what == "") {
			t.Errorf("%s: the index lacks %q", op, got)
		}
	}
}

func TestSchemasThatAreRefused(t *testing.T) {
	good := string(testdata(t, "shop.graphql"))
	many := "type Query { all: All }\ninterface All { id: ID }\n"
	for i := range maxPossible + 1 {
		many += fmt.Sprintf("type T%d implements All { id: ID }\n", i)
	}
	for name, tc := range map[string]struct {
		text  string
		scope contract.ScopeOperation
		want  string
	}{
		"no schema":                     {"not a schema", graph("Query.shop"), "cannot be read as a GraphQL schema"},
		"a web page":                    {"<html></html>", graph("Query.shop"), "this is a web page and no specification"},
		"Swagger as YAML":               {"swagger: \"2.0\"\ninfo: {}\n", graph("Query.shop"), "the specification is Swagger 2.0"},
		"nothing":                       {"", graph("Query.shop"), "cannot be read"},
		"no queries":                    {"type A { a: Int }", graph("Query.shop"), "has no queries"},
		"a type that is not there":      {"type Query { a: Gone }", graph("Query.a"), "Undefined type Gone"},
		"an interface that differs":     {"type Query { a: A }\ninterface I { b: Int }\ntype A implements I { a: Int }", graph("Query.a"), "must have a field called b"},
		"too deep":                      {"type Query { a(b: X = " + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "): Int }", graph("Query.a"), "nesting depth"},
		"an operation":                  {good, graph("Query.none"), "Query.none"},
		"a mutation that is a query":    {good, graph("Mutation.shop"), "Mutation.shop"},
		"a field":                       {good, graph("Query.shop", "Shop.none"), "Shop.none"},
		"a field of an input":           {good, graph("Query.shop", "Order.by"), "Order.by"},
		"a field that nothing leads to": {good, graph("Query.shop", "Good.shop"), "Query.shop: nothing in its fields leads from the root field to Good.shop: list Shop.goods too"},
		"after a field of the scope":    {good, graph("Query.shop", "Shop.empty", "Person.boss", "Good.box"), "to Person.boss: list Holder.person too"},
		"the one with fewer steps":      {good, graph("Query.shop", "ClosePayload.shop"), "to ClosePayload.shop, and the schema has no way there"},
		"two that are missing":          {good, graph("Query.shop", "Box.width"), "to Box.width: list Shop.goods, Good.box too"},
		"of an interface":               {good, graph("Mutation.close", "Named.shop"), "to Named.shop: list ClosePayload.shop too"},
		"through an interface":          {good, graph("Query.named", "Good.box"), "to Good.box: list Shop.goods too"},
		"introspection":                 {good, graph("Query.__schema"), "Query.__schema"},
		"an interface of too many":      {many, graph("Query.all"), "All stands for 51 types, and the scope names none of them"},
	} {
		if _, err := Derive([]byte(tc.text), []contract.ScopeOperation{tc.scope}, ""); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	var unknown *UnknownOperationError
	if _, err := Derive([]byte(good), []contract.ScopeOperation{graph("Query.none")}, ""); !errors.As(err, &unknown) {
		t.Errorf("got %v", err)
	}
	if d, err := Derive([]byte(many), []contract.ScopeOperation{graph("Query.all", "T3.id")}, ""); err != nil || !strings.Contains(string(d.Subset), "type T3 ") || strings.Contains(string(d.Subset), "type T4 ") {
		t.Errorf("a type that is named: %v, %+v", err, d)
	}
}

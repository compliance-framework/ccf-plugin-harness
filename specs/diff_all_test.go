package specs

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func diffOfAll(t *testing.T, from, to string) *contract.SpecDiff {
	t.Helper()
	d, err := Diff(Version{Data: []byte(from)}, Version{Data: []byte(to)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Compared != contract.ComparedAll || len(d.Scoped) != 0 || d.Unscoped == nil {
		t.Errorf("without a scope: got %+v", d)
	}
	return d
}

func withOps(changes []contract.SpecChange) string {
	var out []string
	for _, c := range changes {
		out = append(out, fmt.Sprintf("%s %s %s %v", c.Op, c.Change, c.At, c.Breaking))
	}
	return strings.Join(out, "; ")
}

// Without a scope every operation that both versions have is compared, whatever the format is, and the report has what
// changed in a place of its own.
func TestDiffWithoutAScope(t *testing.T) {
	iam, shop := testdata(t, "aws/iam.json"), string(testdata(t, "shop.graphql"))
	for name, tc := range map[string]struct {
		from, to string
		want     string // op change at breaking
	}{
		"smithy": {string(iam), string(edit(t, iam, `AWSIdentityManagementV20100508|traits|aws.auth#sigv4 = {"name": "x"}`, `GetUserRequest|members|UserName`, `Tag|members|Key`)),
			"GetAccountPasswordPolicy security-changed security true; GetUser param-removed input/UserName true; GetUser security-changed security true; GetUser response-field-removed output/User/Tags/[]/Key true; " +
				"ListUsers security-changed security true; ListUsers response-field-removed output/Users/[]/Tags/[]/Key true"},
		"openapi": {older, strings.NewReplacer("login: { type: string }", "name: { type: string }", "summary: List things", "security: [{ key: [] }]").Replace(older),
			"things/list security-changed security true; things/list response-field-removed 200/[]/either/login true; things/list response-field-added 200/[]/either/name false; " +
				"things/list response-field-removed 200/[]/owner/login true; things/list response-field-added 200/[]/owner/name false"},
		// The mutation leads to Shop and to Box as well, and in more steps.
		"graphql": {shop, strings.NewReplacer("since(zone: String)", "since(zone: String!)", "Box { width: Int", "Box { height: Int", "done: Boolean!", "done: Boolean").Replace(shop),
			"Mutation.close response-field-changed ClosePayload.done true; Query.shop param-changed Shop.since(zone:) true; Query.shop response-field-added Box.height false; Query.shop response-field-removed Box.width true"},
	} {
		d := diffOfAll(t, tc.from, tc.to)
		got := strings.Split(withOps(d.Unscoped), "; ")
		want := strings.Split(tc.want, "; ")
		slices.Sort(got)
		slices.Sort(want)
		if !d.Changed || !slices.Equal(got, want) {
			t.Errorf("%s: changed is %v\n got %s\nwant %s", name, d.Changed, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
		}
		if d := diffOfAll(t, tc.from, tc.from+"\n"); d.Changed || len(d.Unscoped) != 0 {
			t.Errorf("%s: differs from itself: %+v", name, d)
		}
	}
}

// Whatever a scope finds is found without one too, for each case of the tables.
func TestDiffWithoutAScopeFindsWhatOneFinds(t *testing.T) {
	type places map[[2]string]bool // whether a change at a place is breaking
	in := func(changes []contract.SpecChange) places {
		out := places{}
		for _, c := range changes {
			at := [2]string{c.Change, c.At}
			out[at] = out[at] || c.Breaking
		}
		return out
	}
	check := func(what, from, to string, scope []contract.ScopeOperation) {
		t.Helper()
		with, err := Diff(Version{Data: []byte(from)}, Version{Data: []byte(to)}, scope)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		all := in(diffOfAll(t, from, to).Unscoped)
		for at, breaking := range in(with.Scoped) {
			if found, ok := all[at]; at[0] != contract.OperationRemoved && (!ok || breaking && !found) {
				t.Errorf("%s: without a scope there is no %s", what, at)
			}
		}
	}
	for file, of := range modelCases {
		good := testdata(t, "aws/"+file+".json")
		for _, tc := range of.cases {
			check(file+", "+tc.what, string(good), string(edit(t, good, tc.edits...)), scoped(of.scope...))
		}
	}
	shop := string(testdata(t, "shop.graphql"))
	for _, tc := range [][2]string{{"shop(name: String!,", "shop(name: String!, more: Int,"}, {"country: Country = NL", "country: Country"}, {"goods(first: Int,", "goods(first: Int!,"}, {"enum Country { NL BR }", "enum Country { NL }"},
		{"then: Order }", "then: Order, down: Boolean }"}, {"  boss: Person\n", ""}, {"nodes: [Good]", "nodes: [Good!]"}, {"= Person | Shop", "= Person"}, {"type Person implements Node & Named", "type Person implements Node"},
		{"interface Node { id: ID! }", "interface Node { id: ID }"}, {"scalar Date\n", "enum Date { TODAY }\n"}, {"Owned @topic(name: GOODS)", "Owned @topic(name: PEOPLE)"}, {"directive @topic(name: Topic!", "directive @topic(more: Int = 1, name: Topic!"}} {
		check("graphql, "+tc[0], shop, strings.Replace(shop, tc[0], tc[1], 1), []contract.ScopeOperation{graph("Query.shop", "Shop.goods", "Shop.owner", "Shop.shop", "Person.boss")})
	}
}

// An interface for everything stands for more types than a scope may leave unsaid. Without a scope all of them count.
func TestDiffWithoutAScopeOfAnInterfaceOfMany(t *testing.T) {
	many := "type Query { all: All }\ninterface All { id: ID }\n"
	for i := range maxPossible + 1 {
		many += fmt.Sprintf("type T%d implements All { id: ID, own: Int }\n", i)
	}
	d := diffOfAll(t, many, strings.Replace(many, "type T7 implements All { id: ID, own: Int }", "type T7 { id: ID }\ntype New implements All { id: ID }", 1))
	if got, want := withOps(d.Unscoped), "Query.all response-field-changed All = New true; Query.all response-field-changed All = T7 true"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	d = diffOfAll(t, many, strings.Replace(many, "type T7 implements All { id: ID, own: Int }", "type T7 implements All { id: ID }", 1))
	if got, want := withOps(d.Unscoped), "Query.all response-field-removed T7.own true"; got != want || d.Notes != nil { // the interface leads to it
		t.Errorf("got  %s, %q\nwant %s", got, d.Notes, want)
	}
}

// A place that several operations lead to is listed once, with a query when a mutation is as near.
func TestDiffWithoutAScopeListsAPlaceOnce(t *testing.T) {
	const text = "schema { query: Query, mutation: Mutation }\ntype Query { b: Thing, c: Thing }\ntype Mutation { a: Thing }\ntype Thing { id: ID }\n"
	for change, want := range map[string]string{
		"type Thing { id: ID! }": "Query.b response-field-changed Thing.id true",
		"type Thing { no: ID }":  "Query.b response-field-removed Thing.id true; Query.b response-field-added Thing.no false",
	} {
		if got := withOps(diffOfAll(t, text, strings.Replace(text, "type Thing { id: ID }", change, 1)).Unscoped); got != want {
			t.Errorf("%s: got %s, want %s", change, got, want)
		}
	}
	other := strings.NewReplacer("query: Query", "query: Root", "type Query", "type Root").Replace(text)
	if got, want := withOps(diffOfAll(t, text, other).Unscoped), "Query.b response-field-changed Query true"; got != want {
		t.Errorf("another name of the root: got %s, want %s", got, want)
	}
}

// An operation that cannot be compared counts as changed, and the others are compared all the same. With a scope there is
// no answer, as before.
func TestDiffOfAnUndecidedOperation(t *testing.T) {
	broken := strings.Replace(older, "  /gone: { get: { operationId: gone, summary: \"Goes\\n away\", responses: { 200: { description: ok } } } }",
		"  /gone: { get: { operationId: gone, responses: { 200: { $ref: \"#/components/responses/none\" } } } }", 1)
	rings := func(n int, member string) string {
		return small(`"a#S": {"type": "service", "operations": [{"target": "a#Get"}, {"target": "a#Other"}]}, "a#Get": {"type": "operation", "output": {"target": "a#T"}},
			"a#Other": {"type": "operation", "input": {"target": "a#In"}}, "a#In": {"type": "structure", "members": {"` + member + `": {"target": "smithy.api#String"}}}, ` + ring(n, ""))
	}
	for name, tc := range map[string]struct{ from, to, want, note, op string }{
		"openapi": {broken, strings.Replace(broken, "enum: [open, closed]", "enum: [open]", 1), "gone undecided  true; things/list param-changed query/state true", "undecided: gone: ", "gone"},
		"smithy":  {rings(600, "a"), rings(601, "b"), "Get undecided  true; Other param-removed input/a true; Other param-added input/b false", "undecided: Get: " + errTooFar.Error(), "Get"},
	} {
		d := diffOfAll(t, tc.from, tc.to)
		if got := withOps(d.Unscoped); got != tc.want || !d.Changed || len(d.Notes) != 1 || !strings.HasPrefix(d.Notes[0], tc.note) {
			t.Errorf("%s: got  %s, %q\nwant %s, %q", name, got, d.Notes, tc.want, tc.note)
		}
		if _, err := Diff(Version{Data: []byte(tc.from)}, Version{Data: []byte(tc.to)}, scoped(tc.op)); err == nil {
			t.Errorf("%s: with a scope it has an answer", name)
		} else if _, ok := errors.AsType[*UnreadableError](err); !ok {
			t.Errorf("%s: with a scope: %v", name, err)
		}
		// The same file twice has no change, whatever cannot be read of it.
		if d := diffOfAll(t, tc.from, tc.from); d.Changed || d.Notes != nil {
			t.Errorf("%s: the same file twice: %+v", name, d)
		}
	}
}

// What a file asks for in all has an end too, and then there is no answer.
func TestDiffThatIsTooMuch(t *testing.T) {
	text := func(n int, more string) string {
		return small(smallService + `, "a#Get": {"type": "operation", "input": {"target": "a#T"}}, ` + ring(n, more))
	}
	const leaf, required = `, "x": {"target": "smithy.api#String"}`, `, "x": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}}`
	for _, scope := range [][]contract.ScopeOperation{nil, scoped("Get")} { // the places of so many changes would fill the memory
		_, err := Diff(Version{Data: []byte(text(150, leaf))}, Version{Data: []byte(text(151, required))}, scope)
		if _, ok := errors.AsType[*UnreadableError](err); !ok || !errors.Is(err, errTooMuch) {
			t.Errorf("scope %v: got %v", scope, err)
		}
	}
	before, after := model(t, text(3, "")), model(t, text(3, ""))
	if _, err := before.compare(after, contract.ScopeOperation{ID: "Get"}, &budget{total: maxTotal}); !errors.Is(err, errTooMuch) {
		t.Errorf("after all the others: got %v", err)
	}
}

// The rules that find the host do not count, and the report says so.
func TestDiffNotesTheRulesOfTheHost(t *testing.T) {
	good := testdata(t, "aws/ecr.json")
	const says = "the rules that find the host of the service have changed, and they are not compared: smithy.rules#"
	for change, want := range map[string]string{
		`AmazonEC2ContainerRegistry_V20150921|traits|smithy.rules#endpointRuleSet = {"version": "1.0"}`: says + "endpointRuleSet",
		`AmazonEC2ContainerRegistry_V20150921|traits|smithy.rules#endpointBdd = {"nodes": "x"}`:         says + "endpointBdd",
		`AmazonEC2ContainerRegistry_V20150921|traits|smithy.rules#clientContextParams = {}`:             says + "clientContextParams",
		`ListImages|traits|smithy.rules#staticContextParams = {}`:                                       says + "staticContextParams",
		`ListImages|traits|smithy.rules#operationContextParams = {}`:                                    says + "operationContextParams",
		`ListImagesRequest|members|registryId|traits|smithy.rules#contextParam = {"name": "x"}`:         says + "contextParam",
		`AmazonEC2ContainerRegistry_V20150921|traits|smithy.rules#endpointTests = {"testCases": []}`:    "",
		`AmazonEC2ContainerRegistry_V20150921|traits|aws.endpoints#standardRegionalEndpoints = {}`:      strings.TrimSuffix(says, "smithy.rules#") + "aws.endpoints#standardRegionalEndpoints",
		`AmazonEC2ContainerRegistry_V20150921|traits|smithy.api#documentation = "New"`:                  "",
	} {
		other := edit(t, good, change)
		for _, scope := range [][]contract.ScopeOperation{nil, scoped("DescribeRepositories")} {
			for _, turn := range [][2][]byte{{good, other}, {other, good}} {
				d, err := Diff(Version{Data: turn[0]}, Version{Data: turn[1]}, scope)
				if err != nil || d.Changed || strings.Join(d.Notes, "; ") != want {
					t.Errorf("%s: got %v, %+v", change, err, d)
				}
			}
		}
	}
}

// A service can have another name now, and all shapes another namespace. No name of them is sent by this protocol.
func TestDiffNotesTheRulesOfARenamedService(t *testing.T) {
	text := func(namespace, service, onService, onMember string) string {
		return strings.ReplaceAll(small(`"a#`+service+`": {"type": "service", "traits": {"aws.protocols#restJson1": {}`+onService+`}, "operations": [{"target": "a#Get"}]}, "a#Get": {"type": "operation", "input": {"target": "a#In"}},
			"a#In": {"type": "structure", "members": {"x": {"target": "smithy.api#String", "traits": {`+onMember+`}}}}`), `"a#`, `"`+namespace+"#")
	}
	for _, to := range [][2]string{{"a", "S"}, {"a", "New"}, {"b", "S"}, {"b", "New"}} {
		for _, rules := range [][2]string{{"", ""}, {`, "smithy.rules#endpointRuleSet": {}`, ""}, {"", `"smithy.rules#contextParam": {"name": "x"}`}} {
			d := diffOfAll(t, text("a", "S", "", ""), text(to[0], to[1], rules[0], rules[1]))
			if d.Changed || len(d.Notes) != min(len(rules[0]+rules[1]), 1) {
				t.Errorf("%v with %v: got %+v", to, rules, d)
			}
		}
	}
	// A rule that nobody here knows counts as every trait of that kind does, and needs no note.
	if d := diffOfAll(t, text("a", "S", "", ""), text("a", "S", `, "smithy.rules#someday": {}`, "")); !d.Changed || len(d.Notes) != 0 {
		t.Errorf("an unknown rule: got %+v", d)
	}
}

package specs

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func changesOf(changes []contract.SpecChange) string {
	var out []string
	for _, c := range changes {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %v", c.Change, c.At, c.Breaking)))
	}
	return strings.Join(out, "; ")
}

// shapesDiff compares the shape a#T of two sets of shapes, as an input or as an output.
func shapesDiff(t *testing.T, before, after string, s side) string {
	t.Helper()
	d := newSmithyDiffer(model(t, small(smallService+","+smallGet+","+before)), model(t, small(smallService+","+smallGet+","+after)), "Get")
	d.content(map[bool]string{true: "input", false: "output"}[s.sent], smithyMember{target: "a#T"}, smithyMember{target: "a#T"}, s)
	return changesOf(d.changes)
}

// holder has a member m that refers to a#V, and one more shape.
func holder(member, shape string) string {
	return `"a#T": {"type": "structure", "members": {"m": {"target": "a#V", "traits": {` + member + `}}}}, "a#V": ` + shape
}

// Each change there and back. In an answer all of them break whoever knows the older version.
func TestChangesOfAValueInBothDirections(t *testing.T) {
	const text, whole = `{"type": "string"}`, `{"type": "integer"}`
	traits := func(kind, traits string) string { return `{"type": "` + kind + `", "traits": {` + traits + `}}` }
	enum := func(values ...string) string {
		out := []string{}
		for _, v := range values {
			out = append(out, fmt.Sprintf(`"%s": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "%s"}}`, strings.ToUpper(v), v))
		}
		return `{"type": "enum", "members": {` + strings.Join(out, ",") + `}}`
	}
	for _, tc := range []struct {
		what, one, other string
		there, back      bool // whether it breaks who sends such a value
	}{
		{"another type", holder("", text), holder("", whole), true, true},
		{"a wider number", holder("", whole), holder("", `{"type": "long"}`), false, true},
		{"a wider fraction", holder("", `{"type": "float"}`), holder("", `{"type": "bigDecimal"}`), false, true},
		{"a whole number and a fraction", holder("", whole), holder("", `{"type": "double"}`), true, true},
		{"a structure and a union", holder("", `{"type": "structure", "members": {"x": {"target": "a#V"}}}`), holder("", `{"type": "union", "members": {"y": {"target": "a#V"}}}`), true, true},
		{"required", holder("", text), holder(`"smithy.api#required": {}`, text), true, false},
		{"a default", holder("", text), holder(`"smithy.api#default": "x"`, text), true, true},
		{"another default", holder(`"smithy.api#default": "y"`, text), holder(`"smithy.api#default": "x"`, text), true, true},
		{"a default for what was required", holder(`"smithy.api#required": {}`, text), holder(`"smithy.api#default": "x"`, text), false, true},
		{"another default of what is required", holder(`"smithy.api#required": {}, "smithy.api#default": "y"`, text), holder(`"smithy.api#required": {}, "smithy.api#default": "x"`, text), true, true},
		{"required, and without a pattern", holder("", traits("string", `"smithy.api#pattern": "a"`)), holder(`"smithy.api#required": {}`, text), true, true},
		{"a value with an unknown trait", holder("", enum("a")), holder("", strings.Replace(enum("a", "b"), `"smithy.api#enumValue": "b"`, `"smithy.api#enumValue": "b", "x#new": 1`, 1)), false, true},
		{"a pattern", holder("", text), holder("", traits("string", `"smithy.api#pattern": "a"`)), true, false},
		{"another pattern", holder("", traits("string", `"smithy.api#pattern": "b"`)), holder("", traits("string", `"smithy.api#pattern": "a"`)), true, true},
		{"a pattern of the member", holder("", text), holder(`"smithy.api#pattern": "a"`, text), true, false},
		{"a longer text", holder("", traits("string", `"smithy.api#length": {"min": 2, "max": 9}`)), holder("", traits("string", `"smithy.api#length": {"min": 1, "max": 10}`)), false, true},
		{"a text that is longer and less short", holder("", traits("string", `"smithy.api#length": {"min": 1, "max": 9}`)), holder("", traits("string", `"smithy.api#length": {"min": 2, "max": 10}`)), true, true},
		{"no end", holder("", traits("integer", `"smithy.api#range": {"max": 9}`)), holder("", whole), false, true},
		{"a range from zero", holder("", whole), holder("", traits("integer", `"smithy.api#range": {"min": 0}`)), true, false},
		{"a range of fractions", holder("", traits("double", `"smithy.api#range": {"max": 0.5}`)), holder("", traits("double", `"smithy.api#range": {"max": 0.51}`)), false, true},
		{"bounds that are too large to be read", holder("", traits("integer", `"smithy.api#range": {"max": 1e9999}`)), holder("", traits("integer", `"smithy.api#range": {"max": 1e9998}`)), true, true},
		{"sensitive", holder("", text), holder("", traits("string", `"smithy.api#sensitive": {}`)), true, false},
		{"things only once", holder("", `{"type": "list", "member": {"target": "a#V"}}`), holder("", `{"type": "list", "member": {"target": "a#V"}, "traits": {"smithy.api#uniqueItems": {}}}`), true, false},
		{"holes in a list", holder("", `{"type": "list", "member": {"target": "a#V"}}`), holder("", `{"type": "list", "member": {"target": "a#V"}, "traits": {"smithy.api#sparse": {}}}`), false, true},
		{"a value of an enum", holder("", enum("a")), holder("", enum("a", "b")), false, true},
		{"another value of an enum", holder("", enum("a", "c")), holder("", enum("a", "b")), true, true},
		{"an enum for a text", holder("", text), holder("", enum("a")), true, false},
	} {
		for _, turn := range []struct {
			before, after string
			breaks        bool
		}{{tc.one, tc.other, tc.there}, {tc.other, tc.one, tc.back}} {
			if got, want := shapesDiff(t, turn.before, turn.after, asked), fmt.Sprintf("param-changed input/m %v", turn.breaks); got != want {
				t.Errorf("%s, sent: got %s, want %s", tc.what, got, want)
			}
			if got, want := shapesDiff(t, turn.before, turn.after, response), "response-field-changed output/m true"; got != want {
				t.Errorf("%s, read: got %s, want %s", tc.what, got, want)
			}
		}
	}
}

func TestChangesOfMembers(t *testing.T) {
	const text = `"smithy.api#String"`
	with := func(kind, members string) string {
		return `"a#T": {"type": "` + kind + `", "members": {` + members + `}}`
	}
	for _, tc := range []struct{ what, before, after, sent, read string }{
		{"a new member", with("structure", ""), with("structure", `"n": {"target": `+text+`}`), "param-added input/n false", "response-field-added output/n false"},
		{"a new member that is required", with("structure", ""), with("structure", `"n": {"target": `+text+`, "traits": {"smithy.api#required": {}}}`), "param-added input/n true", "response-field-added output/n true"},
		{"a new member that is required and has a default", with("structure", ""), with("structure", `"n": {"target": `+text+`, "traits": {"smithy.api#required": {}, "smithy.api#default": ""}}`), "param-added input/n false", "response-field-added output/n false"},
		{"a member that is gone", with("structure", `"n": {"target": `+text+`}`), with("structure", ""), "param-removed input/n true", "response-field-removed output/n true"},
		{"a new member of a union", with("union", `"o": {"target": `+text+`}`), with("union", `"o": {"target": `+text+`}, "n": {"target": `+text+`}`), "param-added input/n false", "response-field-added output/n true"},
		{"a member of a union that is gone", with("union", `"o": {"target": `+text+`}, "n": {"target": `+text+`}`), with("union", `"o": {"target": `+text+`}`), "param-removed input/n true", "response-field-removed output/n true"},
		{"another place in the request", holder(`"smithy.api#httpQuery": "a"`, `{"type": "string"}`), holder(`"smithy.api#httpHeader": "a"`, `{"type": "string"}`),
			"param-changed input/m (httpHeader) true; param-changed input/m (httpQuery) true", "response-field-changed output/m (httpHeader) true; response-field-changed output/m (httpQuery) true"},
		{"a name that is the member's own", holder(`"smithy.api#xmlName": "m", "smithy.api#jsonName": "m"`, `{"type": "string"}`), holder("", `{"type": "string"}`), "", ""},
		{"another name in XML", holder(`"smithy.api#xmlName": "M"`, `{"type": "string"}`), holder("", `{"type": "string"}`), "param-changed input/m (xmlName) true", "response-field-changed output/m (xmlName) true"},
		{"the name of a list's items", holder("", `{"type": "list", "member": {"target": "a#V", "traits": {"smithy.api#xmlName": "member"}}}`), holder("", `{"type": "list", "member": {"target": "a#V", "traits": {"smithy.api#xmlName": "item"}}}`),
			"param-changed input/m/[] (xmlName) true", "response-field-changed output/m/[] (xmlName) true"},
		{"a list that is written out as it is", holder("", `{"type": "list", "member": {"target": "a#V", "traits": {"smithy.api#xmlName": "member"}}}`), holder("", `{"type": "list", "member": {"target": "a#V"}}`), "", ""},
		{"the key and the value of a map", holder("", `{"type": "map", "key": {"target": "smithy.api#String"}, "value": {"target": "smithy.api#Integer"}}`),
			holder("", `{"type": "map", "key": {"target": "smithy.api#String", "traits": {"smithy.api#pattern": "a"}}, "value": {"target": "smithy.api#Boolean"}}`),
			"param-changed input/m/{key} true; param-changed input/m/{} true", "response-field-changed output/m/{key} true; response-field-changed output/m/{} true"},
		{"an unknown trait everywhere", with("structure", `"n": {"target": `+text+`}, "o": {"target": `+text+`}`), with("structure", `"n": {"target": `+text+`, "traits": {"x#new": 1}}, "o": {"target": `+text+`, "traits": {"x#new": 1}}`),
			"param-changed input/n (x#new) true", "response-field-changed output/n (x#new) true"},
		{"something unknown beside the traits", with("structure", `"n": {"target": `+text+`, "someday": 1}`), with("structure", `"n": {"target": `+text+`, "someday": 2}`), "param-changed input/n (someday) true", "response-field-changed output/n (someday) true"},
		{"something unknown of a shape", holder("", `{"type": "string", "someday": 1}`), holder("", `{"type": "string"}`), "param-changed input/m (someday) true", "response-field-changed output/m (someday) true"},
		{"an unknown trait of a value", holder("", `{"type": "enum", "members": {"a": {"target": "smithy.api#Unit"}}}`), holder("", `{"type": "enum", "members": {"a": {"target": "smithy.api#Unit", "traits": {"x#new": 1}}}}`),
			"param-changed input/m (x#new) true", "response-field-changed output/m (x#new) true"},
		{"an unknown trait whose value is in another order", holder(`"x#new": {"a": 1, "b": [1.0]}`, `{"type": "string"}`), holder(`"x#new": {"b": [1], "a": 1}`, `{"type": "string"}`), "", ""},

		{"a trait that the member has now", holder("", `{"type": "string", "traits": {"smithy.api#pattern": "a"}}`), holder(`"smithy.api#pattern": "a"`, `{"type": "string"}`), "", ""},
		{"a trait in whose place the member has another", holder(`"smithy.api#pattern": "a"`, `{"type": "string", "traits": {"smithy.api#pattern": "b"}}`), holder(`"smithy.api#pattern": "a"`, `{"type": "string", "traits": {"smithy.api#pattern": "c"}}`), "", ""},
		{"the default of a shape, which its members repeat", holder("", `{"type": "boolean", "traits": {"smithy.api#default": false}}`), holder("", `{"type": "boolean"}`), "", ""},
		{"no default, written out", holder(`"smithy.api#default": null`, `{"type": "boolean"}`), holder("", `{"type": "boolean"}`), "", ""},
		{"a length from zero", holder("", `{"type": "string", "traits": {"smithy.api#length": {"min": 0}}}`), holder("", `{"type": "string"}`), "", ""},
		{"an enum that is written the older way", holder("", `{"type": "enum", "members": {"a": {"target": "smithy.api#Unit"}}}`), holder("", `{"type": "string", "traits": {"smithy.api#enum": [{"value": "a"}]}}`), "", ""},
		{"another name of a shape", `"a#T": {"type": "list", "member": {"target": "a#One"}}, "a#One": {"type": "structure", "members": {"x": {"target": ` + text + `}}}`,
			`"a#T": {"type": "list", "member": {"target": "b#Two"}}, "b#Two": {"type": "structure", "members": {"x": {"target": "a#Text"}}}, "a#Text": {"type": "string"}`, "", ""},
		{"a shape that is two now", `"a#T": {"type": "structure", "members": {"x": {"target": "a#V"}, "y": {"target": "a#V"}}}, "a#V": {"type": "string"}`,
			`"a#T": {"type": "structure", "members": {"x": {"target": "a#V"}, "y": {"target": "a#W"}}}, "a#V": {"type": "string"}, "a#W": {"type": "string", "traits": {"smithy.api#length": {"max": 5}}}`, "param-changed input/y true", "response-field-changed output/y true"},
		{"a shape that is in three places", `"a#T": {"type": "structure", "members": {"d": {"target": "a#D"}, "x": {"target": "a#V"}, "y": {"target": "a#V"}}}, "a#D": {"type": "structure", "members": {"z": {"target": "a#V"}}}, "a#V": {"type": "string"}`,
			`"a#T": {"type": "structure", "members": {"d": {"target": "a#D"}, "x": {"target": "a#V"}, "y": {"target": "a#V"}}}, "a#D": {"type": "structure", "members": {"z": {"target": "a#V"}}}, "a#V": {"type": "blob"}`, "param-changed input/x true", "response-field-changed output/x true"},
		{"a shape that holds itself", `"a#T": {"type": "structure", "members": {"and": {"target": "a#L"}, "x": {"target": ` + text + `}}}, "a#L": {"type": "list", "member": {"target": "a#T"}}`,
			`"a#T": {"type": "structure", "members": {"and": {"target": "a#L"}, "x": {"target": "smithy.api#Integer"}}}, "a#L": {"type": "list", "member": {"target": "a#T"}}`, "param-changed input/x true", "response-field-changed output/x true"},
	} {
		if got := shapesDiff(t, tc.before, tc.after, asked); got != tc.sent {
			t.Errorf("%s, sent:\n got %s\nwant %s", tc.what, got, tc.sent)
		}
		if got := shapesDiff(t, tc.before, tc.after, response); got != tc.read {
			t.Errorf("%s, read:\n got %s\nwant %s", tc.what, got, tc.read)
		}
	}
}

// said gives a trait with a value of the form that it has, another one for each n.
func said(trait string, n int) string {
	of, value := traitForms[trait], ""
	for _, try := range []string{`{"n": %[1]d, "uri": "%[1]d", "code": "%[1]d", "httpResponseCode": %[1]d}`, `"text %d"`, `[%d]`} {
		var v any
		dec := json.NewDecoder(strings.NewReader(fmt.Sprintf(try, n)))
		dec.UseNumber()
		if dec.Decode(&v) == nil && (of == nil || of(v)) {
			value = fmt.Sprintf(try, n)
			break
		}
	}
	return `"` + trait + `": ` + value
}

// What only a reader needs does not count, wherever it stands.
func TestTraitsForReaders(t *testing.T) {
	for trait := range forReaders {
		for _, s := range []side{asked, response} {
			before, after := holder("", `{"type": "string"}`), holder(said(trait, 1), `{"type": "string", "traits": {`+said(trait, 2)+`}}`)
			if got := shapesDiff(t, before, after, s) + shapesDiff(t, after, before, s); got != "" {
				t.Errorf("%s: got %s", trait, got)
			}
		}
	}
}

// Each trait of the wire breaks when it comes, goes or changes, at every place that has it.
func TestTraitsOfTheWire(t *testing.T) {
	two := func(trait string) string {
		member := `{"target": "smithy.api#String", "traits": {` + trait + `}}`
		return `"a#T": {"type": "structure", "members": {"m": ` + member + `, "n": ` + member + `}}`
	}
	for trait := range ofTheWire {
		one, other := two(said(trait, 1)), two(said(trait, 2))
		for _, turn := range [][2]string{{two(""), one}, {one, two("")}, {one, other}} {
			want := "param-changed input/m (" + bare(trait) + ") true; param-changed input/n (" + bare(trait) + ") true"
			if got := shapesDiff(t, turn[0], turn[1], asked); got != want {
				t.Errorf("%s: got %s", trait, got)
			}
		}
	}
}

// Every trait that is compared by what it says has a form, and true is none of them.
func TestTraitsOfAWrongForm(t *testing.T) {
	names := append(keys(ofTheWire, nil), core+"required")
	for name := range limits {
		names = append(names, name)
	}
	for _, name := range names {
		for _, shapes := range []string{holder(`"`+name+`": true`, `{"type": "string"}`), holder("", `{"type": "string", "traits": {"`+name+`": true}}`)} {
			_, err := Diff(Version{Data: []byte(small(smallService + "," + smallGet))}, Version{Data: []byte(small(smallService + "," + smallGet + "," + shapes))}, nil)
			if _, ok := errors.AsType[*UnreadableError](err); !ok || !strings.HasSuffix(err.Error(), ": the trait "+name+" has the wrong form") {
				t.Errorf("%s: got %v", name, err)
			}
		}
	}
	for name, wrong := range map[string]string{"length": `{"min": "s3cret"}`, "range": `{"max": {}}`, "xmlNamespace": `{}`} {
		if _, err := readVersion([]byte(small(smallService + "," + smallGet + "," + holder(`"smithy.api#`+name+`": `+wrong, `{"type": "string"}`)))); err == nil {
			t.Errorf("%s: %s is read", name, wrong)
		}
	}
}

// ring is a circle of n structures, each of which leads to the next one.
func ring(n int, more string) string {
	b := `"a#T": {"type": "structure", "members": {"n": {"target": "a#T0"}}}`
	for i := range n {
		b += fmt.Sprintf(`, "a#T%d": {"type": "structure", "members": {"n": {"target": "a#T%d"}%s}}`, i, (i+1)%n, more)
	}
	return b
}

// Two rings whose lengths have no common factor have as many pairs as the one length times the other.
func TestDiffOfTwoRings(t *testing.T) {
	differ := func(n, m int, before, after string) *smithyDiffer {
		d := newSmithyDiffer(model(t, small(smallService+","+smallGet+","+ring(n, before))), model(t, small(smallService+","+smallGet+","+ring(m, after))), "Get")
		d.content("input", smithyMember{target: "a#T"}, smithyMember{target: "a#T"}, asked)
		return d
	}
	const leaf, required = `, "x": {"target": "smithy.api#String"}`, `, "x": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}}`
	if d := differ(200, 201, "", ""); d.err != nil || len(d.changes) != 0 {
		t.Errorf("two small rings: %v, %d changes", d.err, len(d.changes))
	}
	if d := differ(600, 601, "", ""); !errors.Is(d.err, errTooFar) || d.spent.steps > maxSteps+10 {
		t.Errorf("two large rings: %v after %d steps", d.err, d.spent.steps)
	}
	// A change at each of the pairs, whose places get longer with every step.
	if d := differ(150, 151, leaf, required); !errors.Is(d.err, errTooMuch) || d.spent.listed > maxListed {
		t.Errorf("two rings that differ everywhere: %v with %d bytes", d.err, d.spent.listed)
	}
}

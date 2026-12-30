package shape

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

type sample struct {
	header
	Name    string            `json:"name" rule:"slug" doc:"what it is called"`
	Use     string            `json:"use,omitempty" enum:"read|auth"`
	Count   int               `json:"count,omitempty" min:"1" max:"9"`
	Ratio   float64           `json:"ratio,omitempty"`
	On      bool              `json:"on,omitempty"`
	Tags    []string          `json:"tags,omitempty" list:"nonempty unique" rule:"slug"`
	Labels  map[string]string `json:"labels,omitempty" keys:"slug" rule:"text"`
	Time    *time.Time        `json:"time,omitempty"`
	Owner   *header           `json:"owner"`
	Free    any               `json:"free,omitempty"`
	private string            //nolint:unused // shows that it is left alone
}

type header struct {
	Kind string `json:"kind" enum:"Sample"`
}

const good = "kind: Sample\nname: a-b\nowner: null\n"

func problems(t *testing.T, file, text string) string {
	t.Helper()
	v, p := Parse(file, []byte(text))
	if len(p) == 0 {
		_, p = Decode[sample](v)
	}
	return strings.Trim(fmt.Sprint(p), "[]")
}

func TestDecode(t *testing.T) {
	v, p := Parse("x.yaml", []byte(good+"count: 3\nratio: 0.5\non: true\ntags: [a, b]\nlabels: {k: v w}\ntime: 2026-01-15T12:00:00Z\nfree: {x: [1]}\n"))
	if len(p) > 0 {
		t.Fatal(p)
	}
	got, p := Decode[sample](v)
	when := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	want := sample{header: header{"Sample"}, Name: "a-b", Count: 3, Ratio: 0.5, On: true, Tags: []string{"a", "b"},
		Labels: map[string]string{"k": "v w"}, Time: &when, Free: map[string]any{"x": []any{json.Number("1")}}}
	if len(p) > 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v\nwant %+v", got, p, want)
	}
}

// A field can be required where another one is not there, or has none of some others beside it.
func TestAFieldThatStandsForAnother(t *testing.T) {
	type either struct {
		From string         `json:"from,omitempty"`
		Own  map[string]any `json:"own,omitzero" unless:"from" with:"list|text"`
		List []string       `json:"list,omitempty"`
		Text string         `json:"text,omitempty"`
	}
	const none = "own: is missing, and so are list and text: from alone changes nothing"
	for text, want := range map[string]string{"{ from: a, list: [x] }": "", "{ from: a, text: x }": "", "own: {}": "", "{ from: a, own: {} }": "", "{}": "own: is missing", "{ list: [x] }": "own: is missing",
		"from: a": none, "{ from: a, list: [] }": none, "{ from: a, own: null }": "own: must not be null"} {
		v, p := Parse("x.yaml", []byte(text))
		if len(p) == 0 {
			_, p = Decode[either](v)
		}
		if got := strings.Trim(fmt.Sprint(p), "[]"); got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
	var got map[string]any
	if err := json.Unmarshal(Schema(reflect.TypeFor[either](), "https://example.com/e", "Either"), &got); err != nil {
		t.Fatal(err)
	}
	if want := "[map[anyOf:[map[required:[own]] map[anyOf:[map[properties:map[list:map[minItems:1]] required:[list]] map[required:[text]]] required:[from]]]]]"; fmt.Sprint(got["allOf"]) != want || got["required"] != nil {
		t.Errorf("got %v and required %v", got["allOf"], got["required"])
	}
}

// Every digit of a number stays, in YAML and in JSON.
func TestNumbersKeepTheirDigits(t *testing.T) {
	for text, want := range map[string]string{
		"9007199254740993": "9007199254740993", "18446744073709551615": "18446744073709551615", "123456789012345678901234567890": "123456789012345678901234567890",
		"-9007199254740993": "-9007199254740993", "0.12345678901234567891": "0.12345678901234567891", "9007199254740993.0": "9007199254740993", "2.0": "2", "0x10": "16", "1.5": "1.5",
		"2.17723378e+08": "217723378", "1e3": "1000", "-1.5e1": "-15", "9.007199254740993E15": "9007199254740993", "1.25e-3": "1.25e-3", "0e999999999": "0", "1e300": "1e300", "-0.0": "0", "1e-999999": "1e-999999", "1E+02": "100", "1e0002": "100", "1e39": "1000000000000000000000000000000000000000", "1e99": "1e99",
	} {
		for name, document := range map[string]string{"x.yaml": good + "free: {x: " + text + "}\n", "x.json": `{"kind": "Sample", "name": "a-b", "owner": null, "free": {"x": ` + text + `}}`} {
			if name == "x.json" && text == "0x10" {
				continue // no JSON
			}
			v, p := Parse(name, []byte(document))
			got, p2 := Decode[sample](v)
			if len(p)+len(p2) > 0 || !reflect.DeepEqual(got.Free, map[string]any{"x": json.Number(want)}) {
				t.Errorf("%s of %s: %v, %v %v, want %s", text, name, got.Free, p, p2, want)
			}
		}
	}
}

// A small file does not cost much, whatever its numbers are.
func TestNumbersThatCostMuch(t *testing.T) {
	for _, text := range []string{"1e-999999", "-1.5E-99999", "0e999999999", "1e-0000999999"} {
		list := strings.TrimSuffix(strings.Repeat(text+", ", 1000), ", ")
		for file, document := range map[string]string{"x.yaml": good + "free: [" + list + "]\n", "x.json": `{"kind": "Sample", "name": "a-b", "owner": null, "free": [` + list + `]}`} {
			start := time.Now()
			v, p := Parse(file, []byte(document))
			_, p2 := Decode[sample](v)
			if took := time.Since(start); len(p)+len(p2) > 0 || took > 2*time.Second { // it takes 2 ms, and with a fraction for each more than 15 s
				t.Errorf("1,000 times %s in %s take %v, %v %v", text, file, took, p, p2)
			}
		}
	}
}

func TestProblems(t *testing.T) {
	for text, want := range map[string]string{
		good:                         "",
		"[]":                         "must be an object",
		"kind: Sample":               "name: is missing owner: is missing",
		good + "colour: red":         "colour: is not a key of this format",
		good + "use: seed":           "use: must be read or auth",
		good + "use: 1":              "use: must be a string",
		good + "use: null":           "use: must not be null",
		good + "count: 0":            "count: must be from 1 to 9",
		good + "count: 1.5":          "count: must be a whole number",
		good + "count: '1'":          "count: must be a number",
		good + "on: 'true'":          "on: must be true or false",
		good + "tags: []":            "tags: must not be empty",
		good + "tags: a":             "tags: must be a list",
		good + "tags: [a, B]":        "tags[1]: must be lower-case words joined by -",
		good + "tags: [a, a]":        "tags[1]: is there twice",
		good + "labels: {A b: x}":    "labels.A b: the key must be lower-case words joined by -",
		good + `labels: {a: "x\ny"}`: "labels.a: must be one line of text",
		good + "time: yesterday":     "time: must be a time such as 2026-01-15T12:00:00Z",
		// what is wrong before the format is looked at
		"":                             "the file is empty",
		good + "name: c":               "name: line 4: the key is there twice",
		good + "---\n{}":               "there is something after the first document",
		good + "200: x":                "200: is not a key of this format",
		good + "true: x":               "line 4: a key must be a word or a whole number",
		good + "<<: {}":                "line 4: a key must be a word or a whole number",
		good + "free: .nan":            "free: line 4: must be a finite number",
		good + "free: !x y":            "free: line 4: the type of the value is not accepted",
		good + "free: &a [*a]":         "free[0][0]: line 4: the alias holds itself",
		good + "free: " + deep(300):    "the document is too large or too deep",
		good + "free:\n" + billion(10): "the document is too large or too deep",
	} {
		if got := problems(t, "x.yaml", text); got != want {
			t.Errorf("%.60q\n got %q\nwant %q", text, got, want)
		}
	}
	for text, want := range map[string]string{
		`{"kind": "Sample", "name": "a", "owner": null}`:              "",
		`{"kind": "Sample", "name": "a", "name": "b", "owner": null}`: "name: the key is there twice",
		`{"kind": "Sample"} {}`:                                       "there is something after the JSON value",
		`{"kind": `:                                                   "the file is empty or ends too early",
		`{"kind": Secret}`:                                            "not JSON, at byte N",
		deep(300):                                                     "not JSON, at byte N",
	} {
		// Where exactly the reader gives up differs between Go versions.
		if got := position.ReplaceAllString(problems(t, "x.json", text), "at byte N"); got != want {
			t.Errorf("%.60q\n got %q\nwant %q", text, got, want)
		}
	}
}

var position = regexp.MustCompile(`at byte \d+`)

func deep(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }

// billion is a document of a few lines that expands to 10^n values.
func billion(n int) string {
	b := " - &l0 [x, x, x, x, x, x, x, x, x, x]\n"
	for i := 1; i < n; i++ {
		b += fmt.Sprintf(" - &l%d [%s]\n", i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*l%d, ", i-1), 10), ", "))
	}
	return b
}

// One long text and many aliases of it expand to more than the file's size says.
func TestAliasesOfALongText(t *testing.T) {
	text := good + "free:\n - &a " + strings.Repeat("x", 100_000) + "\n" + strings.Repeat(" - *a\n", 2_000)
	if got := problems(t, "x.yaml", text); got != "the document is too large or too deep" {
		t.Errorf("200 MB are accepted: %q", got)
	}
	text = good + "free:\n - &a\n   ? " + strings.Repeat("x", 100_000) + "\n   : 1\n" + strings.Repeat(" - *a\n", 2_000)
	if got := problems(t, "x.yaml", text); got != "the document is too large or too deep" {
		t.Errorf("200 MB of keys are accepted: %.200q", got)
	}
	text = good + "free:\n - &a " + strings.Repeat("x", 100_000) + "\n" + strings.Repeat(" - *a\n", 10)
	if got := problems(t, "x.yaml", text); got != "" {
		t.Errorf("1 MB is refused: %q", got)
	}
}

// No problem may repeat a value, since some of the files hold credentials.
func TestProblemsHoldNoValue(t *testing.T) {
	const secret = "Planted-Value"
	for _, text := range []string{
		"free: *" + secret, "a: !" + secret + " x", "a: \"" + secret + "\\q\"", "a: b: " + secret, "kind: " + secret, good + "tags: [" + secret + "]", good + "count: " + secret, good + "time: " + secret,
		good + "labels: {a: \"" + secret + "\\n\"}", good + "on: " + secret, secret,
		`{"kind": "` + secret, `{"kind": ` + secret + `}`, `{"kind": "\x` + secret + `"}`,
	} {
		for _, file := range []string{"x.yaml", "x.json"} {
			if got := problems(t, file, text); got == "" || strings.Contains(got, secret) {
				t.Errorf("%s: %q gives %q", file, text, got)
			}
		}
	}
}

func TestSchema(t *testing.T) {
	data := Schema(reflect.TypeFor[sample](), "https://example.com/s", "A sample")
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("%v in\n%s", err, data)
	}
	properties := got["properties"].(map[string]any)
	for name, want := range map[string]string{
		"name":   `{"description": "what it is called", "type": "string", "pattern": "^[a-z0-9]+(-[a-z0-9]+)*$", "maxLength": 63}`,
		"use":    `{"type": "string", "enum": ["read", "auth"]}`,
		"count":  `{"type": "integer", "minimum": 1, "maximum": 9}`,
		"time":   `{"type": "string", "format": "date-time"}`,
		"free":   `{}`,
		"labels": `{"type": "object", "propertyNames": {"pattern": "^[a-z0-9]+(-[a-z0-9]+)*$", "maxLength": 63}, "additionalProperties": {"type": "string", "pattern": "^[^\\n\\r]+$", "maxLength": 1000}}`,
		"owner":  `{"type": ["object", "null"], "additionalProperties": false, "required": ["kind"], "properties": {"kind": {"type": "string", "enum": ["Sample"]}}}`,
	} {
		var w any
		if err := json.Unmarshal([]byte(want), &w); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(properties[name], w) {
			t.Errorf("%s: got %v, want %v", name, properties[name], w)
		}
	}
	if want := []any{"kind", "name", "owner"}; !reflect.DeepEqual(got["required"], want) || len(properties) != 11 {
		t.Errorf("required %v and %d properties, want %v and 11", got["required"], len(properties), want)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if len(line) > 200 {
			t.Errorf("a line of %d characters", len(line))
		}
	}
}

// A duration that Go cannot read would become none at all.
func TestDurations(t *testing.T) {
	for text, want := range map[string]bool{"2s": true, "1h30m": true, "1500ms": true, "2562047h": true, "2562048h": false, "9999999h": false, "2": false, "-2s": false, "": false} {
		if got := Accepts("duration", text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

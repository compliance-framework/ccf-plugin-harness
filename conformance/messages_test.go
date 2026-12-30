package conformance

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

func TestMessagesIn(t *testing.T) {
	text := func(v any) string {
		out, err := plain(v)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(out) // plain values
		return string(data)
	}
	for want, value := range map[string]any{
		`"12"`:                                 wrapperspb.Int64(12), // encoding/json writes the fields of its Go type
		`["1s","2s"]`:                          []*durationpb.Duration{{Seconds: 1}, {Seconds: 2}},
		`[]`:                                   []*durationpb.Duration{},
		`{"a":1}`:                              map[string]int{"a": 1},
		`null`:                                 nil,
		`{"results":["1s","2s"],"when":["3"]}`: map[string]any{"results": []*durationpb.Duration{{Seconds: 1}, {Seconds: 2}}, "when": []*wrapperspb.Int64Value{wrapperspb.Int64(3)}},
		`{"1":"1s"}`:                           map[int]*durationpb.Duration{1: {Seconds: 1}},
		`{"Plain":{"at":"x","n":0},"ends":null,"inside":{"took":"2s"},"name":"a","took":"1s"}`: shaped{Name: "a", Took: &durationpb.Duration{Seconds: 1}, Inside: &shape{Took: &durationpb.Duration{Seconds: 2}}, Plain: other{At: "x"}, hidden: 1, Not: "said"},
		`{"any":["1s",null,{"took":"2s"}]}`: struct {
			Any []any `json:"any"`
		}{[]any{&durationpb.Duration{Seconds: 1}, nil, shape{Took: &durationpb.Duration{Seconds: 2}}}},
		`["1s",null]`:              []*durationpb.Duration{{Seconds: 1}, nil},
		`"its own"`:                ownText{Took: &durationpb.Duration{Seconds: 1}},
		`"AQI="`:                   []byte{1, 2},
		`{"loop":null,"own":"1s"}`: ring{Own: &durationpb.Duration{Seconds: 1}},
	} {
		if got := text(value); got != want {
			t.Errorf("%T is %s, want %s", value, got, want)
		}
	}
	if _, err := plain(&durationpb.Duration{Seconds: 1 << 60}); err == nil { // it has no form in JSON
		t.Error("a duration that is too long has one")
	}
	if _, err := plain([]*durationpb.Duration{{Seconds: 1 << 60}}); err == nil {
		t.Error("a list with one has a form")
	}
	if _, err := plain(shaped{Took: &durationpb.Duration{Seconds: 1 << 60}}); err == nil {
		t.Error("a struct with one has a form")
	}
	round := &circle{}
	round.Next = round
	if _, err := plain(round); err == nil {
		t.Error("a value that leads back to itself has a form")
	}
	// What a struct inherits has the rules of encoding/json for names that are there twice, so somebody has to say it.
	if _, err := plain(struct{ shape }{shape{Took: &durationpb.Duration{Seconds: 1}}}); err == nil || !strings.Contains(err.Error(), "embeds") {
		t.Errorf("an embedded struct with a message: %v", err)
	}
}

type shape struct {
	Took *durationpb.Duration `json:"took,omitempty"`
}

// ownText writes itself, from the message that it has.
type ownText struct{ Took *durationpb.Duration }

func (o ownText) MarshalJSON() ([]byte, error) {
	if o.Took == nil {
		return []byte(`"nothing"`), nil
	}
	return []byte(`"its own"`), nil
}

type circle struct{ Next *circle }

type other struct {
	At string `json:"at"`
	N  int    `json:"n"`
}

type ring struct {
	Own  *durationpb.Duration `json:"own"`
	Loop *ring                `json:"loop"`
}

// shaped is an answer as a plugin can put it together.
type shaped struct {
	Name   string                 `json:"name"`
	Took   *durationpb.Duration   `json:"took"`
	Ends   *durationpb.Duration   `json:"ends"`
	None   []*durationpb.Duration `json:"none,omitempty"`
	Inside *shape                 `json:"inside"`
	Plain  other
	Not    string `json:"-"`
	hidden int
}

// pager is an iterator as Google's libraries have it.
type pager struct{ info *pageInfo }

type pageInfo struct{ Token string }

func (p *pager) PageInfo() *pageInfo { return p.info }

type otherPager struct{}

func (otherPager) PageInfo() int { return 3 }

func TestNextPageOfAnIterator(t *testing.T) {
	for _, tc := range []struct {
		response any
		want     string
	}{{&pager{&pageInfo{"p2"}}, "p2"}, {&pager{&pageInfo{}}, ""}, {&pager{}, ""}, {(*pager)(nil), ""}, {otherPager{}, ""}} {
		if got := NextPage(tc.response); got != tc.want {
			t.Errorf("%T gives %q, want %q", tc.response, got, tc.want)
		}
	}
}

func TestEachOfAStream(t *testing.T) {
	crate := func(name string) map[string]any { return map[string]any{"name": name} }
	messages := []any{
		map[string]any{"crate": crate("a"), "time": "1", "source": map[string]any{"gate": "x"}},
		map[string]any{"crate": []any{crate("b"), crate("c")}, "time": "3"},
	}
	items, beside, reason := eachOf(messages, "/crate")
	if want := []any{crate("a"), crate("b"), crate("c")}; reason != "" || !reflect.DeepEqual(items, want) {
		t.Errorf("got %v, %s", items, reason)
	}
	last := level{"time": "3"} // what stands beside a list belongs to each of its objects
	if want := (each{{"time": "1", "source": map[string]any{"gate": "x"}}, last, last}); !reflect.DeepEqual(beside, want) {
		t.Errorf("beside them is %v", beside)
	}
	if items, beside, reason = eachOf([]any{}, "/crate"); len(items)+len(beside) > 0 || reason != "" {
		t.Errorf("nothing has %v and %v, %s", items, beside, reason)
	}
	for _, without := range []any{map[string]any{}, map[string]any{"time": "4"}, map[string]any{"crate": []any{}}, map[string]any{"crate": "d"}} {
		if _, _, reason = eachOf(append(messages[:2:2], without), "/crate"); reason != "message 3 of the stream has nothing at /crate, and every message has to have an object there" {
			t.Errorf("%v: %q", without, reason)
		}
	}
}

func TestKindOf(t *testing.T) {
	for text, want := range map[string]string{
		`{"flow": {}}`: "", `{"gone": null}`: "/gone", `{"in": {"a/b": false}}`: "/in/a~1b", `{"a/b": 1, "in": 1}`: "", `null`: "", `[]`: "", `{}`: "",
	} {
		if got := kindOf(parsed(t, text), []string{"/gone", "/in/a~1b"}); got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
	if got := otherKinds(parsed(t, `[{"flow": {}}, {"flow": {}}]`), "/flow", []string{"/gone"}); got != "" {
		t.Errorf("a stream of one kind has the note %q", got)
	}
}

// Two stored objects can look alike in an answer. Each needs a message of its own.
func TestObjectsOfAStreamThatLookAlike(t *testing.T) {
	alike := []any{map[string]any{"size": "1"}, map[string]any{"size": "1"}}
	o := &outcome{known: names{"time": true, "gate": true}}
	at := func(times ...string) (out each) {
		for _, one := range times {
			out = append(out, level{"time": one, "gate": "x"})
		}
		return out
	}
	fields := map[string]any{"*.time": map[string]any{"a": "1", "b": "2"}}
	if got := o.compareEach(alike, []string{"a", "b"}, alike, at("2", "1"), fields, nil, false); got != "" {
		t.Errorf("the right ones in another order: %s", got)
	}
	if want := []string{"/*.gate: beside the list, and not compared; fields of expect can give the value for each object by its key: fields: { \"*.gate\": { KEY: VALUE } }"}; len(o.wary) == 0 || said.Show(o.wary[0], true) != want[0] {
		t.Errorf("what nobody looked at: %q", o.wary)
	}
	fields["*.time"] = map[string]any{"a": "1", "b": "1"}
	if got := o.compareEach(alike, []string{"a", "b"}, alike, at("1", "3"), fields, nil, false); got == "" {
		t.Error("one message stands for two objects")
	}
	fields["*.gone"] = map[string]any{"a": nil, "b": nil} // of a field that no message has
	for isProto, want := range map[bool]string{true: "", false: "what stands beside an object in its message is not as expect has it: /*.gone"} {
		if got := o.compareEach(alike, []string{"a", "b"}, alike, at("1", "1"), fields, nil, isProto); got != want {
			t.Errorf("protobuf %v: got %q", isProto, got)
		}
	}
}

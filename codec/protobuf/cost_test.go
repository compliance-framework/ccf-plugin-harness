package protobuf

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// allocated is how many bytes something takes from the memory, all that it gives back meanwhile too.
func allocated(f func()) int {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return int(after.TotalAlloc - before.TotalAlloc) //nolint:gosec // far below
}

// A check takes a small multiple of what was sent, and nothing takes much of what is refused.
func TestWhatACheckCosts(t *testing.T) {
	c := newCodec(t)
	page := message(t, c, list, true, `{"crates": [{"name": "depots/north/crates/a-crate-with-a-name", "state": "STORED", "sealed": true, "weight": 120000, "size": {"width": 1200, "height": 800}, "labels": {"owner": "somebody", "colour": "red"}, "createTime": "2026-01-15T12:00:00Z"}]}`)
	ask := call(list, message(t, c, list, false, `{"parent": "depots/north"}`))
	check := func(resp *codec.Response) (cost int, told []string) {
		cost = allocated(func() {
			for _, f := range c.CheckResponse(ask, c.Identify(ask), resp) {
				told = append(told, f.Kind+" "+f.At+" "+f.Rule)
			}
		})
		return cost, told
	}
	good := answer(fine, bytes.Repeat(page, (1<<20)/len(page)))
	if cost, told := check(good); told != nil || cost > 40*len(good.Body) {
		t.Errorf("a page of %d bytes takes %d times as much: %q", len(good.Body), cost/len(good.Body), told)
	}
	want := []string{"over-limit body too-many-messages"}
	tooMany := maxMemory/messageCost + 1
	for name, message := range map[string][]byte{
		"empty messages":   bytes.Repeat(inside(1, nil), tooMany),
		"in one another":   inside(1, bytes.Repeat(inside(6, nil), tooMany)),
		"entries of a map": inside(1, bytes.Repeat(inside(7, nil), maxMemory/entryCost+1)),
	} {
		resp := answer(fine, message)
		if cost, told := check(resp); !slices.Equal(told, want) || cost > 1<<20 {
			t.Errorf("%s: %d bytes take %d: %q", name, len(message), cost, told)
		}
		if _, seen := c.View(list, ask, resp); seen.Body != nil {
			t.Errorf("%s: the view has %d bytes", name, len(seen.Body))
		}
	}
	half := grpcwire.Frame(nil, bytes.Repeat(inside(1, nil), tooMany/2+1))
	two := append(half, half...)
	all, err := []*dynamicpb.Message(nil), error(nil)
	if cost := allocated(func() {
		all, err = c.readMessages(c.operations[list].method.Output(), nil, two, maxAnswer)
	}); all != nil || !errors.Is(err, errTooMany) || cost > 1<<20 {
		t.Errorf("two messages that are too much together take %d: %v", cost, err)
	}
	if cost, told := check(answer(fine, bytes.Repeat(inside(1, nil), 1000))); told != nil || cost > 1<<20 {
		t.Errorf("a thousand empty ones take %d: %q", cost, told)
	}
	if _, broken := c.encode(c.operations[list].method.Output(), map[string]any{"crates": slices.Repeat([]any{map[string]any{}}, tooMany)}); len(broken) != 1 || broken[0].Rule != errTooMany.Error() {
		t.Errorf("as JSON: %+v", broken)
	}
}

// What is over a limit of the harness is nobody's mistake, whichever way it comes.
func TestOverALimit(t *testing.T) {
	c := newCodec(t)
	many := `{"crates": [{}` + strings.Repeat(`,{}`, maxMemory/messageCost) + `]}`
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write(make([]byte, maxAnswer+1))
	_ = w.Close()
	large := answer(fine)
	large.Header.Set(grpcwire.EncodingHeader, "gzip")
	large.Body = grpcwire.Frame(nil, zipped.Bytes())
	large.Body[0] = 1
	largeCall := call(list)
	largeCall.Header.Set(grpcwire.EncodingHeader, "gzip")
	largeCall.Body = large.Body
	const north = "GET /v1/depots/north/crates"
	for name, tc := range map[string]struct {
		req  *codec.Request
		resp *codec.Response // nil: the request is what is judged
		want string
	}{
		"an answer over REST":        {rest(north, ""), restAnswer(200, many), "over-limit body: too-many-messages"},
		"braces in a text":           {rest(north, ""), restAnswer(200, `{"crates": [{"name": "\"`+strings.Repeat("{", maxMemory/messageCost+1)+`"}]}`), ""},
		"an answer that is unpacked": {call(list), large, "over-limit body: too-large"},
		"a request":                  {call(list, bytes.Repeat(inside(5, nil), maxMemory/messageCost+1)), nil, "over-limit body: too-many-messages"},
		"one that is unpacked":       {largeCall, nil, "over-limit body: too-large"},
		"a request over REST":        {rest("POST /v1/trucks/a~b:move", many), nil, "over-limit body: too-many-messages"},
	} {
		c := c
		if strings.Contains(tc.req.Path, "trucks") {
			c, _ = yardCodec(t)
		}
		m := c.Identify(tc.req)
		found := c.CheckRequest(tc.req, m)
		if tc.resp != nil {
			found = c.CheckResponse(tc.req, m, tc.resp)
		}
		var got []string
		for _, f := range found {
			if f.Kind == codec.OverLimit {
				got = append(got, f.Kind+" "+f.At+": "+f.Rule)
			}
		}
		if strings.Join(got, "\n") != tc.want {
			t.Errorf("%s: got %.300q of %d findings", name, got, len(found))
		}
	}
	// An emulator does not fail at what it is not the emulator's to bound.
	objects := slices.Repeat([]any{map[string]any{}}, maxMemory/messageCost+1)
	resp, err := c.Seal(list, call(list), 200, []any{map[string]any{"crates": objects}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.CheckResponse(call(list), c.Identify(call(list)), resp); len(got) != 1 || got[0].Kind != codec.OverLimit {
		t.Errorf("what the kit wrote: %+v", got)
	}
}

// What does not fit is looked for piece by piece, and that has an end as well.
func TestWhatASearchCosts(t *testing.T) {
	c, _ := yardCodec(t)
	d := c.message("yard.v1.Truck")
	deep := `{"id": 1, "stops": ["` + strings.Repeat("a", 1<<20) + `"]}`
	for range 60 {
		deep = `{"behind": {"x": ` + deep + `}}`
	}
	var entries strings.Builder
	for i := range 1 << 16 {
		fmt.Fprintf(&entries, `,"%d":{"a":1}`, i)
	}
	for name, tc := range map[string]struct {
		text string
		most int // how many times as much as the text it can take
	}{
		"wrong items":    {`{"pulledBy": {"stops": [` + strings.Repeat(`1,`, 1<<19) + `1]}}`, 400},
		"wrong messages": {`{"load": [{"@type": "a/yard.v1.Options", "colour": 1}` + strings.Repeat(`,{"a":1}`, 1<<17) + `]}`, 300},
		"wrong entries":  {`{"behind": {"y": {"colour": 1}` + entries.String() + `}}`, 220},
		"far down":       {deep, 150},
	} {
		v, err := codec.Decode([]byte(tc.text))
		if err != nil {
			t.Fatal(err)
		}
		var broken []misfit
		cost := allocated(func() { _, broken = c.encode(d, v) })
		if cost > tc.most*len(tc.text) || len(broken) == 0 || len(broken) > maxFindings+1 {
			t.Errorf("%s: %d bytes take %d times as much, and %d are told", name, len(tc.text), cost/len(tc.text), len(broken))
		} else if last := broken[len(broken)-1]; last.At != "" || !strings.HasPrefix(last.Rule, "has more than what is told here") {
			t.Errorf("%s: nothing says that there is more: %+v", name, last)
		}
	}
	wrong := `{"stops": [1` + strings.Repeat(`,1`, maxFindings-100) + `]}`
	v, _ := parsed([]byte(`{"behind": {"x": ` + wrong + `, "y": ` + wrong + `}}`))
	if _, broken := c.encode(d, v); len(broken) != maxFindings+1 {
		t.Errorf("%d are told", len(broken))
	}
	// A body as it comes is searched to its end.
	v, _ = parsed([]byte(`{"behind": {"x": {"behind": {"y": {"stops": ["a", 1], "colour": 1}}}}, "id": 7}`))
	_, broken := c.encode(d, v)
	var got []string
	for _, b := range broken {
		got = append(got, b.At)
	}
	if want := []string{"/behind/x/behind/y/colour", "/behind/x/behind/y/stops/1", "/id"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestMemoryOfMessages(t *testing.T) {
	c, _ := yardCodec(t)
	d := c.message("yard.v1.Truck")
	options := c.message("yard.v1.Options")
	load := func(data []byte) []byte {
		return inside(5, append(inside(1, []byte("a/yard.v1.Truck")), inside(2, data)...))
	}
	for name, tc := range map[string]struct {
		got, want int
	}{
		"one":               {c.memoryOf(d, inside(1, []byte("x")), 0), messageCost},
		"in a field":        {c.memoryOf(d, inside(9, inside(9, nil)), 0), 3 * messageCost},
		"in a map":          {c.memoryOf(d, inside(4, inside(2, nil)), 0), 2*messageCost + entryCost},
		"in the map's":      {c.memoryOf(d, inside(4, inside(2, inside(9, nil))), 0), 3*messageCost + entryCost},
		"in an Any":         {c.memoryOf(d, load(load(nil)), 0), 5*messageCost + 2*itemCost},
		"texts":             {c.memoryOf(d, append(inside(11, []byte("a")), inside(11, nil)...), 0), messageCost + 2*itemCost},
		"numbers, packed":   {c.memoryOf(options, inside(3, []byte{1, 0x80, 1, 7}), 0), messageCost + 3*itemCost},
		"numbers, one each": {c.memoryOf(options, append(number(3, 1), number(3, 300)...), 0), messageCost + 2*itemCost},
		"of no field":       {c.memoryOf(d, inside(99, inside(9, nil)), 0), messageCost},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %d, want %d", name, tc.got, tc.want)
		}
	}
	spec, err := protospec.Compile([]protospec.File{{Path: "a.proto", Text: `syntax = "proto3"; message M { repeated fixed32 a = 1; repeated double b = 2; }`}})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.memoryOf(spec.Root.Messages().Get(0), append(inside(1, make([]byte, 8)), inside(2, make([]byte, 24))...), 0); got != messageCost+5*itemCost {
		t.Errorf("packed numbers of one size: %d", got)
	}
	deep := []byte{}
	for range 20_000 {
		deep = protowire.AppendBytes(protowire.AppendTag(nil, 9, protowire.BytesType), deep)
	}
	if got := c.memoryOf(d, deep, 0); got > (maxDepth*(maxAny+1)+2)*messageCost {
		t.Errorf("what is too deep is followed: %d", got)
	}
}

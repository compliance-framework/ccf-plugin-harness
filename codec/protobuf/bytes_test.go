package protobuf

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
)

const (
	open     = "safe.v1.Safe/Open"
	safeText = `syntax = "proto3";
package safe.v1;
import "google/protobuf/any.proto";
import "google/protobuf/wrappers.proto";
service Safe { rpc Open(Secret) returns (Secret); }
message Secret {
  string name = 1;
  bytes data = 2;
  repeated bytes parts = 3;
  map<string, bytes> named = 4;
  google.protobuf.BytesValue wrapped = 5;
  google.protobuf.Any extra = 6;
  Secret inner = 7;
  map<string, Secret> more = 8;
  repeated google.protobuf.BytesValue list = 9;
}
`
)

func safeCodec(t *testing.T) *Codec {
	t.Helper()
	spec, err := protospec.Compile([]protospec.File{{Path: "safe/v1/safe.proto", Text: safeText}})
	if err != nil {
		t.Fatal(err)
	}
	return &Codec{files: spec.Files, types: types{spec.Types}, operations: map[string]*operation{open: {ScopeOperation: contract.ScopeOperation{ID: open}, method: spec.Method(open)}}}
}

// Whoever looks for a credential has to see the bytes themselves: one of them that is no text hides all of a field from who
// reads the view.
func TestWhatBytesHold(t *testing.T) {
	c := safeCodec(t)
	for _, plain := range []string{"\x00 a token", "\xff a token", "a token"} {
		in := `"` + base64.StdEncoding.EncodeToString([]byte(plain)) + `"`
		for _, json := range []string{
			`{"data": ` + in + `}`, `{"parts": ["", ` + in + `]}`, `{"named": {"data": ` + in + `}}`, `{"wrapped": ` + in + `}`, `{"list": [` + in + `]}`,
			`{"inner": {"data": ` + in + `}}`, `{"more": {"a": {"data": ` + in + `}}}`,
			`{"extra": {"@type": "x/safe.v1.Secret", "inner": {"data": ` + in + `}}}`, `{"extra": {"@type": "x/google.protobuf.BytesValue", "value": ` + in + `}}`,
			`{"extra": {"@type": "x/google.protobuf.Any", "value": {"@type": "x/safe.v1.Secret", "data": ` + in + `}}}`,
		} {
			m := dynamicpb.NewMessage(c.operations[open].method.Input())
			if err := (protojson.UnmarshalOptions{Resolver: c.types}).Unmarshal([]byte(json), m); err != nil {
				t.Fatal(err)
			}
			data := must(proto.Marshal(m))
			if seen, _ := c.View(open, call(open, nil), answer(fine, data)); len(seen.Held) != 0 {
				t.Errorf("%s: the bytes of an answer are those of the request: %q", json, seen.Held)
			}
			req := call(open, data)
			if seen, _ := c.View(open, req, nil); !slices.Contains(seen.Held, plain) || req.Held != nil {
				t.Errorf("%s: the fields hold %q", json, seen.Held)
			}
		}
	}
}

// A field of the type bytes is base64 in JSON, in which nobody finds a credential. The view has its text, and of what is no
// text only the length.
func TestViewOfBytes(t *testing.T) {
	c := safeCodec(t)
	token := "gh" + "p_" + strings.Repeat("aB3", 12)
	in := func(plain string) string { return `"` + base64.StdEncoding.EncodeToString([]byte(plain)) + `"` }
	for json, want := range map[string]string{
		`{"data": ` + in(token) + `}`:                                                      `{"data":"` + token + `"}`,
		`{"parts": [` + in("a") + `, ` + in(token) + `]}`:                                  `{"parts":["a","` + token + `"]}`,
		`{"named": {"data": ` + in(token) + `}}`:                                           `{"named":{"data":"` + token + `"}}`,
		`{"wrapped": ` + in(token) + `, "list": [` + in(token) + `]}`:                      `{"list":["` + token + `"],"wrapped":"` + token + `"}`,
		`{"inner": {"data": ` + in(token) + `}}`:                                           `{"inner":{"data":"` + token + `"}}`,
		`{"more": {"a": {"data": ` + in(token) + `}}}`:                                     `{"more":{"a":{"data":"` + token + `"}}}`,
		`{"extra": {"@type": "x/safe.v1.Secret", "inner": {"data": ` + in(token) + `}}}`:   `{"extra":{"@type":"x/safe.v1.Secret","inner":{"data":"` + token + `"}}}`,
		`{"extra": {"@type": "x/google.protobuf.BytesValue", "value": ` + in(token) + `}}`: `{"extra":{"@type":"x/google.protobuf.BytesValue","value":"` + token + `"}}`,
		`{"data": ` + in("two\n\tlines, größer") + `}`:                                     `{"data":"two\n\tlines, größer"}`,
		`{"data": ` + in("\x00\x01"+token) + `}`:                                           `{"data":"[42 bytes that are no text]"}`,
		`{"data": ` + in("\xff\xfe"+marker) + `, "wrapped": ""}`:                           `{"data":"[9 bytes that are no text]","wrapped":""}`,
		`{"name": ` + in("a text that stays") + `}`:                                        `{"name":` + in("a text that stays") + `}`,
	} {
		m := dynamicpb.NewMessage(c.operations[open].method.Input())
		if err := (protojson.UnmarshalOptions{Resolver: c.types}).Unmarshal([]byte(json), m); err != nil {
			t.Fatal(err)
		}
		data := must(proto.Marshal(m))
		seen, back := c.View(open, call(open, data), answer(fine, data))
		if string(seen.Body) != want {
			t.Errorf("the request %s is\n%s, want\n%s", json, seen.Body, want)
		}
		if text := string(back.Body); strings.Contains(want, token) && (!strings.Contains(text, token) || strings.Contains(secret.Mask(text), token)) || strings.Contains(text, marker) {
			t.Errorf("the answer %s is %s", json, text)
		}
	}
	// The details of an error.
	failed, err := c.Seal(open, call(open), 400, nil, map[string]any{"details": []any{map[string]any{"@type": "x/safe.v1.Secret", "data": strings.Trim(in(token), `"`)}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, seen := c.View(open, call(open), failed); !strings.Contains(string(seen.Body), token) {
		t.Errorf("got %s", seen.Body)
	}
}

// A handler gets the bytes, in base64 as JSON has them.
func TestUnseal(t *testing.T) {
	c := safeCodec(t)
	req := call(open, append(inside(2, []byte("ghp_x")), inside(1, []byte("a"))...))
	if got := string(c.Unseal(open, req)); got != `{"data":"Z2hwX3g=","name":"a"}` {
		t.Errorf("got %s", got)
	}
	if got := c.Unseal(open, call(open, []byte{0xff})); got != nil {
		t.Errorf("what cannot be read is %s", got)
	}
	yard, _ := yardCodec(t)
	if got := yard.Unseal("yard.v1.Yard/Move", rest("POST /v1/trucks/a~b:move", `{"options": {"key": "YQ==", "slow": 1}}`)); string(got) != `{"options":{"key":"YQ==","slow":1}}` {
		t.Errorf("JSON that does not fit is %s", got)
	}
	if got := c.Unseal("a.B/C", req); got != nil {
		t.Errorf("an operation of nobody has %s", got)
	}
}

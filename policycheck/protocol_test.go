package policycheck

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The two sides of the protocol are in two modules, and cannot import each other. Each has this test on the same files.
func TestTheProtocolIsTheSameOnBothSides(t *testing.T) {
	for file, v := range map[string]any{"request.json": &Request{}, "response.json": &Response{}} {
		want, err := os.ReadFile("../policy/testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(want))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		got, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if json.Unmarshal(got, &a) != nil || json.Unmarshal(want, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: %s is not the file", file, got)
		}
		if n := reflect.ValueOf(v).Elem().FieldByName("Protocol").Int(); n != Protocol {
			t.Errorf("%s has the protocol %d, and this side speaks %d", file, n, Protocol)
		}
	}
}

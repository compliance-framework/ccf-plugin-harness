package conformance

import (
	"reflect"
	"testing"
)

// What AWS's generator makes of the shapes of a model.
type insideMemberText struct {
	Value string

	noSmithyDocumentSerde struct{} //nolint:unused // it is how the types of AWS are known
}

type awsAnswer struct {
	Inside         any
	Counts         map[string]int32
	Sums           map[string]*insideOf
	Raw            []byte
	ResultMetadata struct{ Values map[string]string }

	noSmithyDocumentSerde struct{} //nolint:unused // as above
}

type insideOf struct {
	Owner *string

	noSmithyDocumentSerde struct{} //nolint:unused // as above
}

// The types have no names of JSON in them, so each field takes that of the answer, also in a map and in a union.
func TestTheTypesOfAWS(t *testing.T) {
	owner := "a"
	answer := `{"inside": {"text": "x"}, "counts": {"HIGH": 2}, "sums": {"One": {"owner": "a"}}, "raw": "YQ=="}`
	want, err := decoded([]byte(answer))
	if err != nil {
		t.Fatal(err)
	}
	got, err := typedAnswer(&awsAnswer{Inside: &insideMemberText{Value: "x"}, Counts: map[string]int32{"HIGH": 2}, Sums: map[string]*insideOf{"One": {Owner: &owner}}, Raw: []byte("a")}, want)
	if err != nil {
		t.Fatal(err)
	}
	if !equalValue(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if isOfAWS(reflect.TypeFor[struct{ Value string }]()) {
		t.Error("another type is one of AWS")
	}
}

package contract

import (
	"reflect"
	"testing"
)

func TestGapHeader(t *testing.T) {
	for want, gap := range map[string]Gap{
		"not-implemented; op=repos/get-content":                                              {Op: "repos/get-content", Fields: []string{}},
		"not-implemented; op=GET%20/a/%7Bb%7D":                                               {Op: "GET /a/{b}", Fields: []string{}},
		"not-implemented; op=Query.organization; fields=Organization.a,Organization.b%3B%2C": {Op: "Query.organization", Fields: []string{"Organization.a", "Organization.b;,"}},
	} {
		if got := gap.Header(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if got := ParseGap(want); !reflect.DeepEqual(*got, gap) {
			t.Errorf("%q reads as %+v, want %+v", want, got, gap)
		}
	}
	for _, value := range []string{"yes", "", "not-implemented; op=%zz"} {
		if got := ParseGap(value); got.Op != "" || len(got.Fields) != 0 {
			t.Errorf("%q reads as %+v", value, got)
		}
	}
}

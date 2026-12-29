package proxy

import (
	"net/http"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestRecordedAuth(t *testing.T) {
	for header, want := range map[string]contract.RecordedAuth{
		"":               {},
		"Bearer abc":     {Scheme: "bearer", WellFormed: true},
		"token abc":      {Scheme: "token", WellFormed: true},
		"Basic abc":      {Scheme: "basic"},
		"a-token-itself": {Scheme: "other"}, // a credential without a scheme is not written as one
	} {
		if got := recordedAuth(http.Header{"Authorization": {header}}, nil, &contract.Scope{}); got != want {
			t.Errorf("%q: got %+v, want %+v", header, got, want)
		}
	}
}

package google

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAsksForMetadata(t *testing.T) {
	flavor := http.Header{"Metadata-Flavor": {"Google"}}
	for name, tc := range map[string]struct {
		method, target string
		header         http.Header
		want           bool
	}{
		"a token":                    {http.MethodGet, "/computeMetadata/v1/instance/service-accounts/default/token", flavor, true},
		"a look whether it is there": {http.MethodGet, "/", flavor, true},
		"without the header":         {http.MethodGet, "/computeMetadata/v1/project/project-id", nil, true},
		"another call":               {http.MethodGet, "/v1/x", nil, false},
		"one through the proxy":      {http.MethodGet, "http://api.example.com/", flavor, false},
	} {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		if r.URL.Host == "" || r.URL.Host == "example.com" { // httptest fills it in for a path
			r.URL.Host = ""
		}
		if tc.header != nil {
			r.Header = tc.header
		}
		if got := AsksForMetadata(r); got != tc.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if !LeadsElsewhere("PUBSUB_EMULATOR_HOST") || LeadsElsewhere("EMULATOR_HOSTS") {
		t.Error("LeadsElsewhere")
	}
}

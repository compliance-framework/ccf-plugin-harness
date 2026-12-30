package kit

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The emulator looks at a key in the query as at one in a header.
func TestAKeyInTheQuery(t *testing.T) {
	v := thingsVendor("", false)
	v.Auth, v.Config = []string{contract.AuthAPIKey}, "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\napiKeyParams: [api_key]\n"
	s, h, _ := thingsServer(t, v)
	key := s.Creds().Params["api_key"]
	for query, want := range map[string]int{"?api_key=" + key: 200, "?api_key=" + key + "x": 401, "?api_key=": 401, "": 401, "?other=" + key: 401} {
		if got := send(t, h, "GET /things"+query, "", "Authorization: ").Code; got != want {
			t.Errorf("%d for a query of %d letters, want %d", got, len(query), want)
		}
	}
}

package conformance_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

// noSignIn wants a green suite whose cases are named after no kind of auth, and that has none about sign-in.
func noSignIn(t *testing.T, r *contract.ConformanceResult, op string) {
	t.Helper()
	var ids []string
	for _, c := range r.Cases {
		ids = append(ids, c.ID)
		if strings.Contains(c.ID, "/401") || strings.HasPrefix(c.ID, op+"/valid/") || strings.Contains(c.Reason, "own token") {
			t.Errorf("there is the case %s: %s", c.ID, c.Reason)
		}
	}
	if !slices.Contains(ids, op+"/valid") {
		t.Errorf("the cases are %v", ids)
	}
}

// A server that wants no credential: auth: [] in the plan.
func TestAServerWithoutSignIn(t *testing.T) {
	t.Parallel()
	rest := thing(`{ api: { type: apiKey, in: query, name: api_key }, token: { type: http, scheme: bearer } }`, "security: [{ api: [] }, { token: [] }]")
	rest.Auth = []string{}
	noSignIn(t, isGreen(t, "REST", ofVendor(t, rest, thingCases, things, nil)), "getThing")

	graph := graphSuite(t, orgCases, conformance.Query[caller](orgQuery), graphHandlers(nil), func(v *madeup.Vendor) { v.Auth = []string{} })
	noSignIn(t, isGreen(t, "GraphQL", graph), "Query.org")
}

// A client can send a credential all the same. Nobody gave it one, so what stands where the specification has a key came from
// outside, as in Authorization.
func TestACredentialThatNobodyWants(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ header, value, query, want string }{
		"a token":                {"Authorization", "Bearer 0123456789abcdef0123456789abcdef", "", contract.ReqForeignCredential},
		"no value":               {"Authorization", "Bearer", "", ""},
		"a key of the vendor's":  {"X-Api-Key", "abc", "", contract.ReqForeignCredential},
		"no key there":           {"X-Api-Key", "", "", ""},
		"another header":         {"X-Other", "abc", "", ""},
		"a real one in a header": {"X-Api-Key", "gh" + "p_" + strings.Repeat("aB3", 12), "", contract.ReqForeignCredential},
		"a key in the query":     {"X-Other", "x", "?api_key=abc", contract.ReqForeignCredential},
		"a real one there":       {"X-Other", "x", "?api_key=gh" + "p_" + strings.Repeat("aB3", 12), contract.ReqForeignCredential},
		"another parameter":      {"X-Other", "x", "?other=abc", "query/other"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := thing(`{ api: { type: apiKey, in: query, name: api_key }, header: { type: apiKey, in: header, name: X-Api-Key } }`, "security: [{ api: [] }, { header: [] }]")
			v.Auth = []string{}
			s := ofVendor(t, v, thingCases, things, map[string]conformance.Call[caller]{"getThing": func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
				r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.URL, "/")+"/things/"+in.Path("id")+tc.query, nil)
				if err != nil {
					return conformance.Output{}, err
				}
				r.Header.Set(tc.header, tc.value)
				resp, err := c.Transport.RoundTrip(r)
				if err != nil {
					return conformance.Output{}, err
				}
				_ = resp.Body.Close()
				if resp.StatusCode >= http.StatusBadRequest {
					return conformance.Output{}, errors.New(resp.Status)
				}
				return conformance.Output{}, nil
			}})
			fails, _, _ := failing(t, s)
			if got := fails["getThing/valid"]; (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q in it", got, tc.want)
			}
		})
	}
}

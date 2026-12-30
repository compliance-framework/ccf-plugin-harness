package conformance_test

import (
	"cmp"
	"net/http"
	"slices"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// A field that an answer leaves out is not the null that the store has, and the reason names that field, whatever other
// objects of the list differ in. So it is beside each object too.
func TestAMissingFieldIsNotNull(t *testing.T) {
	t.Parallel()
	const stored = "what is stored is not what is read back: "
	const beside = "what stands beside an object in its message is not as expect has it: /*.until"
	const twoOf = "{ u2: null, u3: null }"
	gone := func(item any) { delete(item.(map[string]any), "until") }
	for name, tc := range map[string]struct {
		until  string // of each user
		change func(items []any)
		want   string
	}{
		"right":          {"", func([]any) {}, ""},
		"missing in one": {"", func(items []any) { delete(userOf(items[1]), "closed") }, stored + "/closed"},
		"missing in each": {"", func(items []any) {
			for _, item := range items {
				delete(userOf(item), "closed")
			}
		}, stored + "/closed"},
		"missing in another order": {"", func(items []any) {
			slices.Reverse(items)
			for _, item := range items {
				delete(userOf(item), "closed")
			}
		}, stored + "/closed"},
		"more than what tells it from another": {"", func(items []any) {
			slices.Reverse(items)
			for _, name := range []string{"closed", "number", "plan"} {
				delete(userOf(items[2]), name)
			}
		}, stored + "/closed, /number, /plan"},
		"missing deeper":           {"", func(items []any) { userOf(items[2])["plan"] = map[string]any{} }, stored + "/plan/ends"},
		"null, and stored is none": {"", func(items []any) { userOf(items[0])["note"] = nil }, stored + "/note"},
		"missing beside one":       {"", func(items []any) { gone(items[1]) }, beside},
		"left out for one":         {twoOf, func(items []any) { gone(items[0]) }, ""},
		"left out for one that has it": {twoOf, func([]any) {},
			"expect: *.until under fields has no value for u1, and that object has the field beside it: only one that does not have it is left out"},
		"left out for one, and missing in two": {twoOf, func(items []any) { gone(items[0]); gone(items[1]) }, beside},
	} {
		v := madeup.Vendor{
			Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /users: { get: { operationId: listUsers, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object, properties: { until: { type: string, nullable: true }, user: { $ref: "#/components/schemas/User" } } } } } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, properties: { name: { type: string }, number: { type: integer }, closed: { type: string, nullable: true }, note: { type: string, nullable: true }, plan: { type: object, properties: { ends: { type: string, nullable: true } } } } } } }
`,
			Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: contract.PaginationNone}},
			Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
			Baseline:   `{ user: [{ repeat: 3, object: { name: "u{{n}}", number: 7, closed: null, plan: { ends: null } } }] }`,
		}
		s := ofVendor(t, v, "  listUsers: { expect: { resource: user, at: /user, fields: { \"*.until\": "+cmp.Or(tc.until, "{ u1: null, u2: null, u3: null }")+" } } }\n", func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				items := []any{}
				for _, user := range r.Store.List("user", "") {
					items = append(items, map[string]any{"until": nil, "user": user})
				}
				tc.change(items)
				return kit.JSON(http.StatusOK, items), nil
			})
		}, nil)
		if fails, _, _ := failing(t, s); fails["listUsers/valid/bearer"] != tc.want || len(fails) > 0 && tc.want == "" {
			t.Errorf("%s: got %v, want %q", name, fails, tc.want)
		}
	}
}

func userOf(item any) map[string]any { return item.(map[string]any)["user"].(map[string]any) }

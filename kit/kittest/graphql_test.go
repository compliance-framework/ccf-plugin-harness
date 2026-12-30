package kittest

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func ask(t *testing.T, e *Env, body string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.GraphQLURL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e.Creds.Bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// A client that ends with the errors of GraphQL fails its test, unless the test is about that.
func TestErrorsOfGraphQL(t *testing.T) {
	const right, wrong = `{"query": "{ org(login: \"acme\") { login } }"}`, `{"query": "{ org(login: \"secret\") { login } }"}`
	folder := os.DirFS(madeup.Folder(t, madeup.GraphQL()))
	for name, tc := range map[string]struct {
		calls   []string
		fault   bool
		refused string
		want    string
	}{
		"right":                       {calls: []string{wrong, right}},
		"errors in the end":           {calls: []string{right, wrong}, want: "errors: the last answer of Query.org had one error with the status 200 (record 2)"},
		"a test about them":           {calls: []string{wrong}, refused: "Query.org"},
		"a test about something else": {calls: []string{wrong}, refused: "Query.node", want: "errors: "},
		"a planned one":               {calls: []string{right}, fault: true},
	} {
		r := &recorder{TB: t}
		e := Start(r, folder, func(s *kit.Server) {
			s.Field("Query.org", func(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
				o, ok := r.Store.Get("org", args["login"].(string))
				if !ok {
					return nil, kit.FieldError("no "+args["login"].(string), nil)
				}
				return o, nil
			})
		})
		if tc.fault {
			e.Faults(contract.Fault{Kind: contract.FaultQueryError, Op: "Query.org"})
		}
		if tc.refused != "" {
			e.Refused(tc.refused)
		}
		for _, body := range tc.calls {
			ask(t, e, body)
		}
		r.end()
		if (len(r.errors) == 0) != (tc.want == "") || len(r.errors) > 0 && !strings.Contains(r.errors[0], tc.want) || strings.Contains(strings.Join(r.errors, ""), "secret") {
			t.Errorf("%s: got %q", name, r.errors)
		}
	}
}

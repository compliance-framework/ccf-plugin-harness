package conformance

import (
	"errors"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// What the driver itself says is there at every level. What somebody else says can repeat a value.
func TestTheErrorsOfTheDriver(t *testing.T) {
	t.Parallel()
	d := ended(t)
	get, _ := d.folder.Scope.Operation("orgs/get")
	_, noValue := d.built(t.Context(), &transport{}, Auth{}, get, nil)
	_, noArgument := d.built(t.Context(), &transport{}, Auth{}, contract.ScopeOperation{ID: "Query.organization", Spec: "graphql"}, map[string]any{"none": 1})
	_, noSpec := d.built(t.Context(), &transport{}, Auth{}, contract.ScopeOperation{ID: "x"}, nil)
	for want, err := range map[string]error{
		"orgs/get: the parameter org has no value":                            noValue,
		"Query.organization has no argument none":                             noArgument,
		"x has no OpenAPI specification, so it needs a binding with a client": noSpec,
		"an error with the status 200":                                        answerErrors(1),
		"the driver stopped after 7 pages, and the last one still leads on":   stopped(7),
		"the App gets no token: the answer has the status 403":                whyNot{"the App gets no token", statusError(403)},
		"[value] (*errors.errorString)":                                       errors.New("no one"),
		"the App gets no token: [value] (*errors.errorString)":                whyNot{"the App gets no token", errors.New("no one")},
	} {
		if got := said.Show(errorText(err), false); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

package policy

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Evidence of a part has the label of its app too. Where the type is missing, nothing else says that it is not for the app.
func TestSubjectTypesThatAreMissing(t *testing.T) {
	const right, unsure = "as-expected ", "not-judged other-subject-types"
	app, part, both := [][]string{{"app"}}, []string{"app", "part"}, [][]string{{"app"}, {"part", "app"}}
	own := piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")
	ofPart := piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")
	ofPart.Labels["part"] = "p"
	empty := piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")
	empty.Labels["part"] = ""
	for _, tc := range []struct {
		name       string
		sent       Evidence
		types      [][]string
		registered [][]string
		byHand     bool
		labels     []string
		subject    map[string]string // nil: the app
		want       string
		says       string
	}{
		{"a plan that has it", ofPart, both, nil, false, nil, nil, "no-evidence never-for-subject", ""},
		{"a plan without it", ofPart, app, [][]string{{"app"}, part}, false, nil, nil, unsure, "identity labels app, part, which the plan or the file"},
		{"a plan without it, and evidence of the app", own, app, [][]string{{"app"}, part}, false, nil, nil, right, ""},
		{"a plan, and a plugin that registers none", ofPart, app, nil, false, nil, nil, right, ""}, // nothing says it
		{"a plan without it, and the scenario means the part", ofPart, app, [][]string{part}, false, nil, map[string]string{"app": "a", "part": "p"}, right, ""},

		{"by hand", own, app, [][]string{{"app"}}, true, []string{"more"}, nil, right, ""},
		{"by hand, with both", own, both, [][]string{{"app"}, part}, true, []string{"more"}, nil, right, ""},
		{"by hand, and a plugin that registers none", own, app, nil, true, []string{"more"}, nil, right, ""},
		{"by hand, without a type that is registered", own, app, [][]string{{"app"}, part}, true, []string{"more"}, nil, unsure, "subject type with the identity labels app, part, and subjects of the file"},
		{"by hand, with a type that is not registered", own, both, app, true, []string{"more"}, nil, unsure, "has a type with the identity labels part, app, and the plugin registers none"},
		{"by hand, without a type that nobody registers", ofPart, app, app, true, []string{"more"}, nil, unsure, "does not explain: \uE000part\uE002."},
		{"by hand, with a label that nobody explains", own, app, nil, true, nil, nil, unsure, "does not explain: \uE000more\uE002."},
		{"by hand, with a label that is empty", empty, app, nil, true, []string{"more"}, nil, right, ""},
		{"by hand, and the scenario names all of them", ofPart, app, nil, true, nil, map[string]string{"app": "a", "part": "p", "more": "x"}, right, ""},
	} {
		if tc.subject == nil {
			tc.subject = map[string]string{"app": "a"}
		}
		c := captured(tc.sent)
		c.Types = tc.registered
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: tc.subject, Types: tc.types, Wider: contract.WiderLabels([]string{"app"}, tc.types), Outcome: "pass", ByHand: tc.byHand, Labels: tc.labels},
			table{"in 12:00:00": "late satisfied"}.evaluate(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Result + " " + v.Reason; got != tc.want || !strings.Contains(v.Detail, tc.says) {
			t.Errorf("%s: got %q with %q, want %q with %q", tc.name, got, v.Detail, tc.want, tc.says)
		}
	}
}

// Evidence of another policy tells of the input that this one skipped, so its subject counts as much.
func TestSubjectTypesThatAreMissingForASkip(t *testing.T) {
	other := piece("compliance_framework.other", "a", contract.PolicySatisfied, "in", "12:00:00")
	other.Labels["part"] = "p"
	for byHand, want := range map[bool]string{false: "as-expected skipped", true: "not-judged other-subject-types"} {
		c := captured(other)
		c.Skipped[late] = 1
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: map[string]string{"app": "a"}, Types: [][]string{{"app"}}, Outcome: contract.OutcomeSkip, ByHand: byHand, Labels: []string{"more"}},
			table{"in 12:00:00": "late skipped; other satisfied"}.evaluate(t))
		if err != nil || v.Result+" "+v.Reason != want {
			t.Errorf("by hand %v: got %+v, %v, want %s", byHand, v, err, want)
		}
	}
}

func TestReceiverKeepsTheSubjectTypes(t *testing.T) {
	r := listen(t)
	for _, body := range []string{
		`{"plugin-id": "x", "templates": [{"name": "a", "identity-label-keys": ["app"]}, {"name": "b", "identity-label-keys": ["app", "part"]}, {"name": "c", "identity-label-keys": []}]}`,
		`{"plugin-id": "x", "templates": null}`, `[]`, `no JSON`,
	} {
		if status, _ := post(t, r, "/api/agent/subject-templates/batch", "application/json", []byte(body)); status != http.StatusCreated {
			t.Errorf("%s gives %d", body, status)
		}
	}
	c, err := r.Close(t.Context())
	if err != nil || c.Refused != 0 || !slices.EqualFunc(c.Types, [][]string{{"app"}, {"app", "part"}}, slices.Equal) {
		t.Errorf("got %q with %d refused, %v", c.Types, c.Refused, err)
	}
}

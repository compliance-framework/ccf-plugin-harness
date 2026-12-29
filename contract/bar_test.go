package contract

import "testing"

// Each row of the pipeline's bar that has a kind of finding, with its value. A change of a value starts
// in the pipeline's design, and then comes here and to bar.yaml.
func TestBarHasTheAgreedValues(t *testing.T) {
	rows := []struct {
		row   string
		level string
		kinds []string
	}{
		{"request: a required parameter or header is missing, or a value, media type, body, document or variable breaks its schema", LevelFail,
			[]string{ReqParamMissing, ReqHeaderMissing, ReqParamInvalid, ReqContentType, ReqBodyInvalid, ReqQueryInvalid, ReqVariableInvalid}},
		{"request: a parameter or body field that the specification does not declare", LevelFail, []string{ReqParamUndeclared, ReqBodyFieldUndeclared}},
		{"request: the credential is not presented as its kind demands", LevelFail, []string{ReqAuthShape}},
		{"response: a status in neither the specification nor the plan", LevelFail, []string{ResStatusUndeclared}},
		{"response: a planned status, or an injected fault, whose body does not fit the error envelope", LevelFail, []string{ResErrorEnvelope}},
		{"response: the body, media type or a required header breaks the specification", LevelFail, []string{ResBodyInvalid, ResContentType, ResHeaderMissing}},
		{"response: a field that the specification does not declare", LevelFail, []string{ResFieldUndeclared}},
		{"response: pagination that breaks the declared kind", LevelFail, []string{ResPagination}},
		{"a real credential, or a connection that misses the proxy", LevelFail, []string{ReqForeignCredential, RunEscape}},
	}
	bar, seen := TheBar(), map[string]bool{}
	for _, r := range rows {
		for _, k := range r.kinds {
			seen[k] = true
			if got := bar.Level(k); got != r.level {
				t.Errorf("%s: %s is %s, want %s", r.row, k, got, r.level)
			}
		}
	}
	for _, k := range FindingKinds() {
		if !seen[k] {
			t.Errorf("%s is in no row", k)
		}
	}
	if len(bar.Verdicts.Fail) != len(FailingVerdicts()) {
		t.Errorf("the verdicts that fail are %v, want %v", bar.Verdicts.Fail, FailingVerdicts())
	}
}

func TestLevelOfWhatTheBarDoesNotSettle(t *testing.T) {
	bar := &Bar{Findings: map[string]string{ReqParamMissing: LevelRecord, ReqForeignCredential: LevelRecord}}
	for kind, want := range map[string]string{ReqParamMissing: LevelRecord, ReqForeignCredential: LevelFail, "res.new": LevelFail} {
		if got := bar.Level(kind); got != want {
			t.Errorf("%s is %s, want %s", kind, got, want)
		}
	}
}

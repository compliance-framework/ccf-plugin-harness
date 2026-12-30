package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

// A policy gives not-satisfied from the deadline on. The evidence was sent after it, and scenarios look at both sides.
func TestTheOutcomeAtAnotherTime(t *testing.T) {
	deadline := time.Date(2026, 1, 16, 9, 0, 0, 0, time.UTC)
	end := deadline.AddDate(0, 6, 0)
	record := func(id, uuid, pkg, state string, digests bool) evidence {
		out := map[string]any{"id": id, "uuid": uuid, "end": end, "status": map[string]string{"state": state},
			"labels": []map[string]string{{"name": policyLabel, "value": pkg}, {"name": "organization", "value": "example-org"}}}
		props := []map[string]string{}
		if digests {
			props = append(props, map[string]string{"name": bundleProp, "value": "sha256:bundle"}, map[string]string{"name": inputProp, "value": "sha256:" + uuid})
		}
		if state == notSatisfied {
			props = append(props, map[string]string{"name": violationProp, "value": "late"})
		}
		out["props"] = props
		data, _ := json.Marshal(out)
		var e evidence
		if err := json.Unmarshal(data, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "missing") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	for name, c := range map[string]struct {
		at     time.Time
		stream string
		sends  bool   // the evidence has its digests
		own    string // what the evaluator gives in the place of the right outcome at the time of the evidence
		want   string // the outcome, or a part of the error
		lost   bool

		skipped int            // how often the agent's log says that the policy skipped something
		skip    *policy.Denied // by it the policy skips at some times only
		quiet   bool           // the plugin writes nothing at debug
		labels  *policy.Denied // by it the policy gives other labels at another time
	}{
		"before the deadline":        {deadline.Add(-time.Second), "a", true, "", satisfied, false, 0, nil, false, nil},
		"after it":                   {deadline, "a", true, "", notSatisfied, false, 0, nil, false, nil},
		"another evaluation":         {deadline, "a", true, satisfied, "evaluation-differs", true, 0, nil, false, nil},
		"without the digests":        {deadline, "a", false, "", "no-inputs", true, 0, nil, false, nil},
		"an artifact that is gone":   {deadline, "missing", true, "", "no-inputs", true, 0, nil, false, nil},
		"the policy skips at a time": {deadline.AddDate(-1, 0, 0), "a", true, "", "skipped at 2025-01-16", false, 0, nil, false, nil},
		"another input was skipped, as it is at every time": {deadline, "a", true, "", notSatisfied, false, 1, nil, false, nil},
		"another one was skipped, and not at every time":    {deadline, "a", true, "", "skip-by-time", true, 1, &policy.Denied{Builtin: "time.now_ns"}, false, nil},
		"none was, and it could at another time":            {deadline, "a", true, "", notSatisfied, false, 0, &policy.Denied{Builtin: "time.now_ns"}, false, nil},
		"nothing tells whether one was":                     {deadline, "a", true, "", "skip-by-time", true, 0, &policy.Denied{Builtin: "time.now_ns"}, true, nil},
		"nor does it matter":                                {deadline, "a", true, "", notSatisfied, false, 0, nil, true, nil},
		"other labels at another time":                      {deadline, "a", true, "", "labels-by-time", true, 0, nil, false, &policy.Denied{Builtin: "time.now_ns"}},
		"a repository of it has another outcome":            {deadline, "a", true, "", notSatisfied, false, 0, nil, false, nil},
		"other labels, and not for the time":                {end, "a", true, "", notSatisfied, false, 0, nil, false, &policy.Denied{Builtin: "time.now_ns"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := &run{artifacts: map[string][]byte{}, api: newAPI(srv.URL, func(context.Context) (string, error) { return "a-token", nil }, func(string) {})}
			r.judge = func(_ context.Context, req *policy.Request) (*policy.Response, error) {
				resp := &policy.Response{Bundles: map[string]policy.Bundle{"sha256:bundle": {Packages: map[string]policy.Policy{"compliance_framework.a": {Files: 1, Skip: c.skip, Labels: c.labels}}}}}
				for _, e := range req.Evaluations {
					var list []policy.Outcome
					for _, at := range e.Times {
						p := policy.Package{Name: "compliance_framework.a", Status: satisfied, Violations: []string{}}
						if !at.Before(deadline) && e.Input != "sha256:part" {
							p.Status, p.Violations = notSatisfied, []string{"late"}
						}
						if c.labels != nil {
							p.Labels = map[string]string{"organization": map[bool]string{true: "example-org", false: "another"}[at.Equal(end)]}
						}
						if at.Year() == 2025 {
							p.Status = contract.PolicySkipped
						}
						if at.Equal(end) && c.own != "" {
							p.Status, p.Violations = c.own, []string{}
						}
						list = append(list, policy.Outcome{Packages: []policy.Package{p}})
					}
					resp.Evaluations = append(resp.Evaluations, list)
				}
				return resp, nil
			}
			s := &scenario{check: contract.Check{ID: "a"}, outcome: pass, doc: &contract.Scenario{Check: &contract.ScenarioCheck{ID: "a", Outcome: pass, Subject: map[string]string{"organization": "example-org"}, At: &c.at}}, wider: [][]string{{"organization", "repository"}}}
			e := record("1", c.stream, "compliance_framework.a", notSatisfied, c.sends)
			streams := []evidence{e}
			if strings.HasPrefix(name, "a repository") {
				part := record("2", "part", "compliance_framework.a", satisfied, true)
				part.Labels = append(part.Labels, part.Labels[0])
				part.Labels[len(part.Labels)-1].Name, part.Labels[len(part.Labels)-1].Value = "repository", "example-app"
				streams = append(streams, part)
			}
			got, _, err := r.outcome(t.Context(), &turn{streams: streams, skipped: map[string]int{"compliance_framework.a": c.skipped}, debug: !c.quiet}, s, e)
			if c.lost {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("got %q, %v", got, err)
				}
				return
			}
			if err != nil || !strings.HasPrefix(got, c.want) {
				t.Errorf("got %q, %v, want %s", got, err, c.want)
			}
		})
	}
}

// The evaluator is looked for before anything runs, and only when a scenario needs it.
func TestWhenTheEvaluatorIsNeeded(t *testing.T) {
	t.Parallel()
	policies := filepath.Join(t.TempDir(), "plugin-reference-policies")
	if err := os.CopyFS(policies, os.DirFS("testdata/plugin-reference-policies")); err != nil {
		t.Fatal(err)
	}
	missing := func(context.Context) (policy.Evaluate, error) { return nil, errors.New("there is no harness-policy") }
	f := newFake(t, "")
	o := f.options(t)
	o.Evaluator, o.Policies = missing, []string{policies}
	if _, err := readInputs(t.Context(), o, time.Now()); err != nil {
		t.Errorf("no scenario has a time, and the evaluator was looked for: %v", err)
	}
	name := filepath.Join(policies, "scenarios/org_owners_limited/fail.yaml")
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(strings.Replace(string(data), "outcome: fail,", `outcome: fail, at: "2026-01-17T09:00:00Z",`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Run(t.Context(), o)
	if _, ok := errors.AsType[*InputError](err); !ok || !strings.Contains(err.Error(), "has check.at: there is no harness-policy") || f.runs > 0 {
		t.Errorf("got %v", err)
	}

}

// talking is a stack whose agent says that a policy skipped something, and keeps its configuration.
type talking struct {
	Stack
	config []byte
}

func (*talking) AgentVariables(string) (map[string]string, error) { return map[string]string{}, nil }

func (a *talking) RunAgent(_ context.Context, name string, log io.Writer) (code int, err error) {
	_, _ = io.WriteString(log, "[DEBUG] plugin: Skipping evidence for policy: policy_package=compliance_framework.a timestamp=2026-01-17T09:00:00Z\n")
	a.config, err = os.ReadFile(name)
	return 0, err
}

// The agent says what its policies skip only when it is asked to, and somebody wants to know it only for check.at.
func TestWhatThePoliciesSkippedInARun(t *testing.T) {
	t.Parallel()
	for name, judge := range map[string]policy.Evaluate{
		"no scenario has a time": nil,
		"one has":                func(context.Context, *policy.Request) (*policy.Response, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := &talking{}
			r := &run{Options: Options{Stack: a, Out: t.TempDir(), Patient: time.Minute, AgentAPI: at("http://api:8080"), AgentRegistry: at("localhost:5000")}, in: &inputs{manifest: &contract.Manifest{}}, judge: judge, clean: &masker{}, work: t.TempDir()}
			turn := &turn{id: "1"}
			if err := r.agent(t.Context(), turn); err != nil {
				t.Fatal(err)
			}
			if turn.skipped["compliance_framework.a"] != 1 || !turn.debug {
				t.Errorf("got %v and %v", turn.skipped, turn.debug)
			}
			if asked := strings.Contains(string(a.config), `"verbosity": 1`); asked != (judge != nil) {
				t.Errorf("the configuration is %s", a.config)
			}
		})
	}
}

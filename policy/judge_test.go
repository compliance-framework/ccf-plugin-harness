package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

const late = "compliance_framework.late"

// clock is a time on the day of the tests. What was sent is from 12:00, and the scenario asks for another time.
func clock(text string) time.Time {
	out, err := time.Parse(time.RFC3339Nano, "2026-01-17T"+text+"Z")
	if err != nil {
		panic(err)
	}
	return out
}

func atOne() *time.Time { t := clock("01:00:00"); return &t }

// piece is evidence of a policy on the input of a subject.
func piece(policy, subject, state, input string, end string, ids ...string) Evidence {
	return Evidence{Labels: map[string]string{"_policy": policy, "app": subject, "more": "x"}, State: state, Violations: append([]string{}, ids...), End: clock(end), Bundle: "bundle", Input: input}
}

func captured(list ...Evidence) *Capture {
	c := &Capture{Evidence: list, Artifacts: map[string][]byte{}, Skipped: map[string]int{}, Debug: true}
	for _, e := range list {
		for _, digest := range []string{e.Bundle, e.Input, e.Data} {
			if digest != "" {
				c.Artifacts[digest] = []byte(`{}`)
			}
		}
	}
	return c
}

// table is an evaluator with the outcomes by input and time, such as "in 12:00:00": "late satisfied; other skipped". With a
// ? after its name an agent would make no evidence of the policy.
type table map[string]string

func (tb table) evaluate(t *testing.T) Evaluate {
	return func(_ context.Context, req *Request) (*Response, error) {
		resp := &Response{Bundles: map[string]Bundle{}}
		for name := range req.Bundles {
			resp.Bundles[name] = Bundle{Packages: map[string]Policy{late: {Files: 1}}}
		}
		for _, e := range req.Evaluations {
			var list []Outcome
			for _, at := range e.Times {
				key := strings.TrimSpace(e.Input + " " + e.Data + " " + at.Format("15:04:05"))
				key = strings.ReplaceAll(key, "  ", " ")
				text, ok := tb[key]
				if !ok {
					t.Errorf("nobody has to evaluate %q", key)
				}
				list = append(list, outcomeOf(text))
			}
			resp.Evaluations = append(resp.Evaluations, list)
		}
		return resp, nil
	}
}

func outcomeOf(text string) Outcome {
	if code, message, isProblem := strings.Cut(text, "!"); isProblem {
		return Outcome{Problem: &Problem{Code: code, Message: message, File: "a.rego", Row: 7}}
	}
	var o Outcome
	for part := range strings.SplitSeq(text, "; ") {
		if words := strings.Fields(part); len(words) > 1 {
			name, none := strings.CutSuffix(words[0], "?")
			one := Package{Name: "compliance_framework." + name, Status: words[1], Violations: append([]string{}, words[2:]...)}
			if none {
				one.Problem = "it has no title"
			}
			o.Packages = append(o.Packages, one)
		}
	}
	return o
}

func TestJudge(t *testing.T) {
	const pass, fail = contract.PolicySatisfied, contract.PolicyNotSatisfied
	without := func(e Evidence) Evidence { e.Bundle, e.Input = "", ""; return e }
	other := piece("compliance_framework.other", "a", pass, "in", "12:00:00")
	otherAt := func(input, subject, end string) Evidence {
		return piece("compliance_framework.other", subject, pass, input, end)
	}
	labelled := func(e Evidence, name, value string) Evidence { e.Labels[name] = value; return e }
	for _, tc := range []struct {
		name    string
		sent    []Evidence
		at      *time.Time
		outcome string
		table   table
		want    string // result, reason, got, violations and whether it was compared
		detail  string // a part of it
	}{
		{"what was sent, without a time", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, nil, "pass", table{"in 12:00:00": "late satisfied"}, "as-expected  satisfied [] true", ""},
		{"another outcome than expected", []Evidence{piece(late, "a", fail, "in", "12:00:00", "x")}, nil, "pass", table{"in 12:00:00": "late not-satisfied x"}, "other-outcome  not-satisfied [x] true", ""},
		{"the outcome at the time counts", []Evidence{piece(late, "a", fail, "in", "12:00:00", "x")}, atOne(), "pass", table{"in 12:00:00": "late not-satisfied x", "in 01:00:00": "late satisfied"}, "as-expected  satisfied [] true", ""},
		{"and not what was sent", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, atOne(), "pass", table{"in 12:00:00": "late satisfied", "in 01:00:00": "late not-satisfied y x"}, "other-outcome  not-satisfied [x y] true", ""},

		{"another outcome of our own", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, atOne(), "pass", table{"in 12:00:00": "late not-satisfied x", "in 01:00:00": "late satisfied"}, "not-judged evaluation-differs  [] false", "the evidence says satisfied, and the harness's own evaluation of the same bundle and input at the same time gives not-satisfied (x)"},
		{"other violations of our own", []Evidence{piece(late, "a", fail, "in", "12:00:00", "x")}, nil, "fail", table{"in 12:00:00": "late not-satisfied x y"}, "not-judged evaluation-differs  [] false", ""},
		{"evidence of what we skip", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, nil, "pass", table{"in 12:00:00": "late skipped"}, "not-judged evaluation-differs  [] false", "gives skipped"},
		{"evidence of what we do not have", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, nil, "pass", table{"in 12:00:00": ""}, "not-judged evaluation-differs  [] false", "gives nothing"},
		{"a difference in another policy", []Evidence{piece(late, "a", pass, "in", "12:00:00"), piece("compliance_framework.other", "b", pass, "in2", "12:00:01")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other skipped", "in2 12:00:01": "other not-satisfied x; late skipped"}, "not-judged evaluation-differs  [] false", "compliance_framework.other: the evidence says satisfied"},

		{"the sandbox stops the policy", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, nil, "pass", table{"in 12:00:00": "sandbox!calls http.send, which reaches outside"}, "not-judged sandbox  [] false", "a.rego:7: calls http.send, which reaches outside"},
		{"it stops another bundle", []Evidence{piece(late, "a", pass, "in", "12:00:00"), {Labels: map[string]string{"_policy": "compliance_framework.other"}, State: pass, Bundle: "second", Input: "in2", End: clock("12:00:01")}}, nil, "pass",
			table{"in 12:00:00": "late satisfied", "in2 12:00:01": "sandbox!calls http.send"}, "as-expected  satisfied [] true", ""},
		{"it fails at the other time", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, atOne(), "pass", table{"in 12:00:00": "late satisfied", "in 01:00:00": "eval_conflict_error!two values"}, "not-judged evaluation-failed  [] true", "a.rego:7: eval_conflict_error: [value]"},

		{"no inputs, and no time", []Evidence{without(piece(late, "a", fail, "", "12:00:00", "x"))}, nil, "fail", table{}, "as-expected  not-satisfied [x] false", ""},
		{"no inputs for the time", []Evidence{without(piece(late, "a", fail, "", "12:00:00", "x"))}, atOne(), "fail", table{}, "not-judged no-inputs  [] false", "version 0.8.0"},

		{"two subjects with one input", []Evidence{piece(late, "a", pass, "in", "12:00:00"), piece(late, "b", fail, "in", "12:00:05", "x")}, nil, "pass",
			table{"in 12:00:00": "late satisfied", "in 12:00:05": "late not-satisfied x"}, "as-expected  satisfied [] true", ""},
		{"one evaluation, one time for its evidence", []Evidence{piece("compliance_framework.other", "a", pass, "in", "12:00:01"), piece(late, "a", pass, "in", "12:00:00")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other satisfied"}, "as-expected  satisfied [] true", ""},
		{"policy data is a part of it", []Evidence{func() Evidence { e := piece(late, "a", pass, "in", "12:00:00"); e.Data = "data"; return e }()}, nil, "pass", table{"in data 12:00:00": "late satisfied"}, "as-expected  satisfied [] true", ""},
		{"several inputs, one outcome", []Evidence{piece(late, "a", fail, "in", "12:00:00", "x"), piece(late, "a", fail, "in2", "12:00:01", "y")}, nil, "fail",
			table{"in 12:00:00": "late not-satisfied x", "in2 12:00:01": "late not-satisfied y"}, "as-expected  not-satisfied [x y] true", ""},
		{"several inputs, two outcomes", []Evidence{piece(late, "a", fail, "in", "12:00:00", "x"), labelled(piece(late, "a", pass, "in2", "12:00:01"), "cve", "1")}, nil, "fail",
			table{"in 12:00:00": "late not-satisfied x", "in2 12:00:01": "late satisfied"}, "not-judged several-outcomes  [] true", "2 pieces of evidence"},
		{"two outcomes that are one at the time", []Evidence{piece(late, "a", fail, "in", "12:00:00", "x"), piece(late, "a", pass, "in2", "12:00:01")}, atOne(), "pass",
			table{"in 12:00:00": "late not-satisfied x", "in2 12:00:01": "late satisfied", "in 01:00:00": "late satisfied", "in2 01:00:00": "late satisfied"}, "as-expected  satisfied [] true", ""},
		{"two outcomes at the time", []Evidence{piece(late, "a", pass, "in", "12:00:00"), piece(late, "a", pass, "in2", "12:00:01")}, atOne(), "pass",
			table{"in 12:00:00": "late satisfied", "in2 12:00:01": "late satisfied", "in 01:00:00": "late satisfied", "in2 01:00:00": "late not-satisfied x"}, "not-judged several-outcomes  [] true", ""},

		{"skipped, beside another policy", []Evidence{other}, nil, "pass", table{"in 12:00:00": "other satisfied; late skipped"}, "no-evidence skipped skipped [] true", "the policy skips the subject"},
		{"skipped then, and not at the time", []Evidence{other}, atOne(), "pass", table{"in 12:00:00": "other satisfied; late skipped", "in 01:00:00": "late satisfied"}, "as-expected  satisfied [] true", ""},
		{"skipped at the time", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, atOne(), "pass", table{"in 12:00:00": "late satisfied", "in 01:00:00": "late skipped"}, "no-evidence skipped skipped [] true", "at that time"},
		{"left out by the plugin", []Evidence{other}, nil, "pass", table{"in 12:00:00": "other satisfied; late not-satisfied x"}, "no-evidence not-sent  [] false", "the policy gives not-satisfied (x) for an input of this subject"},
		{"no evidence can be made of it", []Evidence{other}, nil, "pass", table{"in 12:00:00": "other satisfied; late? satisfied"}, "no-evidence not-sent  [] false", "no evidence came: [value]"},
		{"nor at the time", []Evidence{piece(late, "a", pass, "in", "12:00:00")}, atOne(), "pass", table{"in 12:00:00": "late satisfied", "in 01:00:00": "late? satisfied"}, "no-evidence not-sent  [] true", "would make no evidence of it: [value]"},

		{"one input of two is left out", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, otherAt("in2", "a", "12:00:01")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in2 12:00:01": "late not-satisfied x; other satisfied"}, "not-judged not-sent  [] true", "the policy gives not-satisfied (x) for one more input of this subject"},
		{"and at a time too", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, otherAt("in2", "a", "12:00:01")}, atOne(), "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in2 12:00:01": "late not-satisfied x; other satisfied", "in 01:00:00": "late satisfied", "in2 01:00:00": "late satisfied"}, "not-judged not-sent  [] true", ""},
		{"it skips one input of two", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, otherAt("in2", "a", "12:00:01")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in2 12:00:01": "late skipped; other satisfied"}, "as-expected  satisfied [] true", ""},
		{"the one that it skips today fails at the time", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, otherAt("in2", "a", "12:00:01")}, atOne(), "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in2 12:00:01": "late skipped; other satisfied", "in 01:00:00": "late skipped", "in2 01:00:00": "late not-satisfied x"}, "other-outcome  not-satisfied [x] true", ""},
		{"it skips one at the time", []Evidence{piece(late, "a", pass, "in", "12:00:00"), piece(late, "a", fail, "in2", "12:00:01", "x")}, atOne(), "pass",
			table{"in 12:00:00": "late satisfied", "in2 12:00:01": "late not-satisfied x", "in 01:00:00": "late satisfied", "in2 01:00:00": "late skipped"}, "as-expected  satisfied [] true", ""},
		{"two subjects with one input, all sent", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, piece(late, "b", pass, "in", "12:00:01"), otherAt("in", "b", "12:00:01")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in 12:00:01": "late satisfied; other satisfied"}, "as-expected  satisfied [] true", ""},
		{"one that is left out for the other", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, otherAt("in", "b", "12:00:01")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in 12:00:01": "late satisfied; other satisfied"}, "as-expected  satisfied [] true", ""},
		{"one that is left out for this one, between those of the other", []Evidence{piece(late, "a", pass, "in2", "12:00:02"), other, piece(late, "b", pass, "in", "12:00:01"), otherAt("in", "b", "12:00:01")}, nil, "pass",
			table{"in2 12:00:02": "late satisfied", "in 12:00:00": "late satisfied; other satisfied", "in 12:00:01": "late satisfied; other satisfied"}, "not-judged not-sent  [] true", ""},
		{"one that is left out right after one of the other", []Evidence{piece(late, "a", pass, "in2", "12:00:03"), piece(late, "b", pass, "in", "12:00:00"), otherAt("in", "a", "12:00:01"), otherAt("in", "b", "12:00:02")}, nil, "pass",
			table{"in2 12:00:03": "late satisfied", "in 12:00:00": "late satisfied; other satisfied", "in 12:00:01": "late satisfied; other satisfied", "in 12:00:02": "late satisfied; other satisfied"}, "not-judged not-sent  [] true", ""},
		{"another policy with labels of its own", []Evidence{piece(late, "a", pass, "in", "12:00:00"), other, piece(late, "b", pass, "in2", "12:00:01"), otherAt("in2", "a", "12:00:01")}, nil, "pass",
			table{"in 12:00:00": "late satisfied; other satisfied", "in2 12:00:01": "late satisfied; other satisfied"}, "not-judged other-labels  [] true", "nobody knows which subject it was for"},
		{"an id with a value", []Evidence{piece(late, "a", fail, "in", "12:00:00", "secret_1", "x")}, nil, "fail", table{"in 12:00:00": "late not-satisfied secret_1 x"}, "as-expected  not-satisfied [an id that is not a fixed name x] true", ""},
		{"one that differs", []Evidence{piece(late, "a", fail, "in", "12:00:00", "secret_1")}, nil, "fail", table{"in 12:00:00": "late not-satisfied x"}, "not-judged evaluation-differs  [] false", "says not-satisfied (an id that is not a fixed name: [value])"},
		{"never for the subject", []Evidence{piece(late, "b", pass, "in", "12:00:00")}, nil, "pass", table{"in 12:00:00": "late satisfied"}, "no-evidence never-for-subject  [] false", "It was for [value]"},
		{"nothing at all", nil, nil, "pass", table{}, "no-evidence nothing-evaluated  [] false", "no evidence of any policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := Judge(t.Context(), captured(tc.sent...), Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: tc.outcome, At: tc.at, Names: map[string]bool{"x": true, "y": true}}, tc.table.evaluate(t))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fmt.Sprint(v.PolicyResult, said.Show(v.Shown+v.Detail, false)), "secret_1") {
				t.Errorf("it shows a value: %+v", v)
			}
			if tc.name == "an id with a value" && !strings.Contains(said.Show(v.Shown, true), "secret_1") {
				t.Errorf("nothing shows the value at debug: %q", v.Shown)
			}
			if got := fmt.Sprint(v.Result, " ", v.Reason, " ", v.Got, " ", v.Violations, " ", v.Compared); got != tc.want {
				t.Errorf("got %q, want %q (%s)", got, tc.want, v.Detail)
			}
			if shown := said.Show(v.Detail, false); !strings.Contains(shown, tc.detail) {
				t.Errorf("it says %q", shown)
			}
			if other := strings.HasPrefix(tc.name, "it stops another"); (len(v.Notes) > 0) != (other || tc.name == "no inputs, and no time") {
				t.Errorf("the notes are %q", v.Notes)
			}
		})
	}
}

// Without an input of the subject the agent's log and the bundles tell more.
func TestWhyThereIsNoEvidence(t *testing.T) {
	elsewhere := piece("compliance_framework.other", "a", contract.PolicySatisfied, "", "12:00:00")
	elsewhere.Bundle = ""
	stranger := piece("compliance_framework.other", "b", contract.PolicySatisfied, "", "12:00:00")
	stranger.Bundle = ""
	for _, tc := range []struct {
		name     string
		sent     []Evidence
		skipped  int
		packages []string
		want     string
	}{
		{"a package outside", nil, 0, []string{"late", "x.lately"}, "outside-compliance-framework"},
		{"a package deeper outside", nil, 0, []string{"policies.late"}, "outside-compliance-framework"},
		{"no such package", nil, 0, []string{"compliance_framework.lately", "compliance_framework.x.late"}, "no-such-package"},
		{"it is there", nil, 0, []string{late, "late"}, "nothing-evaluated"},
		{"skipped, and the subject was collected", []Evidence{elsewhere}, 2, []string{late}, "skipped-or-never-for-subject"},
		{"skipped, and who knows", []Evidence{stranger}, 2, []string{late}, "skipped-or-never-for-subject"},
		{"skipped, and nothing else", nil, 1, nil, "skipped-or-never-for-subject"},
		{"for others only", []Evidence{stranger}, 0, []string{late}, "never-for-subject"},
		{"other policies only", []Evidence{elsewhere}, 0, []string{late}, "never-for-subject"},
	} {
		c := captured(tc.sent...)
		if tc.skipped > 0 {
			c.Skipped[late] = tc.skipped
		}
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: "pass", Packages: tc.packages}, table{}.evaluate(t))
		if err != nil {
			t.Fatal(err)
		}
		if v.Result != contract.NoEvidence || v.Reason != tc.want || v.Detail == "" {
			t.Errorf("%s: got %s, %s, want %s", tc.name, v.Result, v.Reason, tc.want)
		}
	}
}

func TestAnEvaluatorThatDoesNotAnswer(t *testing.T) {
	c, want := captured(piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")), Want{Package: late, Outcome: "pass"}
	for name, answer := range map[string]Evaluate{
		"an error":      func(context.Context, *Request) (*Response, error) { return nil, errors.New("gone") },
		"no evaluation": func(context.Context, *Request) (*Response, error) { return &Response{}, nil },
		"no time of the one": func(context.Context, *Request) (*Response, error) {
			return &Response{Evaluations: [][]Outcome{{}}}, nil
		},
	} {
		if v, err := Judge(t.Context(), c, want, answer); err == nil {
			t.Errorf("%s: it gives %+v", name, v)
		}
	}
	c.Failed = 1
	v, err := Judge(t.Context(), c, want, func(context.Context, *Request) (*Response, error) { return nil, errors.New("asked") })
	if err != nil || v.Result != contract.NotJudged || !strings.Contains(v.Detail, "could not be evaluated") {
		t.Errorf("a policy that failed gives %+v, %v", v, err)
	}
	c.Failed, c.Invalid = 0, 1
	v, err = Judge(t.Context(), c, want, func(context.Context, *Request) (*Response, error) { return nil, errors.New("asked") })
	if err != nil || v.Result != contract.NotJudged {
		t.Errorf("evidence that nobody can read gives %+v, %v", v, err)
	}
}

// Evidence with a digest of something that never came has no input that anybody could evaluate again.
func TestAnArtifactThatNeverCame(t *testing.T) {
	for _, digest := range []string{"bundle", "in", "data"} {
		one := piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")
		one.Data = "data"
		c := captured(one)
		delete(c.Artifacts, digest)
		v, err := Judge(t.Context(), c, Want{Package: late, Outcome: "pass", At: atOne()}, table{}.evaluate(t))
		if err != nil || v.Reason != "no-inputs" {
			t.Errorf("without %s it gives %+v, %v", digest, v, err)
		}
	}
}

// A certificate is checked by the real clock, so its outcome is right today and at no other time.
func TestAPolicyThatLooksAtTheRealClock(t *testing.T) {
	for _, at := range []*time.Time{nil, atOne()} {
		tb := table{"in 12:00:00": "late satisfied", "in 01:00:00": "late satisfied"}.evaluate(t)
		v, err := Judge(t.Context(), captured(piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")), Want{Package: late, Outcome: "pass", At: at}, func(ctx context.Context, req *Request) (*Response, error) {
			resp, err := tb(ctx, req)
			resp.Bundles["bundle"] = Bundle{Packages: map[string]Policy{late: {Files: 1, Clock: &Denied{Builtin: "crypto.x509.x", File: "a.rego", Row: 3, Why: "looks at the real clock"}}}}
			return resp, err
		})
		if err != nil || (at == nil) != (v.Result == contract.AsExpected) || at != nil && (v.Reason != "sandbox" || !strings.Contains(v.Detail, "a.rego:3: calls crypto.x509.x, which looks at the real clock")) {
			t.Errorf("at %v it gives %+v, %v", at, v, err)
		}
	}
}

// with changes what the evaluator says of the bundles.
func with(evaluate Evaluate, bundles map[string]Bundle) Evaluate {
	return func(ctx context.Context, req *Request) (*Response, error) {
		resp, err := evaluate(ctx, req)
		for name, b := range bundles {
			if _, asked := req.Bundles[name]; asked {
				resp.Bundles[name] = b
			}
		}
		return resp, err
	}
}

func call(builtin string) *Denied {
	return &Denied{Builtin: builtin, File: "a.rego", Row: 3, Why: "does something"}
}

// The log can tell of more that was skipped than the evidence does. What a policy skips by its input it skips at every time. When
// it skips by the time too, nobody knows what comes of it at another one.
func TestSkippedInputsThatNobodyKnows(t *testing.T) {
	bundles := func(p Policy) map[string]Bundle {
		return map[string]Bundle{"bundle": {Packages: map[string]Policy{late: p}}}
	}
	own, other := piece(late, "a", contract.PolicySatisfied, "in", "12:00:00"), piece("compliance_framework.other", "b", contract.PolicySatisfied, "in2", "12:00:01")
	byTime, byInput := Policy{Files: 1, Skip: call("time.now_ns")}, Policy{Files: 1}
	for _, tc := range []struct {
		name    string
		sent    []Evidence
		lines   int
		at      *time.Time
		bundles map[string]Bundle // that the evidence names
		looked  map[string]Bundle // that the agent was given
		want    string
		note    bool
	}{
		{"none is skipped", []Evidence{own, other}, 0, atOne(), bundles(byTime), nil, "as-expected ", false},
		{"the evidence tells of it", []Evidence{own, other}, 1, atOne(), bundles(byTime), nil, "as-expected ", false},
		{"by the time", []Evidence{own, other}, 2, atOne(), bundles(byTime), nil, "not-judged skip-by-time", false},
		{"without a time", []Evidence{own, other}, 2, nil, bundles(byTime), nil, "as-expected ", false},
		{"by the input", []Evidence{own, other}, 2, atOne(), bundles(byInput), bundles(byInput), "as-expected ", false},
		{"by the time in another bundle", []Evidence{own, other}, 2, atOne(), bundles(byInput), map[string]Bundle{"x": {Packages: map[string]Policy{late: byTime}}}, "not-judged skip-by-time", false},
		{"in two files", []Evidence{own, other}, 2, atOne(), bundles(Policy{Files: 2, Skip: call("time.now_ns")}), nil, "as-expected ", false},
		{"no evidence, by the time", nil, 1, atOne(), nil, bundles(byTime), "not-judged skip-by-time", false},
		{"no evidence, by the input", nil, 1, atOne(), nil, bundles(byInput), "no-evidence skipped-or-never-for-subject", false},
		{"an outcome that was not sent", []Evidence{piece("compliance_framework.other", "a", contract.PolicySatisfied, "in", "12:00:00")}, 1, atOne(), bundles(byTime), nil, "no-evidence not-sent", false},
		{"nobody has looked", nil, 1, atOne(), nil, nil, "no-evidence skipped-or-never-for-subject", true},
	} {
		c := captured(tc.sent...)
		c.Skipped[late] = tc.lines
		tb := table{"in 12:00:00": "late satisfied", "in 01:00:00": "late satisfied", "in2 12:00:01": "late skipped; other satisfied"}
		if tc.want == "no-evidence not-sent" {
			tb["in 12:00:00"] = "late satisfied; other satisfied"
		}
		if tc.name == "in two files" {
			tb["in2 12:00:01"] = "late skipped; late skipped; other satisfied"
		}
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: "pass", At: tc.at, Bundles: tc.looked}, with(tb.evaluate(t), tc.bundles))
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Result + " " + v.Reason; got != tc.want || (len(v.Notes) > 0) != tc.note || len(v.PolicyResult.Notes) != len(v.Notes) {
			t.Errorf("%s: got %q, %q and %q, want %q", tc.name, got, v.Notes, v.PolicyResult.Notes, tc.want)
		}
		if v.Reason == "skip-by-time" && (v.Got != "" || !strings.Contains(v.Detail, "a.rego:3: calls time.now_ns") || !strings.Contains(v.Detail, "Leave check.at out")) {
			t.Errorf("%s: got %+v", tc.name, v)
		}
	}
}

// A plugin that writes nothing at debug does not say that a policy skipped something, so with one that skips by the time nobody
// knows whether an outcome is missing at another time.
func TestAPluginThatWritesNothingAtDebug(t *testing.T) {
	byTime, byInput := &Policy{Files: 1, Skip: call("time.now_ns")}, &Policy{Files: 1}
	for _, tc := range []struct {
		name   string
		debug  bool
		at     *time.Time
		policy *Policy
		sent   bool
		want   string
	}{
		{"by the time", false, atOne(), byTime, true, "not-judged skip-by-time"},
		{"with a line at debug", true, atOne(), byTime, true, "as-expected "},
		{"without a time", false, nil, byTime, true, "as-expected "},
		{"by the input", false, atOne(), byInput, true, "as-expected "},
		{"no evidence, by the time", false, atOne(), byTime, false, "not-judged skip-by-time"},
		{"no evidence, by the input", false, atOne(), byInput, false, "no-evidence nothing-evaluated"},
		{"nobody has looked", false, atOne(), nil, false, "no-evidence nothing-evaluated"},
	} {
		c, bundles := captured(), map[string]Bundle(nil)
		if tc.policy != nil {
			bundles = map[string]Bundle{"bundle": {Packages: map[string]Policy{late: *tc.policy}}}
		}
		if tc.sent {
			c = captured(piece(late, "a", contract.PolicySatisfied, "in", "12:00:00"))
		}
		c.Debug = tc.debug
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: "pass", At: tc.at, Bundles: bundles},
			with(table{"in 12:00:00": "late satisfied", "in 01:00:00": "late satisfied"}.evaluate(t), bundles))
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Result + " " + v.Reason; got != tc.want || len(v.Notes) > 0 || v.Reason == "skip-by-time" && !strings.Contains(v.Detail, "have the plugin log at debug") {
			t.Errorf("%s: got %q (%s) with %q, want %q", tc.name, got, v.Detail, v.Notes, tc.want)
		}
	}
}

// The labels that a policy gives its evidence can be others at another time. Then the scenario's subject is other evidence.
func TestLabelsThatGoByTheTime(t *testing.T) {
	window := func(v string) map[string]string { return map[string]string{"window": v} }
	own := func(app, input, value string) Evidence {
		e := piece(late, app, contract.PolicySatisfied, input, "12:00:00")
		if value != "" {
			e.Labels["window"] = value
		}
		return e
	}
	other := piece("compliance_framework.other", "a", contract.PolicySatisfied, "in", "12:00:00")
	for _, tc := range []struct {
		name      string
		sent      []Evidence
		subject   map[string]string
		at        *time.Time
		now, then map[string]map[string]string // the labels of the policy, by input
		skipped   string                       // it skips this input at 12:00
		want      string
	}{
		{"another one then", []Evidence{own("a", "in", "closed")}, window("closed"), atOne(), map[string]map[string]string{"in": window("closed")}, map[string]map[string]string{"in": window("open")}, "", "not-judged labels-by-time"},
		{"none then", []Evidence{own("a", "in", "closed")}, window("closed"), atOne(), map[string]map[string]string{"in": window("closed")}, nil, "", "not-judged labels-by-time"},
		{"the same then", []Evidence{own("a", "in", "closed")}, window("closed"), atOne(), map[string]map[string]string{"in": window("closed")}, map[string]map[string]string{"in": window("closed")}, "", "as-expected "},
		{"without a time", []Evidence{own("a", "in", "closed")}, window("closed"), nil, map[string]map[string]string{"in": window("closed")}, nil, "", "as-expected "},
		{"one that the subject does not name", []Evidence{own("a", "in", "closed")}, map[string]string{"app": "a"}, atOne(), map[string]map[string]string{"in": window("closed")}, map[string]map[string]string{"in": window("open")}, "", "as-expected "},
		{"another input is the subject then", []Evidence{own("a", "in", "closed"), own("a", "in2", "open")}, window("closed"), atOne(), map[string]map[string]string{"in": window("closed"), "in2": window("open")},
			map[string]map[string]string{"in": window("closed"), "in2": window("closed")}, "", "not-judged labels-by-time"},
		{"the subject is one only then", []Evidence{own("a", "in", "open")}, window("closed"), atOne(), map[string]map[string]string{"in": window("open")}, map[string]map[string]string{"in": window("closed")}, "", "not-judged labels-by-time"},
		{"one of another app", []Evidence{own("a", "in", "closed"), own("b", "in2", "open")}, map[string]string{"app": "a", "window": "closed"}, atOne(), map[string]map[string]string{"in": window("closed"), "in2": window("open")},
			map[string]map[string]string{"in": window("closed"), "in2": window("closed")}, "", "as-expected "},
		{"one of another app that loses its label", []Evidence{own("a", "in", "closed"), own("b", "in2", "closed")}, map[string]string{"app": "a", "window": "closed"}, atOne(), map[string]map[string]string{"in": window("closed"), "in2": window("closed")},
			map[string]map[string]string{"in": window("closed")}, "", "as-expected "},
		{"it skips now, and is another one then", []Evidence{other}, map[string]string{"app": "a"}, atOne(), nil, map[string]map[string]string{"in": {"app": "b"}}, "in", "not-judged labels-by-time"},
		{"it skips now, and is the same then", []Evidence{other}, map[string]string{"app": "a"}, atOne(), nil, map[string]map[string]string{"in": {"app": "a"}}, "in", "as-expected "},
	} {
		c := captured(tc.sent...)
		evaluate := func(_ context.Context, req *Request) (*Response, error) {
			p := Policy{Files: 1, Labels: call("time.now_ns")}
			resp := &Response{Bundles: map[string]Bundle{"bundle": {Packages: map[string]Policy{late: p, "compliance_framework.other": {Files: 1}}}}}
			for _, e := range req.Evaluations {
				var list []Outcome
				for _, at := range e.Times {
					status, labels := contract.PolicySatisfied, tc.then[e.Input]
					if at.Hour() == 12 {
						labels = tc.now[e.Input]
						if tc.skipped == e.Input {
							status = contract.PolicySkipped
						}
					}
					list = append(list, Outcome{Packages: []Package{{Name: late, Status: status, Violations: []string{}, Labels: labels}, {Name: "compliance_framework.other", Status: contract.PolicySatisfied, Violations: []string{}}}})
				}
				resp.Evaluations = append(resp.Evaluations, list)
			}
			return resp, nil
		}
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: tc.subject, Outcome: "pass", At: tc.at}, evaluate)
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Result + " " + v.Reason; got != tc.want {
			t.Errorf("%s: got %q (%s), want %q", tc.name, got, v.Detail, tc.want)
		}
	}
}

// Whatever is wrong with a bundle that has not the policy of the check, or with another policy beside it, the scenario stands.
func TestWhatIsWrongElsewhere(t *testing.T) {
	const other = "compliance_framework.other"
	own, second := piece(late, "a", contract.PolicySatisfied, "in", "12:00:00"), piece(other, "a", contract.PolicySatisfied, "in2", "12:00:00")
	second.Bundle = "second"
	beside := piece(other, "a", contract.PolicyNotSatisfied, "in", "12:00:00", "x")
	policies := func(a, b Policy) map[string]Bundle {
		return map[string]Bundle{"bundle": {Packages: map[string]Policy{late: a, other: b}}, "second": {Packages: map[string]Policy{other: b}}}
	}
	good := Policy{Files: 1}
	for _, tc := range []struct {
		name    string
		sent    []Evidence
		at      *time.Time
		table   table
		bundles map[string]Bundle
		want    string
		notes   int
	}{
		{"another bundle fails at the time", []Evidence{own, second}, atOne(), table{"in 12:00:00": "late satisfied", "in 01:00:00": "late satisfied", "in2 12:00:00": "other satisfied", "in2 01:00:00": "eval_conflict_error!two"}, policies(good, good), "as-expected ", 0},
		{"another bundle has the real clock", []Evidence{own, second}, atOne(), table{"in 12:00:00": "late satisfied", "in 01:00:00": "late satisfied", "in2 12:00:00": "other satisfied", "in2 01:00:00": "other satisfied"},
			map[string]Bundle{"second": {Packages: map[string]Policy{other: {Files: 1, Clock: call("x509")}}}}, "as-expected ", 0},
		{"another policy has the real clock", []Evidence{own}, atOne(), table{"in 12:00:00": "late satisfied; other skipped", "in 01:00:00": "late satisfied"}, policies(good, Policy{Files: 1, Clock: call("x509")}), "as-expected ", 0},
		{"another policy has chance", []Evidence{own, beside}, atOne(), table{"in 12:00:00": "late satisfied; other satisfied", "in 01:00:00": "late satisfied"}, policies(good, Policy{Files: 1, Chance: call("rand.intn")}), "as-expected ", 1},
		{"without it the difference counts", []Evidence{own, beside}, atOne(), table{"in 12:00:00": "late satisfied; other satisfied", "in 01:00:00": "late satisfied"}, policies(good, good), "not-judged evaluation-differs", 0},
		{"the policy has chance", []Evidence{own}, nil, table{"in 12:00:00": "late satisfied"}, policies(Policy{Files: 1, Chance: call("rand.intn")}, good), "not-judged sandbox", 0},
		{"another policy is in two files", []Evidence{piece(other, "a", contract.PolicySatisfied, "in", "12:00:00"), own, piece(other, "a", contract.PolicySatisfied, "in", "12:00:01")}, nil,
			table{"in 12:00:00": "other satisfied; late satisfied; other satisfied", "in 12:00:01": "other satisfied; late satisfied; other satisfied"}, policies(good, Policy{Files: 2}), "as-expected ", 0},
		{"and one evaluation of two is lost", []Evidence{piece(other, "a", contract.PolicySatisfied, "in", "12:00:00"), own, piece(other, "a", contract.PolicySatisfied, "in", "12:00:01"),
			piece(other, "a", contract.PolicySatisfied, "in", "12:00:02"), piece(other, "a", contract.PolicySatisfied, "in", "12:00:03")}, nil,
			table{"in 12:00:00": "other satisfied; late satisfied; other satisfied", "in 12:00:01": "other satisfied; late satisfied; other satisfied", "in 12:00:02": "other satisfied; late satisfied; other satisfied", "in 12:00:03": "other satisfied; late satisfied; other satisfied"},
			policies(good, Policy{Files: 2}), "not-judged not-sent", 0},
	} {
		v, err := Judge(t.Context(), captured(tc.sent...), Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: "pass", At: tc.at}, with(tc.table.evaluate(t), tc.bundles))
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Result + " " + v.Reason; got != tc.want || len(v.Notes) != tc.notes {
			t.Errorf("%s: got %q with %q (%s), want %q", tc.name, got, v.Notes, v.Detail, tc.want)
		}
	}
}

// The zone Local is another one on another machine, so an outcome that can come from it says which one it was.
func TestTheZoneOfTheMachineIsSaid(t *testing.T) {
	for local, notes := range map[string]int{"": 0, "UTC+14:00": 1} {
		evaluate := table{"in 12:00:00": "late satisfied", "in 01:00:00": "late satisfied"}.evaluate(t)
		v, err := Judge(t.Context(), captured(piece(late, "a", contract.PolicySatisfied, "in", "12:00:00")), Want{Package: late, Outcome: "pass", At: atOne()}, func(ctx context.Context, req *Request) (*Response, error) {
			resp, err := evaluate(ctx, req)
			resp.Evaluations[0][1].Packages[0].Local = local
			return resp, err
		})
		if err != nil || v.Result != contract.AsExpected || len(v.PolicyResult.Notes) != notes || notes > 0 && !strings.Contains(v.PolicyResult.Notes[0], "Local, which was UTC+14:00 here") {
			t.Errorf("%q: got %+v, %v", local, v, err)
		}
	}
}

// A note in the report has no value of an input.
func TestNotesInTheReport(t *testing.T) {
	second := piece("compliance_framework.other", "b", contract.PolicySatisfied, "in2", "12:00:01")
	second.Bundle = "second"
	v, err := Judge(t.Context(), captured(piece(late, "a", contract.PolicySatisfied, "in", "12:00:00"), second), Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: "pass"},
		with(table{"in 12:00:00": "late satisfied", "in2 12:00:01": "eval_error!a secret"}.evaluate(t), map[string]Bundle{"second": {}}))
	if err != nil || len(v.PolicyResult.Notes) != 1 || strings.Contains(v.PolicyResult.Notes[0], "secret") || !strings.Contains(said.Show(v.Notes[0], true), "a secret") {
		t.Errorf("got %+v, %v", v, err)
	}
}

// A policy that finds something else than what the check is about has not shown that the check fails.
func TestAViolationThatThePlanDoesNotName(t *testing.T) {
	sent := piece(late, "a", contract.PolicyNotSatisfied, "in", "12:00:00", "secret_1", "x")
	second := piece(late, "a", contract.PolicyNotSatisfied, "in2", "12:00:01", "alert_late")
	for _, tc := range []struct {
		name    string
		sent    []Evidence
		at      *time.Time
		then    string // the outcome at the time
		named   []string
		outcome string
		want    string
	}{
		{"none that it names", []Evidence{sent}, nil, "", []string{"alert_late", "y"}, "fail", "other-outcome other-violation not-satisfied [an id that is not a fixed name x]"},
		{"one of them", []Evidence{sent}, nil, "", []string{"alert_late", "x"}, "fail", "as-expected  not-satisfied [an id that is not a fixed name x]"},
		{"one of another input", []Evidence{sent, second}, nil, "", []string{"alert_late"}, "fail", "as-expected  not-satisfied [alert_late an id that is not a fixed name x]"},
		{"none at the time", []Evidence{sent}, atOne(), "late not-satisfied y", []string{"x"}, "fail", "other-outcome other-violation not-satisfied [y]"},
		{"one at the time", []Evidence{sent}, atOne(), "late not-satisfied y", []string{"y"}, "fail", "as-expected  not-satisfied [y]"},
		{"a violation without an id", []Evidence{sent}, atOne(), "late not-satisfied", []string{"y"}, "fail", "other-outcome other-violation not-satisfied []"},
		{"it passes", []Evidence{sent}, atOne(), "late satisfied", []string{"y"}, "pass", "as-expected  satisfied []"},
		{"it does not", []Evidence{sent}, nil, "", []string{"y"}, "pass", "other-outcome  not-satisfied [an id that is not a fixed name x]"},
		{"nobody asks", []Evidence{sent}, nil, "", nil, "fail", "as-expected  not-satisfied [an id that is not a fixed name x]"},
	} {
		tb := table{"in 12:00:00": "late not-satisfied secret_1 x", "in2 12:00:01": "late not-satisfied alert_late", "in 01:00:00": tc.then}
		names := map[string]bool{"x": true, "y": true, "alert_late": true}
		v, err := Judge(t.Context(), captured(tc.sent...), Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: tc.outcome, At: tc.at, Names: names, Violations: tc.named}, tb.evaluate(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(v.Result, " ", v.Reason, " ", v.Got, " ", v.Violations); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
		if (v.Reason != "") != strings.Contains(v.Detail, strings.Join(tc.named, ", ")) && tc.named != nil {
			t.Errorf("%s: it says %q", tc.name, v.Detail)
		}
	}
}

func TestSubjectsAreFew(t *testing.T) {
	c := &Capture{}
	for i := range 9 {
		c.Evidence = append(c.Evidence, piece(late, fmt.Sprint(i/2+3*(i%2)), "", "", "12:00:00"))
	}
	got := c.subjects(Want{Package: late, Subject: map[string]string{"app": "x", "zone": "y"}})
	if n := strings.Count(got, "app="); n != 5 || !strings.HasSuffix(got, " more") || !strings.Contains(got, "app=0 no label zone") {
		t.Errorf("got %q", got)
	}
}

// A scenario can expect that the policy skipped the subject, or that nothing was sent of it. They are not the same, and when nobody
// knows which of them it was, nothing is judged.
func TestARunThatHasToGiveNoEvidence(t *testing.T) {
	const pass, fail = contract.PolicySatisfied, contract.PolicyNotSatisfied
	const skips, leaves = "other satisfied; late skipped", "other satisfied; late not-satisfied x"
	other := func(subject, input, end string) Evidence {
		return piece("compliance_framework.other", subject, pass, input, end)
	}
	unread := other("a", "in", "12:00:00") // without the input, as from an older plugin
	unread.Bundle, unread.Input = "", ""
	for _, tc := range []struct {
		name  string
		sent  []Evidence
		lines int  // of the log, about what the policy skipped
		quiet bool // the plugin writes nothing at debug
		at    *time.Time
		table table
		want  [2]string // for skip, and for not-sent
		notes int       // for not-sent
	}{
		{name: "it skipped the subject", sent: []Evidence{other("a", "in", "12:00:00")}, lines: 1, table: table{"in 12:00:00": skips},
			want: [2]string{"as-expected skipped", "no-evidence skipped"}},
		{name: "it did, and the log tells nothing", sent: []Evidence{other("a", "in", "12:00:00")}, quiet: true, table: table{"in 12:00:00": skips},
			want: [2]string{"as-expected skipped", "no-evidence skipped"}},
		{name: "the plugin left it out", sent: []Evidence{other("a", "in", "12:00:00")}, table: table{"in 12:00:00": leaves},
			want: [2]string{"no-evidence not-sent", "as-expected not-sent"}},
		{name: "it did, and the log tells nothing of that either", sent: []Evidence{other("a", "in", "12:00:00")}, quiet: true, table: table{"in 12:00:00": leaves},
			want: [2]string{"no-evidence not-sent", "as-expected not-sent"}},
		{name: "the policy has no title", sent: []Evidence{other("a", "in", "12:00:00")}, table: table{"in 12:00:00": "other satisfied; late? satisfied"},
			want: [2]string{"no-evidence not-sent", "no-evidence not-sent"}},
		{name: "it is there under another subject", sent: []Evidence{other("a", "in", "12:00:00"), piece(late, "b", fail, "in", "12:00:00", "x")}, table: table{"in 12:00:00": leaves},
			want: [2]string{"no-evidence not-sent", "not-judged other-labels"}},
		{name: "another subject with this input has its own", sent: []Evidence{other("a", "in", "12:00:00"), other("b", "in", "12:00:01"), piece(late, "b", fail, "in", "12:00:01", "x")},
			table: table{"in 12:00:00": leaves, "in 12:00:01": leaves}, want: [2]string{"no-evidence not-sent", "as-expected not-sent"}},
		{name: "it was sent", sent: []Evidence{piece(late, "a", fail, "in", "12:00:00", "x")}, table: table{"in 12:00:00": "late not-satisfied x"},
			want: [2]string{"other-outcome ", "other-outcome "}},
		{name: "it was sent for one input of two", sent: []Evidence{piece(late, "a", fail, "in", "12:00:00", "x"), other("a", "in2", "12:00:01")}, table: table{"in 12:00:00": "late not-satisfied x", "in2 12:00:01": leaves},
			want: [2]string{"not-judged not-sent", "other-outcome "}},
		{name: "it was sent with two outcomes", sent: []Evidence{piece(late, "a", fail, "in", "12:00:00", "x"), piece(late, "a", pass, "in2", "12:00:01")}, table: table{"in 12:00:00": "late not-satisfied x", "in2 12:00:01": "late satisfied"},
			want: [2]string{"not-judged several-outcomes", "other-outcome "}},
		{name: "never for the subject", sent: []Evidence{piece(late, "b", pass, "in", "12:00:00")}, table: table{"in 12:00:00": "late satisfied"},
			want: [2]string{"no-evidence never-for-subject", "as-expected never-for-subject"}, notes: 1},
		{name: "never, and other policies were", sent: []Evidence{unread}, table: table{},
			want: [2]string{"no-evidence never-for-subject", "as-expected never-for-subject"}},
		{name: "nothing at all", table: table{},
			want: [2]string{"no-evidence nothing-evaluated", "as-expected nothing-evaluated"}, notes: 1},
		{name: "nothing at all, and who knows why", quiet: true, table: table{},
			want: [2]string{"not-judged skipped-or-never-for-subject", "not-judged skipped-or-never-for-subject"}},
		{name: "never for the subject, and who knows", sent: []Evidence{piece(late, "b", pass, "in", "12:00:00")}, quiet: true, table: table{"in 12:00:00": "late satisfied"},
			want: [2]string{"not-judged skipped-or-never-for-subject", "not-judged skipped-or-never-for-subject"}},
		{name: "it skipped somebody", lines: 1, table: table{},
			want: [2]string{"not-judged skipped-or-never-for-subject", "not-judged skipped-or-never-for-subject"}},
		{name: "it skipped another subject", sent: []Evidence{other("b", "in", "12:00:00")}, lines: 1, table: table{"in 12:00:00": skips},
			want: [2]string{"no-evidence never-for-subject", "as-expected never-for-subject"}, notes: 1},
		{name: "it skipped another subject, and one more", sent: []Evidence{other("b", "in", "12:00:00")}, lines: 2, table: table{"in 12:00:00": skips},
			want: [2]string{"not-judged skipped-or-never-for-subject", "not-judged skipped-or-never-for-subject"}},

		{name: "it skips at the time", sent: []Evidence{piece(late, "a", pass, "in", "12:00:00")}, at: atOne(), table: table{"in 12:00:00": "late satisfied", "in 01:00:00": "late skipped"},
			want: [2]string{"as-expected skipped"}},
		{name: "it skips now, and not at the time", sent: []Evidence{other("a", "in", "12:00:00")}, at: atOne(), table: table{"in 12:00:00": skips, "in 01:00:00": "late satisfied"},
			want: [2]string{"other-outcome "}},
	} {
		for i, outcome := range []string{contract.OutcomeSkip, contract.OutcomeNotSent} {
			if tc.want[i] == "" { // check.at does not go with it
				continue
			}
			c := captured(tc.sent...)
			c.Skipped[late], c.Debug = tc.lines, !tc.quiet
			v, err := Judge(t.Context(), c, Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: outcome, At: tc.at, Names: map[string]bool{"x": true}}, tc.table.evaluate(t))
			if err != nil {
				t.Fatal(err)
			}
			if got := v.Result + " " + v.Reason; got != tc.want[i] || v.Expected != expected[outcome] {
				t.Errorf("%s: %s gives %q, want %q (%s)", tc.name, outcome, got, tc.want[i], v.Detail)
			}
			if (v.Result == contract.AsExpected) != (v.Shown == v.Expected) {
				t.Errorf("%s: %s with %s says %q", tc.name, outcome, v.Result, v.Shown)
			}
			if outcome == contract.OutcomeNotSent && len(v.Notes) != tc.notes {
				t.Errorf("%s: the notes are %q", tc.name, v.Notes)
			}
			if v.Got == contract.PolicyNotSent {
				t.Errorf("%s: a policy never gives %s", tc.name, v.Got)
			}
		}
	}
}

// A policy without evidence for a wrong reason is no policy that was left out.
func TestAPolicyThatIsNotThereIsNotLeftOut(t *testing.T) {
	for _, packages := range [][]string{{"compliance_framework.lately"}, {"late"}} {
		v, err := Judge(t.Context(), captured(), Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: contract.OutcomeNotSent, Packages: packages}, table{}.evaluate(t))
		if err != nil || v.Result != contract.NoEvidence {
			t.Errorf("%q: got %+v, %v", packages, v, err)
		}
	}
}

// An expected skip is judged at another time only where it is known. See TestSkippedInputsThatNobodyKnows.
func TestAnExpectedSkipThatGoesByTheTime(t *testing.T) {
	sent := piece("compliance_framework.other", "a", contract.PolicySatisfied, "in", "12:00:00")
	tb := table{"in 12:00:00": "other satisfied; late skipped", "in 01:00:00": "late skipped"}
	bundles := map[string]Bundle{"bundle": {Packages: map[string]Policy{late: {Files: 1, Skip: call("time.now_ns")}}}}
	for lines, want := range map[int]string{1: "as-expected skipped", 2: "not-judged skip-by-time"} {
		c := captured(sent)
		c.Skipped[late] = lines
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: map[string]string{"app": "a"}, Outcome: contract.OutcomeSkip, At: atOne()}, with(tb.evaluate(t), bundles))
		if err != nil || v.Result+" "+v.Reason != want {
			t.Errorf("with %d lines it gives %+v, %v", lines, v, err)
		}
	}
}

// With another failure than the file has, a policy may do anything but pass.
func TestAnyButPass(t *testing.T) {
	const skipped, not, sat = contract.PolicySkipped, contract.PolicyNotSatisfied, contract.PolicySatisfied
	for _, tc := range []struct {
		r           contract.PolicyResult
		unmade      bool
		want, shown string
	}{
		{contract.PolicyResult{Result: contract.AsExpected, Got: skipped}, false, contract.AsExpected, ""},
		{contract.PolicyResult{Result: contract.OtherOutcome, Got: not, Sent: not}, false, contract.AsExpected, ""},
		{contract.PolicyResult{Result: contract.OtherOutcome, Got: not, Reason: "other-violation"}, false, contract.AsExpected, ""},
		{contract.PolicyResult{Result: contract.NoEvidence, Got: skipped, Reason: "skipped"}, false, contract.AsExpected, skipped},
		{contract.PolicyResult{Result: contract.NoEvidence, Reason: "nothing-evaluated"}, false, contract.AsExpected, contract.PolicyNotSent},
		{contract.PolicyResult{Result: contract.NotJudged, Reason: "skipped-or-never-for-subject"}, false, contract.AsExpected, contract.PolicyNotSent},
		{contract.PolicyResult{Result: contract.OtherOutcome, Got: sat, Sent: sat}, false, contract.OtherOutcome, ""},
		{contract.PolicyResult{Result: contract.OtherOutcome, Reason: "skipped"}, false, contract.OtherOutcome, ""}, // sent with several outcomes
		{contract.PolicyResult{Result: contract.NotJudged, Reason: "evaluation-differs"}, false, contract.NotJudged, ""},
		{contract.PolicyResult{Result: contract.NoEvidence, Reason: "not-sent"}, true, contract.NoEvidence, ""},
	} {
		v := &Verdict{PolicyResult: tc.r, unmade: tc.unmade}
		v.AnyButPass()
		if v.Result != tc.want || v.Shown != tc.shown || v.Result == contract.AsExpected && v.Got == not && v.Reason != "" {
			t.Errorf("%+v gives %+v, want %s", tc.r, v, tc.want)
		}
	}
}

func TestAnAgentThatEndedWell(t *testing.T) {
	for result, want := range map[string]string{contract.AsExpected: EndedWell, contract.NotJudged: EndedWell, contract.OtherOutcome: "", contract.NoEvidence: ""} {
		v := &Verdict{PolicyResult: contract.PolicyResult{Result: result}}
		v.EndedWell()
		if v.Result == contract.AsExpected || v.Result == contract.NotJudged || v.Reason != want || (len(v.Notes) == 1) != (want == "") {
			t.Errorf("%s gives %+v", result, v)
		}
	}
}

func TestWhatCameBeforeTheAgentFailed(t *testing.T) {
	own, other := piece(late, "a", contract.PolicyNotSatisfied, "in", "12:00:00", "x", "secret_1"), piece(late, "b", contract.PolicySatisfied, "in", "12:00:00")
	want := Want{Package: late, Subject: map[string]string{"app": "a"}, Names: map[string]bool{"x": true}}
	for text, sent := range map[string][]Evidence{
		"It had sent no evidence": nil,
		"It had sent 1 piece of evidence, and none of them was of this policy for this subject":                                                  {other},
		"It had sent 2 pieces of evidence, and by them the subject was not-satisfied (x, an id that is not a fixed name: [value])":               {own, other},
		"It had sent 3 pieces of evidence, and by them the subject was satisfied and not-satisfied (x, an id that is not a fixed name: [value])": {piece(late, "a", contract.PolicySatisfied, "in2", "12:00:00"), own, own},
	} {
		if got := said.Show(captured(sent...).Before(want), false); got != text {
			t.Errorf("got %q, want %q", got, text)
		}
	}
}

// Evidence of a repository has the label of its organization too, and says nothing of that: not its outcome, and not its skip.
func TestEvidenceOfANarrowerSubject(t *testing.T) {
	const pass = contract.PolicySatisfied
	types := [][]string{{"app"}, {"app", "part"}, {"other"}}
	part := func(policy, input string) Evidence {
		e := piece(policy, "a", pass, input, "12:00:00")
		e.Labels["part"] = "p"
		return e
	}
	own, further := piece(late, "a", contract.PolicyNotSatisfied, "own", "12:00:00", "x"), part("compliance_framework.other", "in")
	tb := table{"in 12:00:00": "other satisfied; late skipped", "own 12:00:00": "late not-satisfied x", "in2 12:00:00": "late satisfied"}
	for _, tc := range []struct {
		outcome string
		sent    []Evidence
		subject map[string]string
		want    string
	}{
		{"skip", []Evidence{further}, map[string]string{"app": "a"}, "no-evidence never-for-subject"},
		{"not-sent", []Evidence{further}, map[string]string{"app": "a"}, "as-expected never-for-subject"},
		{"skip", []Evidence{further}, map[string]string{"app": "a", "part": "p"}, "as-expected skipped"}, // the scenario means it
		{"pass", []Evidence{part(late, "in2")}, map[string]string{"app": "a"}, "no-evidence never-for-subject"},
		{"fail", []Evidence{part(late, "in2"), own}, map[string]string{"app": "a"}, "as-expected "},
	} {
		c := captured(tc.sent...)
		if tc.sent[0].Input == "in" {
			c.Skipped[late] = 1
		}
		v, err := Judge(t.Context(), c, Want{Package: late, Subject: tc.subject, Types: types, Wider: contract.WiderLabels([]string{"app"}, types), Outcome: tc.outcome, Names: map[string]bool{"x": true}}, tb.evaluate(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Result + " " + v.Reason; got != tc.want {
			t.Errorf("%s of %v gives %q, want %q (%s)", tc.outcome, tc.subject, got, tc.want, v.Detail)
		}
	}
}

// A plugin that loses the name of a repository still has that of its organization, and a plan can have both types.
func TestEvidenceOfAPartWithoutItsName(t *testing.T) {
	const nobody, right = "not-judged other-labels", "as-expected never-for-subject"
	of := func(input string, labels ...string) Evidence { // of app a, with more labels
		e := piece(late, "a", contract.PolicySatisfied, input, "12:00:00")
		for i := 0; i < len(labels); i += 2 {
			e.Labels[labels[i]] = labels[i+1]
		}
		return e
	}
	for name, tc := range map[string]struct {
		sent []Evidence
		want string
	}{
		"empty":                               {[]Evidence{of("in", "part", "")}, nobody},
		"empty, beside one of the app":        {[]Evidence{of("in"), of("in2", "part", "")}, nobody},
		"empty, of another app":               {[]Evidence{of("in", "app", "b", "part", "")}, right},
		"empty, and no app either":            {[]Evidence{of("in", "app", "", "part", "")}, nobody},
		"missing, and nothing tells":          {[]Evidence{of("in"), of("in2")}, nobody}, // one app gives one input
		"missing, of another app":             {[]Evidence{of("in", "app", "b"), of("in2", "app", "b")}, right},
		"of the app":                          {[]Evidence{of("in")}, right},
		"of the app, sent twice":              {[]Evidence{of("in"), of("in")}, right},
		"of the app, of two by another label": {[]Evidence{of("in"), of("in2", "more", "y")}, right},
		"of another part":                     {[]Evidence{of("in", "part", "q")}, right},
	} {
		tb := table{"in 12:00:00": "late satisfied", "in2 12:00:00": "late satisfied"}
		v, err := Judge(t.Context(), captured(tc.sent...), Want{Package: late, Subject: map[string]string{"app": "a", "part": "p"}, Types: [][]string{{"app"}, {"app", "part"}}, Identity: []string{"app", "part"}, Outcome: "not-sent"}, tb.evaluate(t))
		if err != nil || v.Result+" "+v.Reason != tc.want {
			t.Errorf("%s: got %+v, %v, want %s", name, v, err, tc.want)
		}
		if noted := slices.ContainsFunc(v.Notes, func(n string) bool { return strings.Contains(n, "without the label part") }); noted != strings.HasPrefix(name, "of the app") {
			t.Errorf("%s: the notes are %q", name, v.Notes)
		}
	}
}

// Evidence of nobody can be that of the subject which had to have none.
func TestEvidenceOfNobodyIsNotNothing(t *testing.T) {
	for name, want := range map[string]string{"": "not-judged other-labels", "b": "as-expected never-for-subject"} {
		sent := piece(late, name, contract.PolicySatisfied, "in", "12:00:00")
		v, err := Judge(t.Context(), captured(sent), Want{Package: late, Subject: map[string]string{"app": "a"}, Types: [][]string{{"app"}}, Outcome: "not-sent"}, table{"in 12:00:00": "late satisfied"}.evaluate(t))
		if err != nil || v.Result+" "+v.Reason != want {
			t.Errorf("%q gives %+v, %v", name, v, err)
		}
	}
}

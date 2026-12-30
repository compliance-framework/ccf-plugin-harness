package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

// The props with what a policy was evaluated with, and with the violations that it gave.
const (
	bundleProp    = "_policy_bundle_digest"
	inputProp     = "_policy_input_digest"
	dataProp      = "_policy_data_digest"
	violationProp = "_violation_id"
)

// asSent gives a record as package policy has it.
func (e evidence) asSent() policy.Evidence {
	out := policy.Evidence{Labels: map[string]string{}, State: e.Status.State, End: e.End, Violations: []string{}}
	for _, l := range e.Labels {
		out.Labels[l.Name] = l.Value
	}
	for _, p := range e.Props {
		switch p.Name {
		case bundleProp:
			out.Bundle = p.Value
		case inputProp:
			out.Input = p.Value
		case dataProp:
			out.Data = p.Value
		case violationProp:
			out.Violations = append(out.Violations, p.Value)
		}
	}
	slices.Sort(out.Violations)
	return out
}

// outcome is what an evidence says of its check: the one place where that is decided. For a scenario with check.at it is
// that of the policy at this time, with what the API has stored of its evaluation. All that the policies sent in the turn is
// evaluated again at its own time first, and when that differs from what was sent, nobody can judge. Nor can
// anybody when the log tells of something that the policy skipped, and that it need not skip at the other time.
func (r *run) outcome(ctx context.Context, t *turn, s *scenario, e evidence) (state string, violations []string, err error) {
	at := s.doc.Check.At
	if at == nil {
		return e.Status.State, e.asSent().Violations, nil
	}
	c := &policy.Capture{Artifacts: map[string][]byte{}, Skipped: t.skipped, Debug: t.debug}
	for _, one := range append([]evidence{e}, t.streams...) {
		if one.label(policyLabel) == "" || one.UUID == e.UUID && len(c.Evidence) > 0 {
			continue
		}
		sent := one.asSent()
		c.Evidence = append(c.Evidence, sent)
		for _, digest := range []string{sent.Bundle, sent.Input, sent.Data} {
			if digest == "" || c.Artifacts[digest] != nil {
				continue
			}
			data, err := r.artifact(ctx, digest)
			if err != nil {
				return "", nil, err
			}
			if data != nil {
				c.Artifacts[digest] = data
			}
		}
	}
	want := policy.Want{Package: s.check.PolicyPackage(), Subject: s.doc.Check.Subject, Outcome: s.outcome, At: at, Names: s.named(), Wider: s.wider}
	if !want.IsFor(e.asSent()) { // the API took it for the subject, whatever its labels are
		want.Wider = nil
	}
	v, err := policy.Judge(ctx, c, want, r.judge)
	if err != nil {
		return "", nil, err
	}
	switch v.Result {
	case contract.NotJudged:
		return "", nil, fmt.Errorf("check.at: %s: %s", v.Reason, said.Show(v.Detail, false))
	case contract.NoEvidence:
		return v.Reason + " at " + at.String(), nil, nil
	}
	return v.Got, v.Violations, nil
}

// named are the violations that the plan has for the check. Another one can have a value in its id, and no report shows it.
func (s *scenario) named() map[string]bool {
	out := map[string]bool{}
	for _, id := range s.check.ViolationIDs() {
		out[id] = true
	}
	return out
}

// artifact reads one from the API, and once in a run. It is nil when the API does not have it, which leaves the evidence without its inputs.
func (r *run) artifact(ctx context.Context, digest string) ([]byte, error) {
	if data, ok := r.artifacts[digest]; ok {
		return data, nil
	}
	data, err := r.api.artifact(ctx, digest)
	if e, ok := errors.AsType[*statusError](err); err != nil && (!ok || e.status != http.StatusNotFound) {
		return nil, err
	}
	r.artifacts[digest] = data
	return data, nil
}

func (a *api) artifact(ctx context.Context, digest string) ([]byte, error) {
	var out []byte
	return out, a.call(ctx, http.MethodGet, "/artifacts/"+url.PathEscape(digest), nil, nil, &out)
}

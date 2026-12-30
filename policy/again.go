package policy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// key is what an evaluation depended on, beside the time: the digests of the bundle, the input and the policy data.
type key struct{ bundle, input, data string }

// group is the evidence of one evaluation.
type group struct {
	key      key
	end      time.Time // of the piece that was made first, right after the evaluation
	evidence []Evidence
}

// moment is an evaluation at one time.
type moment struct {
	key key
	at  int64
}

// evaluations are those of a run, done again.
type evaluations struct {
	groups   []group
	mine     []group      // by the evidence for the scenario's subject alone, whatever policy it is of
	about    map[key]bool // what those depended on
	outcomes map[moment]Outcome
	bundles  map[string]Bundle
}

// evaluateAgain has every evaluation of the run done at its own time, and those for the scenario's subject at the scenario's
// time too.
func (c *Capture) evaluateAgain(ctx context.Context, want Want, evaluate Evaluate) (*evaluations, error) {
	// How much evidence one evaluation gives is known when the bundles have been read. With a package in two files it is more than
	// was thought, and the evidence is put together again. When the labels go by the time, those of all evidence are of interest.
	again, err := c.evaluateOnce(ctx, want, evaluate, nil)
	if err != nil || !again.split() && !again.relabels(want) {
		return again, err
	}
	return c.evaluateOnce(ctx, want, evaluate, again.bundles)
}

// split says whether a package of a bundle is in more than one file.
func (e *evaluations) split() bool {
	for _, b := range e.bundles {
		for _, p := range b.Packages {
			if p.Files > 1 {
				return true
			}
		}
	}
	return false
}

// relabels says whether evidence can have other labels at the time of the scenario than when it was sent.
func (e *evaluations) relabels(want Want) bool {
	for _, b := range e.bundles {
		if want.At != nil && b.Packages[want.Package].Labels != nil {
			return true
		}
	}
	return false
}

func (c *Capture) evaluateOnce(ctx context.Context, want Want, evaluate Evaluate, known map[string]Bundle) (*evaluations, error) {
	var mine []Evidence
	for _, e := range c.Evidence {
		if want.IsFor(e) {
			mine = append(mine, e)
		}
	}
	out := &evaluations{groups: c.groups(c.Evidence, known), mine: c.groups(mine, known), about: map[key]bool{}, outcomes: map[moment]Outcome{}}
	for _, g := range out.mine {
		out.about[g.key] = true
	}
	times := map[key][]time.Time{}
	var order []key
	add := func(k key, at time.Time) {
		if times[k] == nil {
			order = append(order, k)
		}
		if !slices.ContainsFunc(times[k], at.Equal) {
			times[k] = append(times[k], at)
		}
	}
	for _, g := range out.groups {
		add(g.key, g.end)
		if want.At != nil && known[g.key.bundle].Packages[want.Package].Labels != nil {
			add(g.key, *want.At)
		}
	}
	for _, g := range out.mine {
		add(g.key, g.end)
		if want.At != nil {
			add(g.key, *want.At)
		}
	}
	if len(order) == 0 {
		return out, nil
	}
	req := &Request{Protocol: Protocol, Bundles: map[string][]byte{}, Documents: map[string]json.RawMessage{}}
	for _, k := range order {
		req.Bundles[k.bundle], req.Documents[k.input] = c.Artifacts[k.bundle], c.Artifacts[k.input]
		if k.data != "" {
			req.Documents[k.data] = c.Artifacts[k.data]
		}
		req.Evaluations = append(req.Evaluations, Evaluation{Bundle: k.bundle, Input: k.input, Data: k.data, Times: times[k]})
	}
	resp, err := evaluate(ctx, req)
	if err != nil {
		return nil, err
	}
	incomplete := errors.New(Program + " did not answer every question")
	if len(resp.Evaluations) != len(order) {
		return nil, incomplete
	}
	out.bundles = resp.Bundles
	for i, k := range order {
		if len(resp.Evaluations[i]) != len(times[k]) {
			return nil, incomplete
		}
		for j, at := range times[k] {
			out.outcomes[moment{k, at.UnixNano()}] = resp.Evaluations[i][j]
		}
	}
	return out, nil
}

func (e *evaluations) outcome(k key, at time.Time) Outcome {
	return e.outcomes[moment{k, at.UnixNano()}]
}

// concerns tells whether a problem with an evaluation leaves open what the scenario asks: it gave evidence of the package,
// or it was for the subject and has the package, or nobody knows what is in the bundle.
func (e *evaluations) concerns(g group, name string) bool {
	b := e.bundles[g.key.bundle]
	_, has := b.Packages[name]
	return slices.ContainsFunc(g.evidence, func(one Evidence) bool { return one.Package() == name }) || e.about[g.key] && (b.Problem != nil || has)
}

func (o Outcome) find(name string) *Package {
	for i := range o.Packages {
		if o.Packages[i].Name == name {
			return &o.Packages[i]
		}
	}
	return nil
}

// keyOf gives what a piece of evidence was evaluated with, when all of it came.
func (c *Capture) keyOf(e Evidence) (key, bool) {
	there := func(digest string) bool { _, ok := c.Artifacts[digest]; return ok }
	return key{e.Bundle, e.Input, e.Data}, there(e.Bundle) && there(e.Input) && (e.Data == "" || there(e.Data))
}

// groups puts the evidence of one evaluation together. Two subjects can have the same input. A policy gives a piece for each
// file that its package is in, so one more begins another evaluation.
func (c *Capture) groups(list []Evidence, known map[string]Bundle) []group {
	var out []group
	last := map[key]int{}
	for _, e := range list {
		k, ok := c.keyOf(e)
		if !ok {
			continue
		}
		name, there := e.Package(), 0
		i, open := last[k]
		if open {
			for _, o := range out[i].evidence {
				if o.Package() == name {
					there++
				}
			}
		}
		if !open || there >= max(known[k.bundle].Packages[name].Files, 1) {
			i = len(out)
			last[k], out = i, append(out, group{key: k, end: e.End})
		}
		out[i].evidence = append(out[i].evidence, e)
		if e.End.Before(out[i].end) {
			out[i].end = e.End
		}
	}
	return out
}

// lost gives the outcome of a policy in an evaluation that sent nothing of it, although it had something to send; or nil.
func (e *evaluations) lost(g group, name string) *Package {
	p := e.outcome(g.key, g.end).find(name)
	if p == nil || p.Status == contract.PolicySkipped || slices.ContainsFunc(g.evidence, func(one Evidence) bool { return one.Package() == name }) {
		return nil
	}
	return p
}

// elsewhere tells whether the evidence of a policy that a group lacks is there under labels of another subject. Two subjects can
// have one input, and a policy can give its evidence labels of its own: when as much came of the policy as there were evaluations
// of that input, all of it is there.
func (e *evaluations) elsewhere(g group, name string) bool {
	return !slices.ContainsFunc(e.groups, func(o group) bool { return o.key == g.key && e.lost(o, name) != nil })
}

// skipped counts what the agent's log has to say of the evaluations of which it is known that the policy skipped their input: a
// line for each file of its package.
func (e *evaluations) skipped(name string) int {
	n := 0
	for _, g := range e.groups {
		for _, p := range e.outcome(g.key, g.end).Packages {
			if p.Name == name && p.Status == contract.PolicySkipped {
				n++
			}
		}
	}
	return n
}

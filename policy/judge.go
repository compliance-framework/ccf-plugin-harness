package policy

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// Namespace is where a package has to be for an agent to evaluate it.
const Namespace = "compliance_framework"

// Want is what a scenario says under check.
type Want struct {
	Package string            // of the check's policy, as the plan has it
	Subject map[string]string // labels that the evidence has to have; it can have more, but for those of Wider
	Types   [][]string        // the identity labels of each subject type of the plan; nil when nobody looked
	Wider   [][]string        // those of the types that have all of this subject's and more: evidence with all of one is not for it
	// Identity are the identity labels of the check's own subject type; nil when nobody looked.
	Identity []string
	Outcome  string     // pass, fail, skip or not-sent
	At       *time.Time // nil: what was sent counts

	Packages []string          // in the bundles that the agent was given; nil when nobody looked
	Bundles  map[string]Bundle // those bundles, as harness-policy reads them; nil when nobody looked

	// Names are the ids of violations that are names, by the plan or by the source of the policies. Another one can have a value
	// of the input in it, and is shown as one.
	Names map[string]bool

	// Violations are the ids of the check's own. With the outcome fail one of them has to be there: another one says nothing of the
	// check. Nil: any violation will do.
	Violations []string

	// ByHand says that a person wrote Types down, so that one can be missing. Labels are those that the file has for the check's
	// subject type and that tell no subject from another.
	ByHand bool
	Labels []string
}

// IsFor tells whether evidence is for the subject, of whatever policy it is. The labels of the subject alone do not say it:
// evidence of a repository has the label of its organization too.
func (w Want) IsFor(e Evidence) bool {
	return e.has(w.Subject) && !slices.ContainsFunc(w.Wider, func(names []string) bool {
		further := func(name string) bool { _, given := w.Subject[name]; return !given }
		return slices.ContainsFunc(names, further) && contract.HasLabels(e.label, names) // a scenario that names all of them means it
	})
}

// isForNobody tells whether evidence lacks an identity label of every subject type, or has it empty.
func (w Want) isForNobody(e Evidence) bool {
	return len(w.Types) > 0 && !slices.ContainsFunc(w.Types, func(names []string) bool { return contract.HasLabels(e.label, names) })
}

// lost says what became of the name of a subject of the check's own type in evidence that has only a part of it: that of a
// repository still has the label of its organization, and then looks like evidence of that. gone is about evidence that lost its
// name for sure, or that nobody can tell from such. Otherwise short has the labels that are missing, and it is that of another
// type as far as anybody can see. Both are empty for evidence that names another subject.
func (c *Capture) lost(want Want, e Evidence) (gone bool, short []string) {
	for _, name := range want.Identity {
		value, there := e.Labels[name]
		if given := want.Subject[name]; value != "" && given != "" && value != given {
			return false, nil
		}
		gone = gone || there && value == ""
		if value == "" {
			short = append(short, name)
		}
	}
	if gone || len(short) == 0 {
		return gone, nil
	}
	// One subject gives one input. With two under the same labels, one of them is of something that has no name here.
	inputs := map[string]bool{}
	for i, other := range c.Evidence {
		switch {
		case !maps.Equal(e.own(), other.own()):
		case other.Input != "":
			inputs[other.Input] = true
		case other.Package() == e.Package():
			inputs[fmt.Sprint(i)] = true
		}
	}
	if len(inputs) > 1 {
		return true, nil
	}
	return false, short
}

// own are the labels without those of the agent, which are others for each policy.
func (e Evidence) own() map[string]string {
	out := maps.Clone(e.Labels)
	maps.DeleteFunc(out, func(name, _ string) bool { return strings.HasPrefix(name, "_") })
	return out
}

func (e Evidence) label(name string) string { return e.Labels[name] }

// ids gives ids for a report, and for the terminal, where values are marked for said.Show.
func (w Want) ids(list []string) (report []string, shown string) {
	report, all := []string{}, make([]string, len(list))
	for i, id := range list {
		all[i] = id
		if !w.Names[id] {
			id = contract.UnnamedViolation
			all[i] = id + ": " + said.Value(list[i])
		}
		report = append(report, id)
	}
	slices.Sort(report)
	return slices.Compact(report), strings.Join(all, ", ")
}

func (w Want) outcome(state string, violations []string) string {
	if len(violations) == 0 {
		return state
	}
	_, shown := w.ids(violations)
	return state + " (" + shown + ")"
}

// Verdict is the result for one scenario. Scenario, Check, Gate and Reports are left to the caller.
type Verdict struct {
	contract.PolicyResult
	Shown  string   // the outcome with its violations, for the terminal, likewise
	Detail string   // why, for the terminal. It can hold values, which are marked for said.Show
	Notes  []string // what else came up, likewise

	unmade bool // the policy has an outcome, and the agent can make no evidence of it: that is a mistake of the policy
}

// Note adds something that is good to know, also to the report.
func (v *Verdict) Note(text string) {
	v.Notes, v.PolicyResult.Notes = append(v.Notes, text), append(v.PolicyResult.Notes, said.Show(text, false))
}

// Judge compares what a run gave with what the scenario wants. An error is about the evaluator's program; that a scenario
// cannot be judged is in the verdict.
func Judge(ctx context.Context, c *Capture, want Want, evaluate Evaluate) (*Verdict, error) {
	v, err := judge(ctx, c, want, evaluate)
	if err != nil {
		return nil, err
	}
	v.PolicyResult.Notes = []string{}
	for _, note := range v.Notes {
		v.PolicyResult.Notes = append(v.PolicyResult.Notes, said.Show(note, false))
	}
	return v, nil
}

func judge(ctx context.Context, c *Capture, want Want, evaluate Evaluate) (*Verdict, error) {
	v := &Verdict{PolicyResult: contract.PolicyResult{Package: want.Package, Subject: want.Subject, At: want.At, Violations: []string{},
		Expected: expected[want.Outcome], Gate: "not-run"}}
	candidates := c.wanted(want)
	v.Evidence = len(candidates)
	if states := distinct(candidates, func(e Evidence) string { return e.State }); len(states) == 1 {
		v.Sent = states[0]
	}
	if c.Invalid > 0 {
		v.notJudged("evaluation-failed", fmt.Sprintf("%d pieces of evidence cannot be used: they have no outcome or no time, are larger than 32 MiB, or did not come whole", c.Invalid))
		return v, nil
	}
	if c.Failed > 0 {
		v.notJudged("evaluation-failed", fmt.Sprintf("the agent's log says that a policy could not be evaluated (%d in this run), and the plugin went on, so evidence is missing", c.Failed))
		return v, nil
	}
	if why := c.otherTypes(want); why != "" {
		v.notJudged("other-subject-types", why)
		return v, nil
	}
	again, err := c.evaluateAgain(ctx, want, evaluate)
	if err != nil {
		return nil, err
	}
	if !v.compare(again, want) {
		return v, nil
	}
	inputs := len(candidates) > 0
	for _, e := range candidates {
		_, ok := c.keyOf(e)
		inputs = inputs && ok
	}
	v.Compared = inputs
	if len(candidates) > 0 && want.Outcome != contract.OutcomeNotSent && !v.complete(again, want) {
		return v, nil
	}
	if d := again.relabelled(want); d != nil {
		v.notJudged("labels-by-time", fmt.Sprintf("the policy gives its evidence other labels at the time of check.at (%s), so check.subject is not the same evidence then. Leave check.at out, or name in check.subject only labels that stay", d.text()))
		return v, nil
	}
	switch {
	case len(candidates) == 0:
		v.withoutEvidence(c, want, again)
	case want.Outcome == contract.OutcomeNotSent: // whatever it says
		v.settle(want, cmp.Or(v.Sent, "sent with several outcomes"), slices.Concat(each(candidates, func(e Evidence) []string { return e.Violations })...))
		v.Got = v.Sent
	case want.At != nil && !inputs:
		v.notJudged("no-inputs", "the evidence came without the input of the policy, so nobody can evaluate it at another time. "+noInputs)
	case want.At != nil:
		v.at(again, want)
	case v.Sent == "":
		v.notJudged("several-outcomes", severalText(len(candidates)))
	default:
		v.settle(want, v.Sent, slices.Concat(each(candidates, func(e Evidence) []string { return e.Violations })...))
		if !inputs {
			v.Notes = append(v.Notes, "the evidence came without its input, so it was not compared with an evaluation of the harness's own. "+noInputs)
		}
	}
	v.zone(again, want)
	lines := c.Skipped[want.Package] - again.skipped(want.Package)
	v.unplaced(again, want, lines, c.Debug)
	v.without(c, want, lines)
	return v, nil
}

// expected are the outcomes of a scenario in the words of a report.
var expected = map[string]string{"pass": contract.PolicySatisfied, "fail": contract.PolicyNotSatisfied,
	contract.OutcomeSkip: contract.PolicySkipped, contract.OutcomeNotSent: contract.PolicyNotSent}

// wanted gives the evidence of the check's policy for the scenario's subject.
func (c *Capture) wanted(want Want) (out []Evidence) {
	for _, e := range c.Evidence {
		if e.Package() == want.Package && want.IsFor(e) {
			out = append(out, e)
		}
	}
	return out
}

// Before says what came of a run that is not judged because the agent failed. The text can hold values, which are marked.
func (c *Capture) Before(want Want) string {
	if len(c.Evidence) == 0 {
		return "It had sent no evidence"
	}
	var states []string
	for _, e := range c.wanted(want) {
		if text := want.outcome(e.State, e.Violations); !slices.Contains(states, text) {
			states = append(states, text)
		}
	}
	of := "none of them was of this policy for this subject"
	if len(states) > 0 {
		of = "by them the subject was " + strings.Join(states, " and ")
	}
	return fmt.Sprintf("It had sent %s, and %s", pieces(len(c.Evidence)), of)
}

func pieces(n int) string {
	if n == 1 {
		return "1 piece of evidence"
	}
	return fmt.Sprintf("%d pieces of evidence", n)
}

// without holds a run without evidence against a scenario that expects one: because the policy skipped the subject, or because
// the plugin sent nothing of the policy. Only one of the two is right, so when nobody knows which it was nothing is judged.
func (v *Verdict) without(c *Capture, want Want, lines int) {
	const unknown = "skipped-or-never-for-subject"
	skip, notSent := want.Outcome == contract.OutcomeSkip, want.Outcome == contract.OutcomeNotSent
	if v.Result != contract.NoEvidence || !skip && !notSent {
		return
	}
	switch v.Reason {
	case "skipped":
		if skip {
			v.Result, v.Shown = contract.AsExpected, contract.PolicySkipped
		}
		return
	case "not-sent":
		if notSent && !v.unmade {
			v.Result = contract.AsExpected
		}
	case "never-for-subject", "nothing-evaluated", unknown:
		switch {
		case lines > 0:
			v.notJudged(unknown, fmt.Sprintf("the agent's log says that the policy skipped a subject (%d in this run), and not which one, so nobody knows whether it was this one. Give the check together with a policy that does not skip, whose evidence then has the input", lines))
			return
		case !c.Debug:
			v.notJudged(unknown, "the plugin writes nothing at the level debug, where it would say that the policy skipped a subject, so nobody knows whether it did. Have the plugin log at debug, with a line of its own there")
			return
		case v.Reason == unknown:
			v.Reason, v.Detail = "never-for-subject", "what the policy skipped was for other subjects, and nothing came for this one"
		}
		if notSent {
			v.Result = contract.AsExpected
		}
	}
	if v.Result != contract.AsExpected {
		return
	}
	// A plugin that reports of a subject that it could not read can lose its name on the way.
	nobody := 0
	var without []string
	for _, e := range c.Evidence {
		if e.Package() != want.Package {
			continue
		}
		gone, short := c.lost(want, e)
		if gone || want.isForNobody(e) {
			nobody++
		}
		if len(short) > 0 {
			without = short
		}
	}
	if nobody > 0 {
		v.notJudged("other-labels", fmt.Sprintf("the plugin sent %s of this policy in which an identity label is empty or missing, so nobody knows which subject it was for", pieces(nobody)))
		return
	}
	if len(without) > 0 {
		v.Notes = append(v.Notes, fmt.Sprintf("there is evidence of this policy without the label %s. It counts as that of another subject type, and evidence of this subject that lost its name would look the same", strings.Join(without, ", ")))
	}
	v.Shown = contract.PolicyNotSent
	if !slices.ContainsFunc(c.Evidence, want.IsFor) {
		v.Notes = append(v.Notes, "nothing came of any policy for this subject, and a wrong name in check.subject would look the same")
	}
}

// NotReached is for a scenario of which skip, not-sent or an error of the plugin is expected, when the plugin did not come to what
// the scenario has. A plugin with a bug of its own, or one that does nothing, gives the same then.
func (v *Verdict) NotReached(why string) {
	v.notJudged("scenario-not-reached", why)
}

// AnyButPass is for a scenario that is run once more with another failure. The vendor can mean something else by it, so the policy may
// skip, fail or be left out, whatever the file says. Only that it passes is wrong.
func (v *Verdict) AnyButPass() {
	switch {
	case v.unmade || v.Got == contract.PolicySatisfied || v.Got == "" && v.Sent == contract.PolicySatisfied:
		return
	case v.Result == contract.OtherOutcome && v.Got != "":
		v.Reason, v.Detail = "", ""
	case v.Result == contract.NoEvidence, v.Result == contract.NotJudged && v.Reason == "skipped-or-never-for-subject":
		v.Shown = cmp.Or(v.Got, contract.PolicyNotSent)
	default:
		return
	}
	v.Result = contract.AsExpected
}

// EndedWell is for a scenario with agent: fails whose agent ended without an error. That is another end than it says, whatever
// the evidence is: otherwise the key would stay when the plugin no longer needs it.
func (v *Verdict) EndedWell() {
	const text = "the agent ended without an error, and agent: fails under check says that it ends with one"
	if v.Result != contract.AsExpected && v.Result != contract.NotJudged {
		v.Note(text)
		return
	}
	v.Result, v.Reason, v.Detail = contract.OtherOutcome, EndedWell, text
}

// EndedWell is the reason of a scenario whose agent had to fail and did not.
const EndedWell = "agent-ended-well"

// zone says what the zone Local was when the policy can have taken it: on another machine it is another one.
func (v *Verdict) zone(again *evaluations, want Want) {
	if v.Got == "" {
		return
	}
	for _, g := range again.mine {
		at := g.end
		if want.At != nil {
			at = *want.At
		}
		if p := again.outcome(g.key, at).find(want.Package); p != nil && p.Local != "" {
			v.Notes = append(v.Notes, fmt.Sprintf("the policy can have taken the zone Local, which was %s here. On a machine with another zone its outcome can be another one", p.Local))
			return
		}
	}
}

// unplaced is about inputs that the policy skipped, and of which nothing was sent: only the agent's log tells of them. A policy
// that skips by its input alone does so at every time. With one that skips by the time as well, nobody knows what they would give
// at the time of the scenario, nor whose they are.
// A plugin that writes nothing at the level debug does not tell of them either.
func (v *Verdict) unplaced(again *evaluations, want Want, lines int, debug bool) {
	if lines <= 0 && debug || want.At == nil || v.Result == contract.NotJudged || v.Reason == "not-sent" {
		return
	}
	read := false
	for _, list := range []map[string]Bundle{again.bundles, want.Bundles} {
		for _, name := range slices.Sorted(maps.Keys(list)) {
			p, has := list[name].Packages[want.Package]
			read = read || has
			if p.Skip != nil {
				v.Got, v.Shown, v.Violations = "", "", []string{}
				why := fmt.Sprintf("the skip_reason of the policy is not the same at every time (%s), so at that of check.at it could have an outcome for an input that it skipped in this run. ", p.Skip.text())
				if lines > 0 {
					why += fmt.Sprintf("The agent's log tells of more of them than the evidence does (%d). Leave check.at out, or have in the same bundle a policy that does not skip, whose evidence then has the input", lines)
				} else {
					why += "Nobody knows whether there is one: the plugin writes nothing at the level debug, where it would say so. Leave check.at out, or have the plugin log at debug, with a line of its own there"
				}
				v.notJudged("skip-by-time", why)
				return
			}
		}
	}
	if !read && lines > 0 {
		v.Notes = append(v.Notes, fmt.Sprintf("the agent's log says that the policy skipped more than the evidence tells of (%d in this run), and nobody has looked whether it does so at the time of check.at too", lines))
	}
}

// relabelled looks for evidence of the policy that is for the scenario's subject when it was sent and not at the scenario's time, or
// the other way round, or of which nobody knows it. It gives the call by which the labels change.
func (e *evaluations) relabelled(want Want) *Denied {
	if want.At == nil {
		return nil
	}
	for _, g := range slices.Concat(e.groups, e.mine) {
		by := e.bundles[g.key.bundle].Packages[want.Package].Labels
		then := e.outcome(g.key, *want.At).find(want.Package)
		if by == nil || then == nil || then.Status == contract.PolicySkipped {
			continue
		}
		sent := false
		for _, one := range g.evidence {
			if one.Package() != want.Package {
				continue
			}
			sent = true
			if now := e.outcome(g.key, g.end).find(want.Package); now != nil && !one.stays(want.Subject, now.Labels, then.Labels) {
				return by
			}
		}
		if !sent && e.about[g.key] { // it skipped the subject, whose labels are those of other policies
			for name, value := range want.Subject {
				if other, ok := then.Labels[name]; ok && other != value {
					return by
				}
			}
		}
	}
	return nil
}

// stays tells whether evidence is for a subject, or is not, both with the labels that its policy gave it and with those that it
// gives at another time. A label that the policy leaves out then can be one of the plugin's, which nobody sees.
func (e Evidence) stays(subject, now, then map[string]string) bool {
	is, unknown := true, false
	for name, value := range subject {
		if other, ok := then[name]; ok {
			is = is && other == value
		} else if _, gone := now[name]; gone {
			unknown = true
		} else {
			is = is && e.Labels[name] == value
		}
	}
	return is == e.has(subject) && (!unknown || !is)
}

// text is where a call is, and what is the matter with it.
func (d *Denied) text() string {
	return (&Problem{Code: sandbox, Message: "calls " + d.Builtin + ", which " + d.Why, File: d.File, Row: d.Row}).text()
}

const noInputs = "A plugin sends inputs when it is built with version 0.8.0 of the agent's library or later, and an agent takes them from the same version on"

func severalText(n int) string {
	return fmt.Sprintf("%d pieces of evidence have the labels of check.subject, and they do not have one outcome. More labels in check.subject tell them apart", n)
}

func (v *Verdict) notJudged(reason, detail string) {
	v.Result, v.Reason, v.Detail = contract.NotJudged, reason, detail
}

func (v *Verdict) noEvidence(reason, detail string) {
	v.Result, v.Reason, v.Detail = contract.NoEvidence, reason, detail
}

// settle compares an outcome with the one that the scenario expects.
func (v *Verdict) settle(want Want, got string, violations []string) {
	slices.Sort(violations)
	violations = slices.Compact(violations)
	v.Got, v.Shown = got, want.outcome(got, violations)
	v.Violations, _ = want.ids(violations)
	v.Result = contract.OtherOutcome
	switch {
	case got != v.Expected:
	case got == contract.PolicyNotSatisfied && want.Violations != nil && !slices.ContainsFunc(violations, func(id string) bool { return slices.Contains(want.Violations, id) }):
		v.Reason, v.Detail = "other-violation", "none of its violations is one that the plan has for the check: "+strings.Join(want.Violations, ", ")
	default:
		v.Result = contract.AsExpected
	}
}

// complete looks for evaluations for the scenario's subject that had an outcome of its policy, of which nothing came. The
// evidence of another policy tells of them. It gives false when the scenario cannot be judged for one.
func (v *Verdict) complete(again *evaluations, want Want) bool {
	for _, g := range again.mine {
		p := again.lost(g, want.Package)
		if p == nil {
			continue
		}
		if again.elsewhere(g, want.Package) {
			v.notJudged("other-labels", otherLabels)
			return false
		}
		v.notJudged("not-sent", fmt.Sprintf("the policy gives %s for one more input of this subject, and no evidence came: %s", want.outcome(p.Status, p.Violations), leftOut(p)))
		return false
	}
	return true
}

const otherLabels = "another policy has evidence for this subject of an evaluation whose evidence of this policy has the labels of another subject, so nobody knows which subject it was for"

func leftOut(p *Package) string {
	if p.Problem != "" {
		return said.Value(p.Problem)
	}
	return "the plugin left it out, or gave it other labels"
}

// at takes the outcome at the time of the scenario from every evaluation for its subject, also those that sent nothing of the
// policy because it skipped the input. One that it skips at that time has no outcome.
func (v *Verdict) at(again *evaluations, want Want) {
	var found []Package
	skips := false
	for _, g := range again.mine {
		p, has := again.bundles[g.key.bundle].Packages[want.Package]
		if !has { // what is wrong with another bundle is no matter
			continue
		}
		if p.Clock != nil {
			v.notJudged(sandbox, "the policy cannot be evaluated at that time: "+p.Clock.text())
			return
		}
		o := again.outcome(g.key, *want.At)
		if o.Problem != nil {
			v.notJudged(o.Problem.reason(), "the policy cannot be evaluated at that time: "+o.Problem.text())
			return
		}
		switch p := o.find(want.Package); {
		case p == nil: // the evaluator's bundle has it, and its evaluation has not: below
		case p.Status == contract.PolicySkipped:
			skips = true
		case p.Problem != "":
			v.noEvidence("not-sent", "at that time the agent would make no evidence of it: "+said.Value(p.Problem))
			return
		default:
			found = append(found, *p)
		}
	}
	states := distinct(found, func(p Package) string { return p.Status })
	switch {
	case len(states) > 1:
		v.notJudged("several-outcomes", fmt.Sprintf("the policy has %d inputs of check.subject at that time, and they do not have one outcome. More labels in check.subject tell them apart", len(found)))
	case len(states) == 1:
		v.settle(want, states[0], slices.Concat(each(found, func(p Package) []string { return p.Violations })...))
	case skips:
		v.Got = contract.PolicySkipped
		v.noEvidence("skipped", "at that time the policy skips the subject")
	default: // the bundle gave it a moment ago
		v.notJudged("evaluation-failed", "the policy gave nothing at that time")
	}
}

// compare holds the evaluations at the time of the run against what was sent: all of them, and not only the scenario's. It
// gives false when the scenario cannot be judged for it.
func (v *Verdict) compare(again *evaluations, want Want) bool {
	others := map[string]bool{} // problems that have nothing to do with the scenario
	for _, g := range again.groups {
		o, policies := again.outcome(g.key, g.end), again.bundles[g.key.bundle].Packages
		if o.Problem != nil {
			if again.concerns(g, want.Package) {
				v.notJudged(o.Problem.reason(), "the plugin evaluated the policy, and the harness cannot do it again: "+o.Problem.text())
				return false
			}
			others["another bundle could not be evaluated again: "+o.Problem.text()] = true
			continue
		}
		if d := policies[want.Package].Chance; d != nil && again.concerns(g, want.Package) {
			v.notJudged(sandbox, "the plugin evaluated the policy, and the harness cannot do it again: "+d.text())
			return false
		}
		for _, e := range g.evidence {
			if d := policies[e.Package()].Chance; d != nil {
				others["another policy could not be evaluated again: "+d.text()] = true
				continue
			}
			if p := o.find(e.Package()); p == nil || p.Status != e.State || !slices.Equal(p.Violations, e.Violations) {
				own := "nothing"
				if p != nil {
					own = want.outcome(p.Status, p.Violations)
				}
				v.notJudged("evaluation-differs", fmt.Sprintf("%s: the evidence says %s, and the harness's own evaluation of the same bundle and input at the same time gives %s. "+
					"Another version of the evaluator in the plugin can do that, and so can a plugin that changes its evidence", e.Package(), want.outcome(e.State, e.Violations), own))
				return false
			}
		}
	}
	v.Notes = append(v.Notes, slices.Sorted(maps.Keys(others))...)
	return true
}

const sandbox = "sandbox" // the code of a problem, and the reason

func (p *Problem) reason() string {
	if p.Code == sandbox {
		return sandbox
	}
	return "evaluation-failed"
}

func (p *Problem) text() string {
	where := p.File
	if p.Row > 0 {
		where += fmt.Sprintf(":%d", p.Row)
	}
	if where != "" {
		where += ": "
	}
	if p.Code == sandbox { // the message is the evaluator's own
		return where + p.Message
	}
	return where + p.Code + ": " + said.Value(p.Message)
}

// withoutEvidence finds out why nothing was sent for the check and the subject.
func (v *Verdict) withoutEvidence(c *Capture, want Want, again *evaluations) {
	// The policy can have been evaluated together with others that did send something for the subject.
	skips := false
	for _, g := range again.mine {
		p := again.outcome(g.key, g.end).find(want.Package)
		if p == nil {
			continue
		}
		if p.Status != contract.PolicySkipped {
			if want.Outcome == contract.OutcomeNotSent && again.elsewhere(g, want.Package) {
				v.notJudged("other-labels", otherLabels)
				return
			}
			why := leftOut(p)
			if v.unmade = p.Problem != ""; want.Outcome == contract.OutcomeNotSent && !v.unmade {
				why = "the plugin left it out"
			}
			v.noEvidence("not-sent", fmt.Sprintf("the policy gives %s for an input of this subject, and no evidence came: %s", want.outcome(p.Status, p.Violations), why))
			return
		}
		skips = true
	}
	if skips {
		v.Compared = true // it skips, and nothing was sent
		if want.At != nil {
			v.at(again, want)
			return
		}
		v.Got = contract.PolicySkipped
		v.noEvidence("skipped", "the policy skips the subject")
		return
	}
	collected := slices.ContainsFunc(c.Evidence, want.IsFor)
	switch n := c.Skipped[want.Package]; {
	case want.Packages != nil && !slices.Contains(want.Packages, want.Package):
		if others := outside(want); len(others) > 0 {
			v.noEvidence("outside-compliance-framework", fmt.Sprintf("the bundles have the package %s, and an agent evaluates only what is below %s", strings.Join(others, ", "), Namespace))
			return
		}
		v.noEvidence("no-such-package", "no bundle of --policies has the package "+want.Package)
	case n > 0:
		v.noEvidence("skipped-or-never-for-subject", fmt.Sprintf("the agent's log says that the policy skipped a subject (%d in this run), and not which one. Its input was not sent either", n))
	case len(c.Evidence) == 0:
		v.noEvidence("nothing-evaluated", "the plugin sent no evidence of any policy, and the agent's log tells of none that was skipped. It found nothing to report on, or left the evidence out")
	case slices.ContainsFunc(c.Evidence, func(e Evidence) bool { return e.Package() == want.Package }):
		v.noEvidence("never-for-subject", "the policy was evaluated, and never for this subject. It was for "+said.Value(c.subjects(want)))
	case collected:
		v.noEvidence("never-for-subject", "other policies were evaluated for this subject, and not this one: the plugin gives its bundle other subjects, or left the evidence out")
	default:
		v.noEvidence("never-for-subject", "nothing came for this subject, and nothing from this policy")
	}
}

// outside gives the packages that are the wanted one but for the place where they are.
func outside(want Want) (out []string) {
	last := want.Package[strings.LastIndex(want.Package, ".")+1:]
	for _, p := range want.Packages {
		if p != Namespace && !strings.HasPrefix(p, Namespace+".") && (p == last || strings.HasSuffix(p, "."+last)) {
			out = append(out, p)
		}
	}
	return out
}

// subjects names a few subjects of a policy's evidence, by the labels of the scenario.
func (c *Capture) subjects(want Want) string {
	var out []string
	for _, e := range c.Evidence {
		if e.Package() != want.Package {
			continue
		}
		var labels []string
		for _, name := range slices.Sorted(maps.Keys(want.Subject)) {
			if value, ok := e.Labels[name]; ok {
				labels = append(labels, name+"="+value)
			} else {
				labels = append(labels, "no label "+name)
			}
		}
		if text := strings.Join(labels, " "); !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	const most = 5
	if more := len(out) - most; more > 0 {
		out = append(out[:most], fmt.Sprintf("%d more", more))
	}
	return strings.Join(out, ", ")
}

func (e Evidence) has(labels map[string]string) bool {
	for name, value := range labels {
		if got, ok := e.Labels[name]; !ok || got != value {
			return false
		}
	}
	return true
}

func distinct[T any](list []T, of func(T) string) []string {
	return slices.Compact(slices.Sorted(slices.Values(each(list, of))))
}

func each[T, R any](list []T, of func(T) R) []R {
	out := make([]R, len(list))
	for i, one := range list {
		out[i] = of(one)
	}
	return out
}

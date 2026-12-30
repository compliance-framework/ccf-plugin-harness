package e2e

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// The states of an evidence, as the API has them.
const (
	satisfied    = "satisfied"
	notSatisfied = "not-satisfied"
)

// findings gathers what the six assertions find.
type findings struct {
	r        *run
	out      *contract.E2EReport
	failures map[string][]contract.E2EFailure // by assertion
	passed   map[string]int
	wrong    map[string]bool // the checks that a failure names, whatever its assertion is
	judged   map[string]map[string]bool
	seen     map[string]bool            // the checks of which there is an evidence
	violated map[string]map[string]bool // by check, the ids of the violations that its evidence has for the scenario fail
}

func (f *findings) pass(assertion string) { f.passed[assertion]++ }

func (f *findings) fail(assertion string, e contract.E2EFailure) {
	if e.Facts == nil {
		e.Facts = map[string]any{}
	}
	if e.Check != "" {
		f.wrong[e.Check] = true
	}
	f.failures[assertion] = append(f.failures[assertion], e)
}

// assert judges all turns, when the last one is over.
func (r *run) assert(ctx context.Context) (*contract.E2EReport, error) {
	f := &findings{r: r, out: r.newReport("assert"), failures: map[string][]contract.E2EFailure{}, passed: map[string]int{},
		wrong: map[string]bool{}, judged: map[string]map[string]bool{}, seen: map[string]bool{}, violated: map[string]map[string]bool{}}
	for _, t := range r.turns {
		f.out.Rounds = append(f.out.Rounds, contract.E2ERound{N: t.round, Run: t.run.Name, Repeat: t.repeat, Scenarios: t.names(), Without: t.undecided(), Reports: t.folder()})
	}
	for _, assertion := range []func(context.Context) error{f.evidence, f.subjects, f.risks, f.streamIDs, f.proxy, f.issues} {
		if err := assertion(ctx); err != nil {
			return nil, err
		}
	}
	f.sum()
	return f.out, nil
}

// evidence wants one record of one stream for each check, subject and turn, with the outcome that the scenario has. It
// reads the whole history of the streams after the last turn, so a second record that came late is found too.
func (f *findings) evidence(ctx context.Context) error {
	const assertion = "evidence"
	all, err := f.r.search(ctx, map[string]string{"_plugin": f.r.in.manifest.Metadata.Name})
	if err != nil {
		return err
	}
	histories := map[string][]evidence{}
	for _, t := range f.r.turns {
		if t.exit != 0 {
			got := fmt.Sprintf("exit code %d", t.exit)
			if t.hung {
				got = fmt.Sprintf("still running after %v", f.r.Patient)
			}
			facts := t.facts("agentErrors", t.errors, "log", t.folder()+"/"+agentLog)
			if hint := f.r.noWayOut(t); hint != "" {
				facts["hint"] = hint
			}
			f.fail(assertion, contract.E2EFailure{Kind: "agent-failed", Round: t.round, Expected: "exit code 0", Got: got, Facts: facts})
		}
		for _, s := range t.scenarios {
			if !t.decides(s) {
				continue
			}
			streams := map[string][]evidence{} // with the records of this turn
			elsewhere := 0
			for _, e := range slices.Concat(all, t.streams) {
				if e.label(policyLabel) == s.check.PolicyPackage() && !s.isFor(e) && e.label(roundLabel) == t.id {
					elsewhere++
				}
				if !s.isFor(e) || streams[e.UUID] != nil {
					continue
				}
				if histories[e.UUID] == nil {
					if histories[e.UUID], err = f.r.api.history(ctx, e.UUID); err != nil {
						return err
					}
				}
				for _, record := range histories[e.UUID] {
					if record.label(roundLabel) == t.id {
						streams[e.UUID] = append(streams[e.UUID], record)
					}
				}
			}
			if err := f.judge(ctx, t, s, streams, elsewhere); err != nil {
				return err
			}
		}
	}
	f.strangers(all)
	f.noteViolations()
	return nil
}

// strangers looks at the evidence of this run that is of no scenario. A policy that was evaluated on a subject of another type
// says something that nobody planned, and that is a failure. The rest is said, because nothing judges it.
func (f *findings) strangers(all []evidence) {
	type stranger struct {
		turn   *turn
		first  evidence
		states map[string]bool
		n      int
	}
	in, seen := f.r.in, map[string]bool{}
	wrong, unnamed, unplanned := map[string]*stranger{}, map[string]map[string]bool{}, map[string]bool{}
	for _, t := range f.r.turns {
		for _, e := range slices.Concat(t.streams, all) {
			if e.label(roundLabel) != t.id || seen[e.ID] {
				continue
			}
			seen[e.ID] = true
			pkg := e.label(policyLabel)
			var checks []contract.Check
			for _, c := range in.manifest.Checks {
				if c.PolicyPackage() == pkg {
					checks = append(checks, c)
				}
			}
			switch {
			case checks == nil:
				unplanned[cmp.Or(pkg, "no policy")] = true
			case slices.ContainsFunc(in.scenarios, func(s *scenario) bool { return s.isFor(e) }):
			case slices.ContainsFunc(checks, func(c contract.Check) bool { return in.isOfType(e, in.subject(c)) }):
				if unnamed[pkg] == nil {
					unnamed[pkg] = map[string]bool{}
				}
				unnamed[pkg][e.UUID] = true
			default:
				id := checks[0].ID
				if wrong[id] == nil {
					wrong[id] = &stranger{turn: t, first: e, states: map[string]bool{}}
				}
				wrong[id].n++
				wrong[id].states[e.Status.State] = true
			}
		}
	}
	for _, c := range in.manifest.Checks {
		if s := wrong[c.ID]; s != nil {
			f.fail("evidence", contract.E2EFailure{Kind: "evidence-other-subject", Check: c.ID, Repo: c.Repo, Round: s.turn.round, Expected: "evidence for a subject of the type " + c.Subject + " only",
				Got: strings.Join(slices.Sorted(maps.Keys(s.states)), ", ") + " for one of another type", Facts: s.turn.facts("evidenceId", s.first.ID, "count", s.n)})
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(unnamed)) {
		f.r.note(fmt.Sprintf("%s has evidence for %s that no scenario names, and nothing judges it", pkg, count(len(unnamed[pkg]), "more subject")))
	}
	if len(unplanned) > 0 {
		f.r.note("there is evidence of policies that no check of the plan has, and nothing judges it: " + strings.Join(slices.Sorted(maps.Keys(unplanned)), ", "))
	}
}

// noteViolations says which violations of the plan no evidence had, and of which checks the evidence has some that the plan does
// not have. One violation of the check is enough for its scenario, as it is for harness policy check. An id that the plan does
// not have can hold a value of the vendor's, so it is not named.
func (f *findings) noteViolations() {
	for _, c := range f.r.in.manifest.Checks {
		seen := f.violated[c.ID]
		var missing []string
		for _, id := range c.ViolationIDs() {
			if !seen[id] {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 && len(missing) < len(c.Violations) {
			f.r.note(fmt.Sprintf("%s: no evidence had %s, which the plan has for it, so nothing shows that the policy finds it. Its scenario fail can have the state for all of them", c.ID, strings.Join(missing, ", ")))
		}
		extra := 0
		for id := range seen {
			if !slices.ContainsFunc(f.r.in.manifest.Checks, func(o contract.Check) bool { return o.PolicyPackage() == c.PolicyPackage() && o.Names([]string{id}) }) {
				extra++
			}
		}
		if extra > 0 {
			f.r.note(fmt.Sprintf("%s: in its scenario fail the evidence has %s that the plan does not have for this policy", c.ID, count(extra, "more violation")))
		}
	}
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// judge says what the evidence of one check for one subject in one turn is worth.
func (f *findings) judge(ctx context.Context, t *turn, s *scenario, streams map[string][]evidence, elsewhere int) error {
	const assertion = "evidence"
	id := s.check.ID
	var records []evidence
	for _, stream := range slices.Sorted(maps.Keys(streams)) {
		records = append(records, streams[stream]...)
	}
	if len(records) > 0 {
		f.seen[id] = true
	}
	if f.judged[id] == nil {
		f.judged[id] = map[string]bool{}
	}
	f.judged[id][s.outcome] = true
	want := map[string]string{pass: satisfied, fail: notSatisfied}[s.outcome]
	operations := map[string]string{}
	for _, op := range s.reads {
		operations[op] = cmp.Or(string(t.verdicts[op]), "not called")
	}
	failure := contract.E2EFailure{Check: id, Repo: s.check.Repo, Subject: s.doc.Check.Subject, Round: t.round, Expected: want,
		Facts: t.facts("scenario", s.name(), "scenarioApplied", t.applied[s], "operationVerdicts", operations)}
	if len(t.errors) > 0 {
		failure.Facts["agentErrors"] = t.errors
	}
	if len(records) == 0 || t.late[s] {
		failure.Kind, failure.Got = "evidence-missing", "none"
		if len(records) > 0 {
			failure.Got = fmt.Sprintf("none within %v, and some later", f.r.Wait)
		}
		if elsewhere > 0 {
			failure.Facts["forOtherSubjects"] = elsewhere // the check was evaluated, and not for this one
		}
		f.fail(assertion, failure)
		return nil
	}
	ids, states, violations := []string{}, []string{}, []string(nil)
	for _, e := range records {
		state, found, err := f.r.outcome(ctx, t, s, e)
		if err != nil {
			return fmt.Errorf("%s: %s: %w", t.title(), s.name(), err)
		}
		ids, states, violations = append(ids, e.ID), append(states, state), found
	}
	if s.outcome == fail && s.check.Names(violations) {
		if f.violated[id] == nil {
			f.violated[id] = map[string]bool{}
		}
		for _, one := range violations {
			f.violated[id][one] = true
		}
	}
	failure.Facts["evidenceId"] = ids[0]
	failure.Got = strings.Join(states, ", ")
	switch {
	case len(records) > 1:
		failure.Kind, failure.Expected = "evidence-duplicate", "one record of one stream"
		failure.Facts["evidenceIds"], failure.Facts["streams"] = ids, len(streams)
	case states[0] != want:
		failure.Kind = "evidence-state"
	case s.outcome == fail && !s.check.Names(violations):
		failure.Kind, failure.Expected = "evidence-violation", "a violation that the plan has for the check: "+strings.Join(s.check.ViolationIDs(), ", ")
		failure.Got = f.r.others(violations)
	case !t.applied[s]:
		failure.Kind, failure.Expected, failure.Got = "scenario-not-applied", "what the scenario writes is in the emulator", "something else is there"
	default:
		f.pass(assertion)
		return nil
	}
	f.fail(assertion, failure)
	return nil
}

// others names violations of a policy that the plan has for other checks, and counts the rest: such an id can have a value of
// the vendor's in it.
func (r *run) others(violations []string) string {
	known, rest := []string{}, 0
	for _, id := range violations {
		if slices.ContainsFunc(r.in.manifest.Checks, func(c contract.Check) bool { return c.Names([]string{id}) }) {
			known = append(known, id)
		} else {
			rest++
		}
	}
	switch {
	case len(violations) == 0:
		return "none"
	case rest > 0:
		known = append(known, fmt.Sprintf("%d that the plan does not name", rest))
	}
	return strings.Join(known, ", ")
}

// facts are those of a turn, and more in pairs.
func (t *turn) facts(more ...any) map[string]any {
	out := map[string]any{"run": t.run.Name}
	if t.repeat {
		out["repeat"] = true
	}
	for i := 0; i < len(more); i += 2 {
		out[fmt.Sprint(more[i])] = more[i+1]
	}
	return out
}

// subjects wants the template of every subject type, and one component for every identity that a scenario names.
func (f *findings) subjects(ctx context.Context) error {
	const assertion = "subjects"
	templates, err := f.r.api.subjectTemplates(ctx)
	if err != nil {
		return err
	}
	components, err := f.r.api.components(ctx)
	if err != nil {
		return err
	}
	for _, s := range f.r.in.manifest.Subjects {
		want := slices.Sorted(slices.Values(s.IdentityLabels))
		got := "none"
		for _, t := range templates {
			if t.Name == s.Template.Name {
				if got = "identity labels " + strings.Join(slices.Sorted(slices.Values(t.IdentityLabelKeys)), ", "); got == "identity labels "+strings.Join(want, ", ") {
					break
				}
			}
		}
		expected := "identity labels " + strings.Join(want, ", ")
		if got == expected {
			f.pass(assertion)
			continue
		}
		f.fail(assertion, contract.E2EFailure{Kind: "subject-template-missing", Expected: expected, Got: got, Facts: map[string]any{"subjectType": s.Type, "template": s.Template.Name}})
	}
	var done []map[string]string
	for _, s := range f.r.in.scenarios {
		identity := s.doc.Check.Subject
		if slices.ContainsFunc(done, func(other map[string]string) bool { return maps.Equal(other, identity) }) {
			continue // two types with one identity share a component
		}
		done = append(done, identity)
		n := 0
		for _, c := range components {
			if c.is(identity) {
				n++
			}
		}
		if n != 1 {
			f.fail(assertion, contract.E2EFailure{Kind: "component-missing", Subject: identity, Expected: "1", Got: fmt.Sprint(n), Facts: map[string]any{"subjectType": s.check.Subject}})
			continue
		}
		f.pass(assertion)
		f.attributed(identity)
	}
	return nil
}

// attributed looks whether the evidence of each check for a subject belongs to the component that is there: it can be there
// because of the evidence of another check.
func (f *findings) attributed(identity map[string]string) {
	seen := map[string]bool{}
	for _, t := range f.r.turns {
		for _, s := range t.scenarios {
			e := t.newest(s)
			if e == nil || e.Subjects == nil || seen[s.check.ID] || !t.decides(s) || !maps.Equal(s.doc.Check.Subject, identity) || e.isAbout(identity) {
				continue
			}
			seen[s.check.ID] = true
			f.fail("subjects", contract.E2EFailure{Kind: "component-missing", Check: s.check.ID, Repo: s.check.Repo, Subject: identity, Round: t.round,
				Expected: "evidence that belongs to the component", Got: "evidence that belongs to none", Facts: t.facts("subjectType", s.check.Subject, "evidenceId", e.ID)})
		}
	}
}

// is tells whether a component has exactly this identity. The API compares labels without their case.
func (c component) is(identity map[string]string) bool {
	return len(c.Identity) == len(identity) && c.has(identity)
}

// isWithin tells whether a component has this identity and more, as a repository has that of its organization.
func (c component) isWithin(identity map[string]string) bool {
	return len(c.Identity) > len(identity) && c.has(identity)
}

func (c component) has(identity map[string]string) bool {
	plain := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	got := map[string]string{}
	for _, l := range c.Identity {
		got[plain(l.Key)] = plain(l.Value)
	}
	for key, value := range identity {
		if have, ok := got[plain(key)]; !ok || have != plain(value) {
			return false
		}
	}
	return true
}

// risks wants a template for every violation of a check, with the CWEs that the plan has for it, and a risk for every
// scenario whose evidence says that it fails.
func (f *findings) risks(ctx context.Context) error {
	const assertion = "risks"
	templates, err := f.r.api.riskTemplates(ctx)
	if err != nil {
		return err
	}
	for _, c := range f.r.in.manifest.Checks {
		pkg := c.PolicyPackage()
		var without, lacking []string // the ids of violations, and the CWEs
		for _, v := range c.Violations {
			found, cwes := false, map[string]bool{}
			for _, t := range templates {
				if t.IsActive && strings.EqualFold(t.PolicyPackage, pkg) && slices.Contains(t.ViolationIDs, v.ID) {
					found = true
					for _, threat := range t.ThreatIDs {
						cwes[strings.ToUpper(threat.ID)] = true
					}
				}
			}
			if !found {
				without = append(without, v.ID)
				continue
			}
			want := c.CWE
			if v.CWE != nil {
				want = v.CWE
			}
			for _, cwe := range want {
				if !cwes[cwe] && !slices.Contains(lacking, cwe) {
					lacking = append(lacking, cwe)
				}
			}
		}
		failure := contract.E2EFailure{Check: c.ID, Repo: c.Repo}
		switch {
		case without != nil:
			failure.Kind, failure.Expected, failure.Got = "risk-template-missing", "a template of "+pkg+" for each violation", "none for "+strings.Join(without, ", ")
			f.fail(assertion, failure)
		case lacking == nil:
			f.pass(assertion)
		}
		if lacking != nil {
			failure.Kind, failure.Expected, failure.Got = "risk-cwe", strings.Join(lacking, ", "), "none"
			f.fail(assertion, failure)
		}
	}
	for _, t := range f.r.turns {
		for _, s := range t.scenarios {
			e := t.newest(s)
			if s.outcome != fail || !t.decides(s) || e == nil || e.Status.State != notSatisfied {
				continue // no evidence that a risk could come from: the first assertion says so
			}
			if t.risks[s] > 0 {
				f.pass(assertion)
				continue
			}
			f.fail(assertion, contract.E2EFailure{Kind: "risk-missing", Check: s.check.ID, Repo: s.check.Repo, Subject: s.doc.Check.Subject, Round: t.round,
				Expected: "a risk", Got: fmt.Sprintf("none within %v", f.r.Wait), Facts: t.facts("scenario", s.name(), "evidenceId", e.ID)})
		}
	}
	return nil
}

// streamIDs wants the same streams from the first round and from its repeat, for each configuration.
func (f *findings) streamIDs(ctx context.Context) error {
	const assertion = "stream-ids"
	for _, first := range f.r.turns {
		if first.round != 1 || first.repeat {
			continue
		}
		i := slices.IndexFunc(f.r.turns, func(t *turn) bool { return t.repeat && t.run.Name == first.run.Name })
		again := f.r.turns[i]
		lost, err := f.onlyIn(ctx, first, again)
		if err != nil {
			return err
		}
		added, err := f.onlyIn(ctx, again, first)
		if err != nil {
			return err
		}
		if len(first.streams) > 0 && len(lost)+len(added) == 0 {
			f.pass(assertion)
			continue
		}
		failure := contract.E2EFailure{Kind: "stream-id-changed", Round: 1, Expected: "the same streams twice", Got: "no evidence",
			Facts: map[string]any{"run": first.run.Name, "onlyFirst": packages(lost), "onlyRepeat": packages(added)}}
		if len(first.streams)+len(again.streams) > 0 {
			failure.Got = fmt.Sprintf("%d only the first time, %d only the second", len(lost), len(added))
		}
		f.fail(assertion, failure)
	}
	return nil
}

// onlyIn gives the streams of one turn that another one lacks, also by their whole history: evidence can come after the
// search.
func (f *findings) onlyIn(ctx context.Context, a, b *turn) ([]evidence, error) {
	var out []evidence
	for _, e := range a.streams {
		if slices.ContainsFunc(b.streams, func(o evidence) bool { return o.UUID == e.UUID }) {
			continue
		}
		history, err := f.r.api.history(ctx, e.UUID)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(history, func(o evidence) bool { return o.label(roundLabel) == b.id }) {
			out = append(out, e)
		}
	}
	return out, nil
}

// packages counts evidence by its policy.
func packages(list []evidence) map[string]int {
	out := map[string]int{}
	for _, e := range list {
		out[cmp.Or(e.label(policyLabel), "no policy")]++
	}
	return out
}

// proxy applies the gate to the reports of every turn. An operation has to be exercised by one of them only, since each
// configuration has its own.
func (f *findings) proxy(context.Context) error {
	const assertion = "proxy"
	same := map[string]map[string]any{} // the facts of a failure that is there already
	add := func(t *turn, e contract.E2EFailure) {
		e.Facts["reports"] = []string{t.folder()}
		key := fmt.Sprint(e.Kind, e.Reason, e.Got, e.Facts["op"], e.Facts["finding"], e.Facts["host"])
		if facts := same[key]; facts != nil {
			if list, _ := facts["reports"].([]string); !slices.Contains(list, t.folder()) {
				facts["reports"] = append(list, t.folder())
			}
			return
		}
		same[key] = e.Facts
		f.fail(assertion, e)
	}
	for _, t := range f.r.turns {
		for _, c := range t.gate.Causes {
			e := contract.E2EFailure{Round: t.round, Facts: map[string]any{"op": c.Op}}
			switch c.Word {
			case report.ByVerdict:
				e.Kind, e.Expected, e.Got = "proxy-verdict", string(contract.OK), string(c.Verdict)
				if c.Kind != "" {
					e.Facts["finding"] = c.Kind
				}
			case report.ByEscape:
				e.Kind = "proxy-escape"
				e.Facts = map[string]any{"host": c.Host}
				if hint := f.r.whyEscaped(c.Host); hint != "" {
					e.Facts["hint"] = hint
				}
			case report.ByToken, report.ByCredential, report.ByErrors:
				e.Kind, e.Reason = "gate", c.Word
			case report.ByNextPage:
				e.Kind, e.Reason = "gate", "coverage"
			case report.ByNotExercised:
				continue
			}
			e.Facts["why"], e.Facts["record"] = c.Text, c.Seq
			add(t, e)
		}
		if t.exit != 0 { // agent-failed has the hint
			continue
		}
		for _, p := range t.past { // the plugin got over it, and what it did not see is in no evidence
			add(t, contract.E2EFailure{Kind: "proxy-escape", Round: t.round, Facts: map[string]any{"host": net.JoinHostPort(p.host, "443"), "hint": f.r.wentPast(p),
				"why": "the log of the agent tells of a call that did not come to the proxy", "log": t.folder() + "/" + agentLog}})
		}
	}
	runs := make([]*contract.CoverageReport, len(f.r.turns))
	for i, t := range f.r.turns {
		runs[i] = t.coverage
	}
	for _, l := range report.Unexercised(contract.UseRead, runs) {
		e := contract.E2EFailure{Kind: "operation-not-exercised", Expected: "a right answer in one of the runs", Got: "none", Facts: map[string]any{"op": l.Op}}
		if l.Fields != nil {
			e.Got = "none with " + strings.Join(l.Fields, ", ")
		}
		f.fail(assertion, e)
	}
	f.followed(assertion)
	if len(f.failures[assertion]) == 0 {
		f.pass(assertion)
	}
	return nil
}

// whyEscaped says of a host that the other mode would answer that there is this mode. It is no advice to take it always: a
// plugin that has a setting for the address, and a client that does not read it, would pass then.
func (r *run) whyEscaped(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || r.Mode != proxy.ModeEndpoint || !r.in.hosts.Mapped(host) {
		return ""
	}
	return contract.ConfigFile + " has this host. When the address is fixed in the plugin's code, --mode forward is for it; when the plugin has a setting for it, one of its clients does not use that"
}

// followed wants a page after the first of each operation that has pages, from one of the runs. A client that cannot go to the
// next page has everything in a small state of the vendor, and only a part of it at a customer's.
func (f *findings) followed(assertion string) {
	for _, op := range f.r.in.manifest.Emulator.Operations {
		if op.Use != contract.UseRead || op.Pagination == contract.PaginationNone {
			continue
		}
		answered, followed, more := false, 0, false
		lists := map[[2]string][]contract.ListsRead{} // by their names, one for each run that had them
		for _, t := range f.r.turns {
			if o := t.operation(op.ID); o != nil {
				answered, followed, more = answered || o.OK > 0, followed+o.PagesFollowed, more || len(o.NextUnasked) > 0
				for _, l := range o.Lists {
					name := [2]string{l.List, l.With}
					lists[name] = append(lists[name], l)
				}
			}
		}
		if !answered { // that is a failure of its own
			continue
		}
		if followed > 0 {
			f.onePage(op.ID, lists)
			continue
		}
		if op.StopsEarly != "" {
			f.r.note(fmt.Sprintf("%s: no run asked for a page after the first, and the plan says why: %s", op.ID, op.StopsEarly))
			continue
		}
		e := contract.E2EFailure{Kind: "page-not-followed", Expected: "a call for a page after the first, in one of the runs", Got: "none, and no answer said that there is one",
			Facts: map[string]any{"op": op.ID, "pagination": op.Pagination}}
		if more {
			e.Got = "none, and an answer said that there is one"
		}
		f.fail(assertion, e)
	}
}

// onePage says which lists of an operation never had a next page, when others had one: nothing shows that the plugin would ask
// for it. A report has no values, so lists that differ only in these are counted.
func (f *findings) onePage(op string, lists map[[2]string][]contract.ListsRead) {
	for _, name := range slices.SortedFunc(maps.Keys(lists), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
		least := slices.MinFunc(lists[name], func(a, b contract.ListsRead) int { return cmp.Compare(a.Read-a.Paged, b.Read-b.Paged) })
		one := least.Read - least.Paged
		if one == 0 {
			continue
		}
		what := "the list"
		if name[0] != op {
			what += " " + name[0]
		}
		if name[1] != "" {
			what += " with " + name[1]
		}
		if least.Read > 1 {
			what = fmt.Sprintf("%d of %d lists", one, least.Read) + strings.TrimPrefix(what, "the list")
		}
		f.r.note(fmt.Sprintf("%s: in no run had %s a next page, so nothing shows that the plugin would ask for it. A scenario with more objects there shows it", op, what))
	}
}

func (t *turn) operation(id string) *contract.OperationCoverage {
	i := slices.IndexFunc(t.coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == id })
	if i < 0 {
		return nil
	}
	return &t.coverage.Operations[i]
}

// issues lists every item of the plan, and wants each to be seen.
func (f *findings) issues(context.Context) error {
	const assertion = "issues"
	item := func(kind, id string, seen bool) {
		f.out.Items = append(f.out.Items, contract.E2EItem{Kind: kind, ID: id, Seen: seen})
		if seen {
			f.pass(assertion)
			return
		}
		f.fail(assertion, contract.E2EFailure{Kind: "item-not-seen", Facts: map[string]any{"item": kind, "id": id}})
	}
	for _, op := range f.r.in.manifest.Emulator.Operations {
		if op.Use == contract.UseSeed {
			continue
		}
		item("operation", op.ID, slices.ContainsFunc(f.r.turns, func(t *turn) bool { o := t.operation(op.ID); return o != nil && o.OK > 0 }))
	}
	for _, s := range f.r.in.manifest.Subjects {
		item("subject", s.Type, slices.ContainsFunc(f.r.in.manifest.Checks, func(c contract.Check) bool { return c.Subject == s.Type && f.seen[c.ID] }))
	}
	for _, c := range f.r.in.manifest.Checks {
		item("check", c.ID, f.seen[c.ID])
	}
	return nil
}

// sum writes the numbers and the result.
func (f *findings) sum() {
	out := f.out
	for _, c := range f.r.in.manifest.Checks {
		if f.judged[c.ID][pass] && f.judged[c.ID][fail] && !f.wrong[c.ID] {
			out.Checks.Passed++
		} else {
			out.Checks.Failed++
		}
	}
	out.Result = "passed"
	for _, name := range contract.Assertions() {
		a := contract.E2EAssertion{Result: "pass", Passed: f.passed[name], Failed: len(f.failures[name])}
		if a.Failed > 0 || a.Passed == 0 { // nothing seen is nothing shown
			a.Result, out.Result = "fail", "failed"
		}
		*out.Assertions.Of(name) = a
		out.Failures = append(out.Failures, f.failures[name]...)
	}
	if out.Checks.Failed > 0 {
		out.Result = "failed"
	}
}

func (r *run) newReport(phase string) *contract.E2EReport {
	out := &contract.E2EReport{Result: "failed", Phase: phase, Versions: r.Versions, Mode: r.Mode, Rounds: []contract.E2ERound{}, Failures: []contract.E2EFailure{}, Items: []contract.E2EItem{}}
	out.Checks.Total = len(r.in.manifest.Checks)
	return out
}

// notBuilt is the report of a run that stopped at the build. Nothing was judged then.
func (r *run) notBuilt(e *buildError) *contract.E2EReport {
	out := r.newReport("build")
	for _, name := range contract.Assertions() {
		*out.Assertions.Of(name) = contract.E2EAssertion{Result: "not-run"}
	}
	out.Failures = append(out.Failures, contract.E2EFailure{Kind: "build-failed", Repo: e.repo, Facts: map[string]any{"step": e.step, "log": e.log}})
	return out
}

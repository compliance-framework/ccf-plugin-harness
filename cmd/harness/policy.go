package main

import (
	"bytes"
	"cmp"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
	"github.com/compliance-framework/ccf-plugin-harness/policyrepo"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// policyCheck is one harness policy check.
type policyCheck struct {
	env
	flags         proxyFlags
	agent, plugin string                   // the programs, absolute
	policies      []string                 // the bundles, absolute
	witnessed     []string                 // copies of them for the scenarios in which a policy may skip, see policy.WithWitness
	packages      []string                 // in the bundles
	read          map[string]policy.Bundle // the bundles, as the evaluator reads them
	names         map[string]bool          // the texts in the source of the policies
	keep          []string                 // of the environment
	checksFile    string                   // --checks; empty: --manifest
	checks        *contract.PolicyChecks   // of the plan, or of that file
	run           contract.PluginRun
	scenarios     []checkScenario
	evaluator     *evaluator
}

// checkScenario is a scenario file with the policy of its check.
type checkScenario struct {
	file     string
	scenario *contract.Scenario
	check    contract.PolicyOfRepo
	types    [][]string // the identity labels of each subject type
	wider    [][]string // those that have all of this subject type's and more
	identity []string   // the identity labels of this subject type
	labels   []string   // that evidence of this subject type has too, as a file that is written by hand says
	status   int        // the scenario is the one before it, with this status in its faults; 0: it is the file as it is
	coarse   []string   // the labels by which the plan tells one subject from another, and the scenario does not
}

// name is what the scenario is called in a line.
func (s checkScenario) name() string {
	if s.status > 0 {
		return fmt.Sprintf("%s with the status %d", s.file, s.status)
	}
	return s.file
}

// maySkip tells whether the scenario is about data that a policy skips or never gets. Which of the two it was is then what counts.
func (s checkScenario) maySkip() bool {
	return s.scenario.Check.Outcome == contract.OutcomeSkip || s.scenario.Check.Outcome == contract.OutcomeNotSent
}

func runPolicyCheck(e env, args []string) error {
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	e.stderr = &onceNotes{to: e.stderr, seen: map[string]bool{}}
	c := &policyCheck{env: e}
	c.flags.define(fs, "127.0.0.1:0", "127.0.0.1:0")
	fs.StringVar(&c.flags.coverage, "coverage", "none", coverageHelp+". All scenarios together have to do it")
	fs.StringVar(&c.agent, "agent", "", "the program of the CCF agent. It is started as FILE agent --config FILE, once for each scenario")
	fs.StringVar(&c.plugin, "plugin", "", "the plugin's program")
	fs.Func("policies", "a folder with policies, or a bundle.tar.gz: one bundle of the agent. Give the flag once for each", func(dir string) error {
		if dir == "" {
			return errors.New("is empty")
		}
		c.policies = append(c.policies, dir)
		return nil
	})
	fs.StringVar(&c.checksFile, "checks", "", "the checks.json of the policy repo, in the place of --manifest: for a CI that cannot read the plan. The calls are judged by the scope.json of --contract then")
	config := fs.String("config", "", "the plugin's e2e/plugin.yaml, with its configuration")
	name := fs.String("run", "", "which run of --config has the configuration (default: the first)")
	keep := fs.String("keep-env", "", "variables that the agent gets although their name says that they hold a credential, separated by commas")
	list, err := e.parseFiles(fs, args, "contract", "upstream", "creds", "agent", "plugin", "config", "out")
	if err != nil {
		return err
	}
	var empty error
	fs.Visit(func(f *flag.Flag) { // a variable of a script that is not set: the default in its place would be a surprise
		if f.Value.String() == "" && f.Name != "policies" && f.Name != "log-level" { // those two look for themselves
			empty = usagef("policy check: --%s is empty", f.Name)
		}
	})
	if empty != nil {
		return empty
	}
	if (c.flags.manifest == "") == (c.checksFile == "") {
		return usagef("policy check: give one of --manifest and --checks")
	}
	if len(c.policies) == 0 {
		return usagef("policy check: --policies is required")
	}
	if len(list) == 0 {
		return usagef("policy check: name the scenarios to check")
	}
	if err := c.flags.onThisMachine(); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(c.flags.out, contract.PolicyReportFile)); err == nil {
		return usagef("policy check: %s has a report already", c.flags.out)
	}
	gate, err := report.NewGate(c.flags.failOn, c.flags.coverage)
	if err != nil {
		return err
	}
	c.keep = strings.Split(*keep, ",")
	if err := c.readConfig(*config, *name); err != nil {
		return err
	}
	if err := c.readScenarios(list); err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	unpacked, err := os.MkdirTemp("", "harness-bundles-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(unpacked) }()
	if err := c.findPrograms(ctx, unpacked); err != nil {
		return err
	}
	if err := e.awaitStart(ctx, c.flags); err != nil {
		return err
	}
	return c.check(ctx, gate)
}

// readConfig takes the run with the plugin's configuration.
func (c *policyCheck) readConfig(file, name string) error {
	data, err := files.Read(os.DirFS(filepath.Dir(file)), filepath.Base(file))
	if err != nil {
		return err
	}
	config, err := contract.ParsePluginE2E(file, data)
	if err != nil {
		return err
	}
	i := 0
	if name != "" {
		i = slices.IndexFunc(config.Runs, func(r contract.PluginRun) bool { return r.Name == name })
	}
	if i < 0 {
		return usagef("policy check: %s has no run %s", file, name)
	}
	if c.run, err = c.over.Configure(config.Runs[i]); err != nil {
		return usagef("policy check: %s: %w", contract.PolicyPluginFile, err)
	}
	return nil
}

// readScenarios reads the files and finds the policy of each. All of them are looked at before the first one is run.
func (c *policyCheck) readScenarios(list []string) error {
	from := "the plan"
	if c.checksFile != "" {
		from = c.checksFile
		var err error
		if c.checks, err = readFile(c.checksFile, contract.ParsePolicyChecks); err != nil {
			return err
		}
	} else {
		plan, err := readFile(c.flags.manifest, contract.ParseManifest)
		if err != nil {
			return err
		}
		c.checks = plan.PolicyChecks("")
	}
	folder := os.DirFS(c.flags.contract)
	for _, file := range list {
		data, err := files.Read(os.DirFS(filepath.Dir(file)), filepath.Base(file))
		if err != nil {
			return err
		}
		s, err := contract.ParseScenario(file, data)
		if err != nil {
			return err
		}
		if s.Check == nil {
			return usagef("%s has no check, so nothing says what the policy has to make of it", file)
		}
		check, there := c.checks.Check(s.Check.ID)
		if !there {
			return usagef("%s: check.id: %s has no check %s", file, from, s.Check.ID)
		}
		if slices.Contains(c.run.Without, s.Check.ID) {
			return usagef("%s: the run %s cannot decide the check %s, as its without says: take another run", file, c.run.Name, s.Check.ID)
		}
		if err := kit.CheckScenario(folder, file, data); err != nil {
			return err
		}
		subject := c.checks.SubjectType(check.Subject)
		if c.checksFile != "" && c.checks.ByHand() { // nobody held the file against a plan, and no evidence can have what it does not know
			for _, name := range slices.Sorted(maps.Keys(s.Check.Subject)) {
				if !slices.Contains(subject.IdentityLabels, name) && !slices.Contains(subject.Labels, name) {
					return usagef("%s: check.subject: %s is no label of the type %s, which %s has for the check %s. Correct subject of the check there, or add the label to identityLabels of the type when it tells one %s from another, and else to labels", file, name, check.Subject, c.checksFile, check.ID, check.Subject)
				}
			}
		}
		shown := file
		if short, err := filepath.Rel(c.namesFrom, file); err == nil && c.namesFrom != "" {
			shown = short
		}
		one := checkScenario{file: filepath.ToSlash(filepath.Clean(shown)), scenario: s, check: check, types: c.checks.IdentityLabels(), identity: subject.IdentityLabels, labels: subject.Labels}
		one.wider = contract.WiderLabels(subject.IdentityLabels, one.types)
		for _, name := range subject.IdentityLabels {
			if _, given := s.Check.Subject[name]; !given {
				one.coarse = append(one.coarse, name)
			}
		}
		c.scenarios = append(c.scenarios, one)
	}
	if !c.otherStatuses {
		return nil
	}
	scope, err := readFile(filepath.Join(c.flags.contract, contract.ScopeFile), contract.ParseScope)
	if err != nil {
		return err
	}
	c.scenarios = withOtherStatuses(c.scenarios, scope)
	return nil
}

// refusals are the statuses by which a vendor says that somebody may not read something. Many say 404 for that too.
var refusals = []int{401, 403, 404}

// withOtherStatuses puts after each unreadable.yaml the same scenario with the other refusals that its operations have. An author
// writes one of them, and a plugin can take another one for an empty answer. A status that a scenario of the same check has for the
// operation is left to that one.
func withOtherStatuses(list []checkScenario, scope *contract.Scope) (out []checkScenario) {
	fails := func(f contract.Fault) bool { return f.Kind == "status" || f.Kind == "server-error" }
	for _, s := range list {
		out = append(out, s)
		if path.Base(s.file) != policyrepo.Unreadable {
			continue
		}
		for _, status := range refusals {
			own := func(f contract.Fault) bool {
				return slices.ContainsFunc(list, func(o checkScenario) bool {
					return o.check.ID == s.check.ID && slices.ContainsFunc(o.scenario.Faults, func(g contract.Fault) bool { return fails(g) && g.Op == f.Op && g.Status == status })
				})
			}
			faults, changed := slices.Clone(s.scenario.Faults), false
			for i, f := range faults {
				knows := slices.ContainsFunc(scope.Operations, func(o contract.ScopeOperation) bool { return o.ID == f.Op && slices.Contains(o.Errors, status) })
				if fails(f) && knows && !own(f) {
					faults[i].Kind, faults[i].Status, faults[i].Code, changed = "status", status, "", true // the code is that of the other status
				}
			}
			if !changed {
				continue
			}
			scenario, other := *s.scenario, s
			scenario.Faults = faults
			other.scenario, other.status = &scenario, status
			out = append(out, other)
		}
	}
	return out
}

// findPrograms looks for the three programs, and has the bundles read. A bundle that is a file is unpacked below a folder.
func (c *policyCheck) findPrograms(ctx context.Context, unpacked string) error {
	for name, file := range map[string]*string{"agent": &c.agent, "plugin": &c.plugin} {
		found, err := exec.LookPath(*file)
		if err == nil {
			*file, err = filepath.Abs(found)
		}
		if err != nil {
			return usagef("policy check: --%s: %w", name, err)
		}
	}
	var err error
	if c.evaluator, err = c.findEvaluator(ctx); err != nil {
		return err
	}
	req := &policy.Request{Protocol: policy.Protocol, Bundles: map[string][]byte{}, Documents: map[string]json.RawMessage{}, Evaluations: []policy.Evaluation{}}
	for i, dir := range c.policies {
		if c.policies[i], err = c.bundle(dir, filepath.Join(unpacked, strconv.Itoa(i))); err != nil {
			return err
		}
		if req.Bundles[dir], err = policy.Archive(c.policies[i]); err != nil {
			return usagef("policy check: --policies: %w", err)
		}
	}
	if slices.ContainsFunc(c.scenarios, checkScenario.maySkip) {
		for i, dir := range c.policies {
			to, err := policy.WithWitness(dir, filepath.Join(unpacked, "witnessed", strconv.Itoa(i)))
			if err != nil {
				return usagef("policy check: --policies: %w", err)
			}
			c.witnessed = append(c.witnessed, to)
		}
	}
	resp, err := c.evaluator.evaluate(ctx, req)
	if err != nil {
		return &exitError{code: exitInfra, err: fmt.Errorf("%s: %w", policy.Program, err)}
	}
	c.packages, c.read, c.names = []string{}, resp.Bundles, map[string]bool{}
	for dir, b := range resp.Bundles {
		if b.Problem != nil { // it is about the source, which has no value of a request
			return usagef("policy check: --policies: %s: %s:%d: %s: %s", dir, b.Problem.File, b.Problem.Row, b.Problem.Code, b.Problem.Message)
		}
		c.packages = slices.AppendSeq(c.packages, maps.Keys(b.Packages))
		for _, text := range b.Literals {
			c.names[text] = true
		}
	}
	return nil
}

// bundle gives the folder for the agent. Of a file it is the one that an agent would load after it downloaded the release: as a
// file the agent would load everything in it, and a release that no agent can load would pass.
func (c *policyCheck) bundle(name, to string) (string, error) {
	info, err := os.Stat(name)
	if err != nil {
		return "", usagef("policy check: --policies: %w", err)
	}
	if info.IsDir() {
		return filepath.Abs(name)
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return "", usagef("policy check: --policies: %w", err)
	}
	folder, outside, err := policy.Unpack(data, to)
	if errors.Is(err, policy.ErrNoFolder) {
		return "", usagef("policy check: --policies: %s has no folder policies/, and an agent looks nowhere else in a release that it downloads, so it cannot load this one. "+
			"Build it with `opa build policies` in the folder above, without -b, or with OPA up to 1.22.0: from 1.23.0 on `opa build -b policies` leaves the folder out", name)
	}
	if err != nil {
		return "", usagef("policy check: --policies: %s: %w", name, err)
	}
	if outside {
		fmt.Fprintf(c.stderr, "harness: note: %s has data outside policies/, where opa build puts what a data.json has. An agent that downloads the release does not load it, so the policies are evaluated without it\n", name)
	}
	return folder, nil
}

// check runs the scenarios one after the other, writes the report and gives the exit code.
func (c *policyCheck) check(ctx context.Context, gate *report.Gate) error {
	out := contract.PolicyReport{Result: "passed", Agent: agentVersion(c.agent), Library: libraryVersion(c.plugin), Evaluator: c.evaluator.about.Evaluator,
		Coverage: c.flags.coverage, Reasons: []string{}, Scenarios: []contract.PolicyResult{}}
	c.info("the agent is %s, the plugin has the agent's library %s, and the policies are evaluated again with %s of the module api",
		cmp.Or(out.Agent, "of a version that it does not say"), cmp.Or(out.Library, "of a version that it does not say"), cmp.Or(out.Evaluator, "an unknown version"))
	c.warnOfDebug(c.flags.level, c.flags.out)
	var dirs, gates []string
	right, stopped, asExpected := 0, 0, false
	for i, s := range c.scenarios {
		dir := fmt.Sprintf("%02d-%s", i+1, s.scenario.Metadata.Name)
		if s.status > 0 {
			if !asExpected { // what is wrong with the file comes first
				continue
			}
			dir += "-" + strconv.Itoa(s.status)
		}
		result, why, err := c.one(ctx, s, filepath.Join(c.flags.out, dir))
		if err != nil {
			return err
		}
		if len(why) > 0 {
			stopped++
		}
		for _, reason := range why {
			gates = append(gates, s.name()+": "+said.Show(reason, false))
		}
		result.Reports = dir
		out.Scenarios, dirs = append(out.Scenarios, *result), append(dirs, filepath.Join(c.flags.out, dir))
		if result.Result == contract.AsExpected {
			right++
		}
		if s.status == 0 {
			asExpected = result.Result == contract.AsExpected
		}
		switch {
		case result.Result == contract.NotJudged || result.Gate == "not-judged":
			out.Result = "not-judged"
		case out.Result == "passed" && (result.Result != contract.AsExpected || result.Gate != "passed"):
			out.Result = "failed"
		}
	}
	reasons, err := gate.Together(dirs)
	if err != nil {
		return err
	}
	if out.Reasons = append(append(out.Reasons, gates...), reasons...); len(reasons) > 0 && out.Result == "passed" {
		out.Result = "failed"
	}
	for _, reason := range reasons {
		fmt.Fprintln(c.stderr, "harness:", reason)
	}
	data, err := contract.JSON(out)
	if err != nil {
		return err
	}
	if err := files.Write(c.flags.out, contract.PolicyReportFile, data, 0o644); err != nil {
		return err
	}
	failed := ""
	if stopped > 0 {
		failed += fmt.Sprintf("; the gate on the calls did not pass in %d of them, and the lines above say why", stopped)
	}
	if len(reasons) > 0 {
		failed += "; the coverage did not pass"
	}
	if !c.reportsGo {
		failed += "; the report is " + filepath.Join(c.flags.out, contract.PolicyReportFile)
	}
	c.info("%d of %d scenarios as expected%s", right, len(out.Scenarios), failed)
	switch out.Result {
	case "not-judged":
		return &exitError{code: exitInfra}
	case "failed":
		return &exitError{code: exitGate}
	}
	return nil
}

// closingTime is how long a call to the receiver may stay open after the agent has ended. A test takes a shorter one.
var closingTime = proxy.ClosingTime

// one runs the agent on one scenario, and gives beside the result why the gate on its calls did not pass. An error is about the
// harness, the emulator or the files, and ends the command.
func (c *policyCheck) one(ctx context.Context, s checkScenario, dir string) (result *contract.PolicyResult, gate []string, err error) {
	f := c.flags
	f.out, f.coverage = dir, "none" // all scenarios together have to cover the scope
	session, err := c.startProxy(ctx, f)
	if err != nil {
		return nil, nil, err
	}
	defer session.removeClientFile()
	giveUp := func(err error) (*contract.PolicyResult, []string, error) {
		return nil, nil, errors.Join(err, session.abandon())
	}
	if err := c.awaitEmulator(ctx, session, f.upstream); err != nil {
		return giveUp(err)
	}
	if err := session.Load(ctx, s.scenario); err != nil {
		return giveUp(fmt.Errorf("%s: %w", s.file, err))
	}
	if err := session.signInAs(f.creds, s.scenario); err != nil {
		return giveUp(fmt.Errorf("%s: %w", s.file, err))
	}
	receiver, err := policy.Listen(ctx)
	if err != nil {
		return giveUp(&exitError{code: exitInfra, err: err})
	}
	policies := c.policies
	if s.maySkip() {
		policies = c.witnessed
	}
	ended, err := c.runAgent(ctx, session, receiver.URL(), dir, policies)
	closing, cancel := context.WithTimeout(context.Background(), closingTime)
	defer cancel()
	capture, closeErr := receiver.Close(closing)
	if errors.Is(closeErr, policy.ErrOpen) && err == nil {
		capture, closeErr = &policy.Capture{}, nil
		ended.open = true
		open := fmt.Sprintf("a call of the agent, or of something that it started, was still open %v after the agent ended, so nobody knows what is missing", closingTime)
		if ended.why != "" {
			open = ended.why + ", and " + open + ". " + ended.log
		}
		ended.why = open
	}
	if err = errors.Join(err, closeErr); err != nil {
		return giveUp(err)
	}
	capture.Skipped, capture.Failed, capture.Debug = ended.skipped, ended.failed, ended.debug
	judged, err := c.endOf(session, ctx.Err() != nil)
	if err != nil {
		return nil, nil, err
	}
	if ctx.Err() != nil {
		return nil, nil, &exitError{code: exitInfra, err: errors.New("it was stopped")}
	}
	if f.level == report.Debug {
		if err := writeCapture(dir, capture); err != nil {
			return nil, nil, err
		}
	}
	want := policy.Want{Package: s.check.Package, Subject: s.scenario.Check.Subject, Outcome: s.scenario.Check.Outcome, At: s.scenario.Check.At, Types: s.types, Wider: s.wider, Identity: s.identity, Packages: c.packages, Bundles: c.read, Violations: s.check.Violations, Names: maps.Clone(c.names),
		ByHand: c.checks.ByHand() && c.checksFile != "", Labels: s.labels}
	for _, id := range s.check.Violations {
		want.Names[id] = true
	}
	verdict, err := policy.Judge(ctx, capture, want, c.evaluator.evaluate)
	if err != nil {
		return nil, nil, &exitError{code: exitInfra, err: fmt.Errorf("%s: %w", policy.Program, err)}
	}
	if len(s.coarse) > 0 {
		verdict.Note(fmt.Sprintf("check.subject does not name %s, by which the plan tells one %s from another, so the outcome can be that of another one", strings.Join(s.coarse, ", "), s.check.Subject))
	}
	hasToFail := s.scenario.Check.Agent == contract.AgentFails
	if s.status > 0 {
		hasToFail = ended.why != "" // with this status it may, and need not
		verdict.AnyButPass()
	}
	why := ""
	if ended.why != "" {
		if why, err = c.failure(ended, capture, want, dir, hasToFail); err != nil {
			return nil, nil, err
		}
	}
	if ended.why != "" && hasToFail && why == "" {
		// The emulator refused what the credential may not do, as the vendor does, and the plugin ended with an error. Whether with one
		// about this refusal nobody can tell.
		for _, text := range judged.Forgive(report.ByErrors) {
			verdict.Note("this does not count, because the plugin ended with an error, as agent: fails wants it: " + text)
		}
	}
	unused, others := session.unusedActors(s.scenario, c.run.Name)
	for _, name := range others {
		verdict.Note("no call had the credential " + name + " of auth")
	}
	switch {
	case why != "": // what it sent before is not all of it
		verdict.Result, verdict.Reason, verdict.Detail = contract.NotJudged, "agent-failed", why
	case len(judged.NotJudged) > 0:
		verdict.Result, verdict.Reason, verdict.Detail = contract.NotJudged, "calls-not-judged", "the plugin's calls could not be judged, so nobody knows whether its input is right"
	case unused != "":
		verdict.Result, verdict.Reason, verdict.Detail = contract.NotJudged, "actor-not-used", unused
	case s.scenario.Check.As != "" && len(session.creds.Unlimited()) > 0:
		verdict.Result, verdict.Reason, verdict.Detail = contract.NotJudged, "other-credential", fmt.Sprintf("as under check names %s, and the plugin called %s with a credential that may do everything. The run %s of --config has another way to sign in beside ${EMU_TOKEN}, such as an App: take one that has it alone",
			s.scenario.Check.As, strings.Join(session.creds.Unlimited(), ", "), c.run.Name)
	default:
		unreached := ""
		if hasToFail || s.scenario.Check.Outcome == contract.OutcomeSkip || s.scenario.Check.Outcome == contract.OutcomeNotSent {
			if unreached, err = notReached(session, s.scenario.Faults, dir); err != nil {
				return nil, nil, err
			}
		}
		if what, look := session.unlimited(s.scenario); unreached == "" && what != "" {
			if hasToFail {
				unreached = what + ", so nobody knows whether the plugin ended with its error over that. " + look
			} else { // a vendor can leave a field out in the place of a refusal
				verdict.Note(what + ". That is right when the vendor leaves out what a credential may not see, as GitHub does with some fields. " + look)
			}
		}
		if unreached != "" {
			verdict.NotReached(unreached)
		} else if hasToFail && ended.why == "" {
			verdict.EndedWell()
		}
	}
	// Of what a gate notes, this can explain an outcome. The rest is about the emulator, and `harness report gate` says it.
	for _, note := range judged.Notes {
		if strings.HasPrefix(note, "a fault that never hit") || strings.HasPrefix(note, "a next page that no call asked for") {
			verdict.Note(note)
		}
	}
	verdict.Scenario, verdict.Status, verdict.Check = s.file, s.status, s.scenario.Check.ID
	verdict.Gate = "passed"
	if len(judged.NotJudged) > 0 {
		verdict.Gate = "not-judged"
	} else if len(judged.Reasons) > 0 {
		verdict.Gate = "failed"
	}
	c.say(s.name(), verdict, capture, judged)
	return &verdict.PolicyResult, slices.Concat(judged.NotJudged, judged.Reasons), nil
}

// signInAs reads the credentials of the actors that a scenario has, and has the client get the one that its check names.
func (s *session) signInAs(file string, scenario *contract.Scenario) error {
	s.as = scenario.Check.As
	if s.as == "" && len(scenario.Auth) == 0 {
		return nil
	}
	if err := s.creds.Renew(file); err != nil {
		return err
	}
	if s.as != "" && s.creds.Actors[s.as] == "" {
		return usagef("check.as: %s has no credential %s. The emulator writes it there when a scenario is loaded, so --creds has to be the file itself and no copy", file, s.as)
	}
	return nil
}

// unusedActors says why nothing is judged when no call had the credential that a scenario is about: such a run is one with all rights,
// and tells nothing of the scenario. It is empty when the credential was used, or when there is none. others are those that the
// scenario has beside the one that its check names, and that no call had.
func (s *session) unusedActors(scenario *contract.Scenario, run string) (why string, others []string) {
	if as := scenario.Check.As; as != "" {
		for _, a := range scenario.Auth {
			if a.Token != as && !s.creds.Used(a.Token) {
				others = append(others, a.Token)
			}
		}
		if s.creds.Used(as) {
			return "", others
		}
		return fmt.Sprintf("no call had the credential %s, which as under check names. It is in the place of ${EMU_TOKEN}, of a key, of a password and of a client's secret, so the run %s of --config has to take one of these. An App and a client with a private key sign in with rights that no scenario takes away", as, run), others
	}
	for _, a := range scenario.Auth {
		if !s.creds.Used(a.Token) {
			return fmt.Sprintf("auth has the credential %s, and no call had it: the plugin signed in with the one that may do everything. Write as: %s under check, and the plugin gets it", a.Token, a.Token), nil
		}
	}
	return "", nil
}

// unlimited says that the emulator refused nothing to a credential that the scenario is about, so nobody knows whether anything was
// limited for it, and where to look. The emulator does not list the areas that its handlers ask for, so a wrong name of one gives the
// same. Both are empty when something was refused, and when the scenario has no such credential.
func (s *session) unlimited(scenario *contract.Scenario) (what, look string) {
	names, areas := []string{}, []string{}
	if as := scenario.Check.As; as != "" {
		names = append(names, as)
	}
	for _, a := range scenario.Auth {
		if scenario.Check.As == "" {
			names = append(names, a.Token)
		}
		if scenario.Check.As == "" || scenario.Check.As == a.Token {
			areas = slices.AppendSeq(areas, maps.Keys(a.Permissions))
		}
	}
	names = slices.DeleteFunc(names, s.creds.Refused)
	if len(names) == 0 {
		return "", ""
	}
	look = "The scenario has no permissions for it"
	if len(areas) > 0 {
		slices.Sort(areas)
		look = "Its permissions name " + strings.Join(slices.Compact(areas), ", ") + ": look whether the emulator's handlers ask for that, and in what the plugin reads"
	}
	return fmt.Sprintf("the emulator refused no call with the credential %s: none had the status 401 or 403, or an error of GraphQL, but for a fault", strings.Join(names, ", ")), look
}

// failure says why a run whose agent failed is not judged. It is empty when the scenario expects the error of a plugin and this is
// one: the plugin ended by itself, and what it did has to do with the state of the scenario.
func (c *policyCheck) failure(ended *agentEnd, capture *policy.Capture, want policy.Want, dir string, expected bool) (string, error) {
	if ended.open {
		return ended.why, nil
	}
	not := ""
	switch {
	case !ended.returned:
		not = "Its log does not say that the plugin gave an error: it crashed, or the agent failed by itself"
	case capture.Refused > 0:
		not = fmt.Sprintf("The harness refused %s of the agent, so the error can be from that", calls(capture.Refused))
	case len(capture.Evidence) == 0:
		// A plugin with a wrong configuration fails too, and sends nothing whatever the scenario has.
		called, err := calledVendor(dir)
		if err != nil {
			return "", err
		}
		if !called {
			not = "The plugin gave an error before it called the vendor's API, so that has nothing to do with the state of the scenario"
		}
	}
	if expected && not == "" {
		return "", nil
	}
	parts := []string{ended.why, capture.Before(want)}
	switch {
	case expected:
		parts = append(parts, not)
	case not == "":
		parts = append(parts, "When the scenario is about an error of the plugin, agent: fails under check has it judged")
	}
	return strings.Join(append(parts, ended.log), ". "), nil
}

// notReached says why a run says nothing of what its scenario has: a fault of it hit no call, or, when it has none, the plugin has
// read nothing. It is empty when the plugin came there.
func notReached(s *session, faults []contract.Fault, dir string) (string, error) {
	if len(faults) == 0 {
		read, err := hasRead(dir)
		if err != nil || read {
			return "", err
		}
		return "the plugin called no operation that the plan reads, so what it did has nothing to do with the state of the scenario", nil
	}
	if !s.askedHits {
		return "the emulator does not say which of its faults hit, so nobody knows whether the plugin met what the scenario has. Build the emulator with the version of this harness", nil
	}
	text := func(f contract.Fault) string { data, _ := contract.JSON(f); return string(data) }
	n := 0
	for _, f := range faults {
		if slices.ContainsFunc(s.unhit, func(u contract.Fault) bool { return text(u) == text(f) }) { // the baseline can have others
			n++
		}
	}
	if n == 0 {
		return "", nil
	}
	which := "the fault"
	if len(faults) > 1 {
		which = fmt.Sprintf("%d of the %d faults", n, len(faults))
	}
	return which + " of the scenario hit no call, so nobody knows what the plugin does when one does. A note names it", nil
}

// hasRead says whether a run has called an operation that the plan reads, whatever the answer was.
func hasRead(dir string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, contract.CoverageFile))
	if err != nil {
		return false, err
	}
	coverage, err := contract.ParseCoverageReport(contract.CoverageFile, data)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(coverage.Operations, func(o contract.OperationCoverage) bool { return o.Use == contract.UseRead && o.OK+o.Other > 0 }), nil
}

func calls(n int) string {
	if n == 1 {
		return "a call"
	}
	return fmt.Sprintf("%d calls", n)
}

// calledVendor says whether a run has called the vendor's API, whatever the answer was, or without one.
func calledVendor(dir string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, contract.StateFile))
	if err != nil {
		return false, err
	}
	state, err := contract.ParseRunState(contract.StateFile, data)
	if err != nil {
		return false, err
	}
	return state.Exchanges > 0, nil
}

// agentEnd is how a run of the agent ended.
type agentEnd struct {
	why      string // it failed; empty: it did not
	log      string // where its log is, when it failed
	open     bool   // a call was still open long after, so nobody knows what is missing
	returned bool   // the plugin gave the error that the agent ended with
	skipped  map[string]int
	failed   int  // how often it says that a policy could not be evaluated
	debug    bool // the plugin writes at debug
}

// runAgent runs the agent once. Its configuration has the emulator's credentials, so it is in a folder that nobody else can
// read, and that goes away.
func (c *policyCheck) runAgent(ctx context.Context, s *session, api, dir string, policies []string) (*agentEnd, error) {
	environ, err := s.environ(c.environ, c.keep)
	if err != nil {
		return nil, err
	}
	// The agent takes such variables over its configuration, and one of them could lead it to another API.
	environ = slices.DeleteFunc(environ, func(entry string) bool { return strings.HasPrefix(strings.ToUpper(entry), "CCF_") })
	config, err := c.run.Expand(func(name string) (string, bool) {
		if !contract.IsEmuName(name) {
			return "", false
		}
		i := slices.IndexFunc(environ, func(entry string) bool { return strings.HasPrefix(entry, name+"=") })
		if i < 0 {
			return "", false
		}
		return environ[i][len(name)+1:], true
	})
	if err != nil {
		return nil, usagef("policy check: %w", err)
	}
	private, err := os.MkdirTemp("", "harness-policy-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(private) }()
	plugin := map[string]any{"protocol_version": 2, "source": c.plugin, "policies": policies, "config": config}
	if c.run.PolicyData != nil {
		plugin["policy_data"] = c.run.PolicyData
	}
	if c.run.PolicyBehavior != nil {
		plugin["policy_behavior"] = c.run.PolicyBehavior
	}
	data, err := contract.JSON(map[string]any{"daemon": false, "verbosity": 1, "api": map[string]any{"url": api}, "plugins": map[string]any{c.checks.Plugin: plugin}})
	if err != nil {
		return nil, err
	}
	file := filepath.Join(private, "agent.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return nil, err
	}
	log := &policy.Log{}
	var to io.Writer = log
	if s.level == report.Debug {
		keep, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		masked := &maskedLines{to: keep}
		defer func() { masked.end(); _ = keep.Close() }()
		to = io.MultiWriter(log, masked)
	}
	cmd := exec.CommandContext(ctx, c.agent, "agent", "--config", file)
	cmd.Dir, cmd.Stdout, cmd.Stderr = private, to, to
	cmd.Env = append(environ, "CCF_STATE_DIR="+filepath.Join(private, "state"))
	err = runGroup(cmd, nil)
	out := &agentEnd{skipped: log.Skipped(), failed: log.Failed(), debug: log.Debug()}
	if err != nil {
		out.why = fmt.Sprintf("the agent failed: %v", err)
		exit, ended := errors.AsType[*exec.ExitError](err)
		out.returned = ended && exit.Exited() && log.Returned() // a signal ends it otherwise
		name := filepath.Join(dir, "agent.log")
		if s.level == report.Debug {
			out.log = "Its log is " + name
		} else {
			out.log = "Its log can have values of the vendor's answers in it, so it is not kept: with --log-level debug it is in " + name
		}
	}
	return out, nil
}

// maskedLines writes a log without credentials.
type maskedLines struct {
	to   io.Writer
	rest []byte
}

func (m *maskedLines) Write(p []byte) (int, error) {
	m.rest = append(m.rest, p...)
	if i := bytes.LastIndexByte(m.rest, '\n'); i >= 0 {
		if _, err := io.WriteString(m.to, report.Mask(string(m.rest[:i+1]))); err != nil {
			return 0, err
		}
		m.rest = append(m.rest[:0], m.rest[i+1:]...)
	}
	return len(p), nil
}

func (m *maskedLines) end() { _, _ = io.WriteString(m.to, report.Mask(string(m.rest))) }

// writeCapture keeps what the policies were evaluated with: values, so for the level debug only.
func writeCapture(dir string, c *policy.Capture) error {
	short := func(digest string) string {
		if digest = strings.TrimPrefix(digest, "sha256:"); len(digest) > 16 {
			digest = digest[:16]
		}
		return digest
	}
	type piece struct {
		Policy     string            `json:"policy"`
		State      string            `json:"state"`
		Violations []string          `json:"violations"`
		End        time.Time         `json:"end"`
		Labels     map[string]string `json:"labels"`
		Input      string            `json:"input"`
		Data       string            `json:"data"`
	}
	var list []piece
	written := map[string]bool{}
	keep := func(digest string) (string, error) {
		body, ok := c.Artifacts[digest]
		if !ok {
			return "", nil
		}
		name := "inputs/" + short(digest) + ".json"
		if written[name] {
			return name, nil
		}
		written[name] = true
		return name, files.Write(dir, name, []byte(report.Mask(string(body))), 0o600)
	}
	for _, e := range c.Evidence {
		input, err := keep(e.Input)
		data, dataErr := keep(e.Data)
		if err = errors.Join(err, dataErr); err != nil {
			return err
		}
		list = append(list, piece{e.Package(), e.State, e.Violations, e.End, e.Labels, input, data})
	}
	body, err := contract.JSON(list)
	if err != nil {
		return err
	}
	return files.Write(dir, "evidence.json", []byte(report.Mask(string(body))), 0o600)
}

// say writes the result of one scenario.
func (c *policyCheck) say(name string, v *policy.Verdict, capture *policy.Capture, result *report.Result) {
	line := func(format string, args ...any) {
		fmt.Fprintf(c.stderr, "harness: %s: %s\n", name, said.Show(fmt.Sprintf(format, args...), c.flags.level == report.Debug))
	}
	for _, reason := range result.Reasons {
		line("%s", reason)
	}
	for _, reason := range result.NotJudged {
		line("not judged: %s", reason)
	}
	when := ""
	if v.At != nil {
		when = " at " + v.At.UTC().Format("Mon 2006-01-02T15:04:05Z")
	}
	switch v.Result {
	case contract.AsExpected:
		why := ""
		if v.Detail != "" {
			why = ": " + v.Detail
		}
		if c.flags.level != report.Warn {
			line("%s is %s%s, as expected%s", v.Check, v.Shown, when, why)
		}
	case contract.OtherOutcome:
		if v.Reason == policy.EndedWell {
			line("%s does not count (%s): %s", v.Check, v.Reason, v.Detail)
			break
		}
		if v.Reason != "" {
			line("%s is %s%s, and that does not count (%s): %s", v.Check, v.Shown, when, v.Reason, v.Detail)
			break
		}
		if v.Status > 0 {
			line("%s is %s%s, and nobody could read its data", v.Check, v.Shown, when)
			break
		}
		line("%s is %s%s, and the scenario expects %s", v.Check, v.Shown, when, v.Expected)
	case contract.NoEvidence:
		wants := ""
		if v.Expected == contract.PolicySkipped || v.Expected == contract.PolicyNotSent {
			wants = ", and the scenario expects " + v.Expected
		}
		line("%s gives no evidence%s (%s)%s: %s", v.Check, when, v.Reason, wants, v.Detail)
	default:
		line("%s is not judged (%s): %s", v.Check, v.Reason, v.Detail)
		if capture.Failed > 0 && c.flags.level != report.Debug {
			line("note: with --log-level debug the agent's log is kept, and says which policy it was and why")
		}
	}
	notes := slices.Clone(v.Notes)
	if capture.Large > 0 {
		notes = append(notes, fmt.Sprintf("%d of the inputs and bundles are larger than 16 MiB, which the API refuses unless CCF_ARTIFACT_MAX_BYTES says more. The evidence would then have no input", capture.Large))
	}
	if len(capture.Unknown) > 0 {
		notes = append(notes, fmt.Sprintf("the agent called %d routes of the API that the harness does not play: %s", len(capture.Unknown), said.Value(strings.Join(capture.Unknown, ", ")))+unlessDebug(c.flags.level))
	}
	for _, note := range notes {
		line("note: %s", note)
	}
}

func unlessDebug(level report.Level) string {
	if level == report.Debug {
		return ""
	}
	return ". --log-level debug names them"
}

// debugWarning is how the line about the level debug begins.
const debugWarning = "harness: the log level is debug"

// onceNotes leaves out a note that it has written before: the proxy starts for each scenario, and says the same each time.
type onceNotes struct {
	to   io.Writer
	seen map[string]bool
}

func (o *onceNotes) Write(p []byte) (int, error) {
	line := string(p)
	if strings.HasPrefix(line, debugWarning) { // the folder in it is another one each time, below the first
		line = debugWarning
	}
	if strings.HasPrefix(line, "harness: note: ") || line == debugWarning {
		if o.seen[line] {
			return len(p), nil
		}
		o.seen[line] = true
	}
	return o.to.Write(p)
}

func (c *policyCheck) info(format string, args ...any) {
	if c.flags.level != report.Warn {
		fmt.Fprintf(c.stderr, "harness: "+format+"\n", args...)
	}
}

const agentModule = "github.com/compliance-framework/agent"

// agentVersion is the version of the agent's program, or empty when it is another one, such as a script that starts it.
func agentVersion(file string) string {
	info, err := buildinfo.ReadFile(file)
	if err != nil || info.Main.Path != agentModule {
		return ""
	}
	return info.Main.Version
}

// libraryVersion is the version of the agent's module in a plugin, or empty.
func libraryVersion(file string) string {
	info, err := buildinfo.ReadFile(file)
	if err != nil {
		return ""
	}
	for _, dep := range info.Deps {
		if dep.Path == agentModule {
			if dep.Replace != nil {
				return cmp.Or(dep.Replace.Version, "(devel)")
			}
			return dep.Version
		}
	}
	return ""
}

package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/relay"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// run is one `harness e2e run`.
type run struct {
	Options
	in     *inputs
	rounds [][]*scenario
	id     string // tells this run from others on the same stack
	tag    string // of the images that it builds. It is in the path of a policy in the agent, and so in the id of its evidence
	work   string
	clean  *masker
	api    *api
	emu    *emulator
	turns  []*turn
	notes  []string

	components map[string]component // of the API, by id

	judge     policy.Evaluate   // nil when no scenario has check.at
	artifacts map[string][]byte // of evaluations, by digest
}

// turn is one run of the agent: a round with one configuration of the plugin.
type turn struct {
	round     int
	repeat    bool
	run       contract.PluginRun
	scenarios []*scenario
	id        string // the value of roundLabel, and the name of the proxy's reports

	applied  map[*scenario]bool // whether the emulator has what the scenario writes
	exit     int
	hung     bool           // the agent was stopped, because it did not end
	errors   []string       // the last errors in its log
	log      string         // all of it
	past     []past         // the calls past the proxy that it tells of
	calls    int            // that the proxy had, with the escapes
	wrong    int            // how many there are
	skipped  map[string]int // by package, how often its log says that a policy skipped something
	debug    bool           // the plugin writes at debug, so that the log can say so
	streams  []evidence
	late     map[*scenario]bool // no evidence came in time
	risks    map[*scenario]int  // for a fail scenario whose evidence says so
	gate     *report.Result
	coverage *contract.CoverageReport
	verdicts map[string]contract.Verdict // of each operation, the worst
}

// folder is where the reports of a turn are, under --out.
func (t *turn) folder() string {
	name := fmt.Sprintf("%d-%s", t.round, t.run.Name)
	if t.repeat {
		name += "-repeat"
	}
	return roundsDir + "/" + name
}

// title names a turn for a person.
func (t *turn) title() string {
	title := fmt.Sprintf("round %d, run %s", t.round, t.run.Name)
	if t.repeat {
		title += ", again"
	}
	return title
}

// decides tells whether the turn's configuration can decide a check.
func (t *turn) decides(s *scenario) bool { return !slices.Contains(t.run.Without, s.check.ID) }

// Run does all of it and writes the report. An error is an InputError or a NotJudgedError, and then there is no report.
func Run(ctx context.Context, o Options) (*contract.E2EReport, error) {
	o.Mode = cmp.Or(o.Mode, proxy.ModeEndpoint)
	o.Wait, o.Every, o.Patient = cmp.Or(o.Wait, 180*time.Second), cmp.Or(o.Every, 5*time.Second), cmp.Or(o.Patient, 15*time.Minute)
	in, err := readInputs(ctx, o, time.Now())
	if err == nil {
		err = takeOut(o.Out)
	}
	if _, ok := errors.AsType[*NotJudgedError](err); ok {
		return nil, err
	}
	if err != nil {
		return nil, &InputError{err}
	}
	r := &run{Options: o, in: in, judge: in.judge, artifacts: map[string][]byte{}, rounds: planRounds(in.scenarios), id: strings.ToLower(rand.Text()[:6]), clean: &masker{}, emu: newEmulator(o.EmulatorAdmin)}
	r.tag = "e2e-" + r.id
	r.api = newAPI(o.API, o.Stack.Token, func(token string) { r.clean.add(token) })
	out, err := r.do(ctx)
	if err != nil {
		return nil, &NotJudgedError{errors.New(r.clean.clean(err.Error()))}
	}
	return out, nil
}

// takeOut makes the folder for the reports. One with those of another run is refused: they could pass for this one's.
func takeOut(dir string) error {
	for _, name := range []string{ReportFile, ExpectationsFile, roundsDir, buildDir} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("--out %s has %s of another run. Name a folder that is new or empty", dir, name)
		}
	}
	return os.MkdirAll(dir, 0o755)
}

func (r *run) do(ctx context.Context) (_ *contract.E2EReport, err error) {
	if r.work, err = os.MkdirTemp(r.Work, "e2e-run-"); err != nil {
		return nil, err
	}
	defer func() {
		if r.Keep {
			r.Say("kept: " + r.work + ", with the sources, what was built, and the agent's configurations, which hold the emulator's credentials")
			return
		}
		err = errors.Join(err, os.RemoveAll(r.work))
	}()
	if err := r.clean.addCreds(r.Stack.CredsFile()); err != nil {
		return nil, err
	}
	r.addSecrets()
	r.Versions.Plugin, r.Versions.Policies = commitOf(ctx, r.Plugin), map[string]string{}
	for name, dir := range r.in.policies {
		r.Versions.Policies[name] = commitOf(ctx, dir)
	}
	if err := r.build(ctx); err != nil {
		if broken, ok := errors.AsType[*buildError](err); ok {
			r.Say(broken.Error())
			return r.write(r.notBuilt(broken))
		}
		return nil, err
	}
	data, err := contract.JSON(expectations(r.rounds))
	if err == nil {
		err = files.Write(r.Out, ExpectationsFile, data, 0o644)
	}
	if err != nil {
		return nil, err
	}
	r.Say(fmt.Sprintf("%d checks in %d rounds", len(r.in.manifest.Checks), len(r.rounds)))
	if err := r.Stack.Fresh(ctx); err != nil {
		return nil, fmt.Errorf("a new database for the API: %w", err)
	}
	r.addSecrets()
	if err := r.takeTurns(ctx); err != nil {
		return nil, err
	}
	found, err := r.assert(ctx)
	if err != nil {
		return nil, err
	}
	return r.write(found)
}

func (r *run) addSecrets() {
	if r.Secrets != nil {
		r.clean.add(r.Secrets()...)
	}
}

// note says something that is no failure, here and in the report.
func (r *run) note(text string) {
	r.Say("note: " + text)
	r.notes = append(r.notes, text)
}

func (r *run) build(ctx context.Context) error {
	b := &builder{o: r.Options, work: r.work, tag: r.tag, clean: r.clean, note: r.note}
	name := r.in.manifest.Metadata.Name
	r.Say("building " + name)
	if err := b.plugin(ctx, name, r.Plugin); err != nil {
		return err
	}
	for _, repo := range r.in.manifest.Repos.Policies {
		r.Say("building " + repo.Name)
		if err := b.policies(ctx, repo.Name, r.in.policies[repo.Name]); err != nil {
			return err
		}
	}
	return nil
}

// takeTurns runs every round, and then the first one again. In the end the stack has a proxy that nobody has used and an
// emulator with its baseline, as after `harness env up`.
func (r *run) takeTurns(ctx context.Context) (err error) {
	for i := range len(r.rounds) + 1 {
		round, repeat := i, i == len(r.rounds)
		if repeat {
			round = 0
		}
		for _, p := range r.in.runs {
			if round == 0 || p.EveryRound() {
				t := &turn{round: round + 1, repeat: repeat, run: p, scenarios: r.rounds[round], applied: map[*scenario]bool{}, late: map[*scenario]bool{}, risks: map[*scenario]int{}}
				t.id = r.id + "-" + strings.TrimPrefix(t.folder(), roundsDir+"/")
				r.turns = append(r.turns, t)
			}
		}
	}
	r.noteRuns()
	defer func() {
		after, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
		defer cancel()
		if !r.Keep {
			err = errors.Join(err, r.emu.Reset(after))
		}
		err = errors.Join(err, r.Stack.StartProxy(after, r.id+"-idle", proxy.ModeEndpoint))
	}()
	for _, t := range r.turns {
		if err := r.take(ctx, t); err != nil {
			return fmt.Errorf("%s: %w", t.title(), err)
		}
	}
	r.noteTurns()
	r.noteStops()
	return nil
}

func (r *run) take(ctx context.Context, t *turn) error {
	r.Say(fmt.Sprintf("%s: %s", t.title(), strings.Join(t.names(), ", ")))
	if err := r.seed(ctx, t); err != nil {
		return err
	}
	if err := r.Stack.StartProxy(ctx, t.id, r.Mode); err != nil {
		return err
	}
	ran := r.agent(ctx, t)
	// The proxy ends also after an agent that did not run: another one is going to need its place.
	after, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	reports, err := r.Stack.StopProxy(after)
	if err := errors.Join(ran, err); err != nil {
		return err
	}
	if err := r.readReports(t, reports); err != nil {
		return err
	}
	return r.await(ctx, t)
}

func (t *turn) names() []string {
	out := []string{}
	for _, s := range t.scenarios {
		out = append(out, s.name())
	}
	return out
}

// undecided are those of the scenarios that without leaves out.
func (t *turn) undecided() (out []string) {
	for _, s := range t.scenarios {
		if !t.decides(s) {
			out = append(out, s.name())
		}
	}
	return out
}

// noteRuns says of a configuration what its evidence is no proof of: that it finds anything, when it sees no state that a check
// fails for; and that a policy does so without the values that it was given here.
func (r *run) noteRuns() {
	for _, p := range r.in.runs {
		if keys := slices.Sorted(maps.Keys(p.PolicyData)); len(keys) > 0 {
			r.note(fmt.Sprintf("run %s sets %s in policyData, so the policies were judged with these values. Who installs them has the defaults, or values of their own", p.Name, strings.Join(keys, ", ")))
		}
		if keys := slices.Sorted(maps.Keys(p.PolicyBehavior)); len(keys) > 0 {
			r.note(fmt.Sprintf("run %s sets policyBehavior for %s, so the plugin evaluated these on some of its subjects only. Who installs it has to set the same", p.Name, strings.Join(keys, ", ")))
		}
		if p.EveryRound() {
			continue
		}
		var passes []string
		for _, s := range r.rounds[0] {
			failing := func(o *scenario) bool { return o.check.ID == s.check.ID && o.outcome == fail }
			if s.outcome == pass && !slices.Contains(p.Without, s.check.ID) && !slices.ContainsFunc(r.rounds[0], failing) {
				passes = append(passes, s.check.ID)
			}
		}
		if len(passes) > 0 {
			r.note(fmt.Sprintf("run %s is in the first round only, which has the scenario pass alone of %s. So nothing shows that these can fail with this configuration, also when it sees nothing at all of the vendor. Leave out rounds: first to have it in every round", p.Name, strings.Join(passes, ", ")))
		}
	}
}

// noteTurns gathers what the runs of the agent left to say: errors in the log of one that ended well, and the notes of the
// gate, each once. The log can have values of the vendor's answers, so its lines stay there.
func (r *run) noteTurns() {
	var texts []string
	where := map[string][]string{}
	for _, t := range r.turns {
		if t.exit == 0 && t.wrong > 0 {
			r.note(fmt.Sprintf("%s: the agent ended with 0, and its log has %d lines that tell of an error, see %s/%s", t.title(), t.wrong, t.folder(), agentLog))
		}
		for _, text := range t.gate.Notes {
			if slices.ContainsFunc(r.in.manifest.Emulator.Operations, func(op contract.ManifestOperation) bool { return text == report.NotNeeded(op.ID) }) {
				continue // what counts is whether any of the runs needed it, see stopsEarly
			}
			if where[text] == nil {
				texts = append(texts, text)
			}
			where[text] = append(where[text], t.title())
		}
	}
	var hints []string
	for _, t := range r.turns {
		if hint := r.noWayOut(t); hint != "" && t.exit == 0 && len(t.past) == 0 { // else it stands beside a failure
			if where[hint] == nil {
				hints = append(hints, hint)
			}
			where[hint] = append(where[hint], t.title())
		}
	}
	for _, hint := range hints {
		r.note(hint + " (" + titles(where[hint]) + ")")
	}
	for _, text := range texts {
		r.notes = append(r.notes, text+" ("+titles(where[text])+")") // there can be many, so only the report has them
	}
}

// titles names the first turn of some, and counts the others.
func titles(list []string) string {
	if more := len(list) - 1; more > 0 {
		return fmt.Sprintf("%s, and %d more", list[0], more)
	}
	return list[0]
}

// noteStops says of which operation no run left a list before its end, while the plan has stopsEarly for it.
func (r *run) noteStops() {
	for _, op := range r.in.manifest.Emulator.Operations {
		pages, stopped := false, false
		for _, t := range r.turns {
			if o := t.operation(op.ID); o != nil {
				pages, stopped = pages || report.HadPages(o), stopped || len(o.NextUnasked) > 0
			}
		}
		if op.StopsEarly != "" && pages && !stopped {
			r.note(report.NotNeeded(op.ID))
		}
	}
}

// seed puts the emulator in the state of the round, and looks whether it is there.
func (r *run) seed(ctx context.Context, t *turn) error {
	before := r.emu.older
	if err := r.emu.renew(ctx); err != nil {
		return err
	}
	if r.emu.older && !before {
		r.note("the emulator was built with an older kit, which cannot give a list on several pages that fits on one. So a scenario needs more objects than the plugin asks for on a page")
	}
	for _, s := range t.scenarios {
		if err := r.emu.seed(ctx, s); err != nil {
			return err
		}
	}
	state, err := r.emu.state(ctx)
	if err != nil {
		return err
	}
	// What a scenario says with $ago goes by the hour, which can change in between.
	now := time.Now()
	for _, s := range t.scenarios {
		for _, at := range []time.Time{now, now.Add(-time.Minute), now.Add(time.Minute)} { // the emulator's clock can be ahead
			writes, err := r.in.places.Writes(s.file, s.data, at)
			if err != nil {
				return err
			}
			t.applied[s] = t.applied[s] || !slices.ContainsFunc(writes, func(w kit.Write) bool { return !w.Holds(state) })
		}
	}
	return nil
}

// agent runs the agent once. That it ends with an error is a finding, and no error here.
func (r *run) agent(ctx context.Context, t *turn) error {
	config, err := r.agentConfig(ctx, t)
	if err != nil {
		return err
	}
	name := filepath.Join(r.work, t.id+".yml")
	if err := os.WriteFile(name, config, 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(r.Out, t.folder()), 0o755); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(r.Out, t.folder(), agentLog))
	if err != nil {
		return err
	}
	var said bytes.Buffer
	skips := &policy.Log{}
	log := r.clean.writer(io.MultiWriter(f, &said, skips))
	limited, cancel := context.WithTimeout(ctx, r.Patient)
	defer cancel()
	t.exit, err = r.Stack.RunAgent(limited, name, log)
	if ctx.Err() == nil && errors.Is(limited.Err(), context.DeadlineExceeded) {
		t.hung, t.exit, err = true, -1, nil
	}
	err = errors.Join(err, log.Close(), f.Close())
	if err != nil {
		return fmt.Errorf("the agent did not run: %w", err)
	}
	t.skipped, t.debug = skips.Skipped(), skips.Debug()
	if _, more, found := strings.Cut(said.String(), relay.Behind); found { // no finding: the plugin did nothing wrong
		why, _, _ := strings.Cut(more, "\n")
		return fmt.Errorf("the clock of the API is behind that of the agent%s. Nothing is judged: run it again. The log is %s/%s", why, t.folder(), agentLog)
	}
	t.errors, t.wrong = lastErrors(said.String())
	t.log = said.String()
	if _, more, found := strings.Cut(t.log, relay.Waited); found { // of no weight, but else nobody knows that it was so
		what, _, _ := strings.Cut(more, "\n")
		r.notes = append(r.notes, fmt.Sprintf("%s: the clock of the API was behind that of the agent%s. The run is as good as any", t.title(), what))
	}
	for _, line := range t.errors {
		if strings.Contains(line, "Error downloading plugins") || strings.Contains(line, "Error downloading policies") {
			return fmt.Errorf("the agent could not get what was built from the registry, see %s/%s", t.folder(), agentLog)
		}
	}
	return nil
}

// agentConfig is the configuration around that of the plugin.
func (r *run) agentConfig(ctx context.Context, t *turn) ([]byte, error) {
	registry, err := r.AgentRegistry(ctx)
	if err != nil {
		return nil, err
	}
	api, err := r.AgentAPI(ctx)
	if err != nil {
		return nil, err
	}
	variables, err := r.Stack.AgentVariables(r.Mode)
	if err != nil {
		return nil, err
	}
	config, err := t.run.Expand(func(name string) (string, bool) { v, ok := variables[name]; return v, ok })
	if err != nil {
		return nil, fmt.Errorf("e2e/plugin.yaml: %w", err)
	}
	name := r.in.manifest.Metadata.Name
	policies := []string{}
	for _, repo := range r.in.manifest.Repos.Policies {
		policies = append(policies, registry+"/"+repo.Name+":"+r.tag)
	}
	plugin := map[string]any{
		"protocol_version": 2, "source": registry + "/" + name + ":" + r.tag, "policies": policies, "config": config,
		"labels": map[string]string{runLabel: t.run.Name, roundLabel: t.id},
	}
	if t.run.PolicyData != nil {
		plugin["policy_data"] = t.run.PolicyData
	}
	if t.run.PolicyBehavior != nil {
		plugin["policy_behavior"] = t.run.PolicyBehavior
	}
	all := map[string]any{"daemon": false, "api": map[string]any{"url": api}, "plugins": map[string]any{name: plugin}}
	if r.judge != nil {
		all["verbosity"] = 1 // else its log has no word of what a policy skips
	}
	return contract.JSON(all) // which is YAML too, and keeps the numbers of policyData
}

// lastErrors gives the last lines of a log that tell of an error, cut to a length that a report can have, and how many there
// are.
func lastErrors(log string) (last []string, all int) {
	out := []string{}
	for line := range strings.Lines(log) {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "[ERROR]") || strings.HasPrefix(line, "Error:") || strings.HasPrefix(line, "panic:") {
			if len(line) > 500 {
				line = strings.ToValidUTF8(line[:500], "") + "..."
			}
			out = append(out, line)
		}
	}
	return out[max(0, len(out)-3):], len(out)
}

// What Go says of a call that did not get to a proxy. One that a proxy has looks up no name of the vendor's and dials no address of
// its own, and an error on the way to the proxy begins with proxyconnect. A log can have the quotes escaped.
var (
	looked = regexp.MustCompile(`dial (?:tcp|udp)[46]?: lookup ([\w.-]+)|\blookup ([\w.-]+)(?: on \S+)?: (?:no such host|server misbehaving|[^"\n]*(?:i/o timeout|unreachable|connection refused))`)
	dialed = regexp.MustCompile(`https?://([\w.-]+)[^\s"\\]*\\*": dial (?:tcp|udp)[46]? [\[\d]`)
	// The client had less patience than its connection. The same comes of a slow answer of the proxy.
	waited = regexp.MustCompile(`https?://([\w.-]+)[^\s"\\]*\\*": [^"\n]*\(Client\.Timeout exceeded while awaiting headers\)`)
)

// slow is more than an answer of the emulator takes.
const slow = 500 * time.Millisecond

// past is a host of the vendor that a client wanted to reach by itself.
type past struct {
	host    string
	guessed bool // from a time-out alone, for which nothing at the proxy is a reason
}

// pastTheProxy gives the hosts of the vendor that a client went to past the proxy, by the errors in the log of the agent. The host
// is the one in the error itself: a line can name others.
func pastTheProxy(log string, vendor []string, records []*contract.Record) (out []past) {
	add := func(re *regexp.Regexp, guessed bool) {
		for _, found := range re.FindAllStringSubmatch(log, -1) {
			host := strings.ToLower(strings.TrimSuffix(strings.Join(found[1:], ""), "."))
			if slices.Contains(vendor, host) && !slices.ContainsFunc(out, func(p past) bool { return p.host == host }) && (!guessed || !slices.ContainsFunc(records, func(r *contract.Record) bool { return r.Request.Host == host && keepsWaiting(r) })) {
				out = append(out, past{host, guessed})
			}
		}
	}
	add(looked, false)
	add(dialed, false)
	add(waited, true)
	return out
}

// keepsWaiting tells whether a client can have run out of patience over an exchange: it took long or had no answer, or its answer
// is one after which a client waits and asks again.
func keepsWaiting(r *contract.Record) bool {
	if r.Error != "" || r.Response == nil || r.DurationMs >= slow.Milliseconds() {
		return true
	}
	return r.Response.Status == http.StatusForbidden || r.Response.Status == http.StatusTooManyRequests || r.Response.Status >= 500
}

// theWay is what a client has to do to come to the proxy.
func (r *run) theWay() string {
	if r.Mode == proxy.ModeForward {
		return "has to take the proxy in HTTPS_PROXY, as http.ProxyFromEnvironment does"
	}
	return "has to use ${EMU_URL}, or with --mode forward the proxy in HTTPS_PROXY"
}

// wentPast says what is behind an error that a client had past the proxy. All that it sees is a time-out or an address that is
// not there, which says nothing of the reason.
func (r *run) wentPast(p past) string {
	if p.guessed {
		return "A client of the plugin got no answer from " + p.host + " in its time, and the proxy has no slow one. The agent's container has no way out to the internet, so it seems that the client went there by itself: it " + r.theWay()
	}
	return "A client of the plugin wanted to reach " + p.host + " by itself, and the agent's container has no way out to the internet: it " + r.theWay()
}

// noWayOut is that for a turn, or what to look at when the proxy had no call at all.
func (r *run) noWayOut(t *turn) string {
	switch {
	case len(t.past) > 0:
		return r.wentPast(t.past[0])
	case t.calls == 0:
		return "No call came to the proxy, and the agent's container has no way out to the internet. When the plugin did call the vendor, its client " + r.theWay()
	}
	return ""
}

// readReports keeps the proxy's reports of a turn, and judges them.
func (r *run) readReports(t *turn, from string) error {
	to := filepath.Join(r.Out, t.folder())
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			if err := copyFile(filepath.Join(from, e.Name()), filepath.Join(to, e.Name())); err != nil {
				return err
			}
		}
	}
	gate, err := report.NewGate("bar", "read")
	if err != nil {
		return err
	}
	if t.gate, err = gate.Judge(to); err != nil {
		return err
	}
	if len(t.gate.NotJudged) > 0 {
		return errors.New(strings.Join(t.gate.NotJudged, "; "))
	}
	data, err := files.Read(os.DirFS(to), contract.CoverageFile)
	if err != nil {
		return err
	}
	if t.coverage, err = contract.ParseCoverageReport(contract.CoverageFile, data); err != nil {
		return err
	}
	records, err := report.Records(to)
	if err != nil {
		return err
	}
	t.calls, t.past, t.log = len(records), pastTheProxy(t.log, r.in.hosts.Hosts(), records), ""
	for _, c := range t.gate.Causes {
		if c.Word == report.ByEscape {
			t.calls++
		}
	}
	order := append(contract.FailingVerdicts(), contract.OK)
	t.verdicts = map[string]contract.Verdict{}
	for _, rec := range records {
		if old, there := t.verdicts[rec.Op]; rec.Op != "" && rec.Verdict != "" && (!there || slices.Index(order, rec.Verdict) < slices.Index(order, old)) {
			t.verdicts[rec.Op] = rec.Verdict
		}
	}
	return nil
}

// await waits for the evidence of a turn and for the risks of the checks that fail in it. The risks come before the next
// turn, because evidence that is satisfied takes a risk away again.
func (r *run) await(ctx context.Context, t *turn) error {
	labels := map[string]string{runLabel: t.run.Name, roundLabel: t.id}
	missing := func() (out []*scenario) {
		for _, s := range t.scenarios {
			if t.decides(s) && t.newest(s) == nil {
				out = append(out, s)
			}
		}
		return out
	}
	err := r.until(ctx, func() (done bool, err error) {
		if t.exit != 0 { // it has sent what it could, and a wait would only make the run longer
			done = true
		}
		if t.streams, err = r.search(ctx, labels); err != nil {
			return false, err
		}
		return done || len(missing()) == 0, nil
	})
	if err != nil {
		return err
	}
	for _, s := range missing() {
		t.late[s] = true
	}
	return r.until(ctx, func() (done bool, err error) {
		done = true
		for _, s := range t.scenarios {
			if e := t.newest(s); s.outcome == fail && t.decides(s) && e != nil && e.Status.State == notSatisfied && t.risks[s] == 0 {
				if t.risks[s], err = r.api.risks(ctx, e.ID); err != nil {
					return false, err
				}
				done = done && t.risks[s] > 0
			}
		}
		return done, nil
	})
}

// newest gives an evidence of the check for the scenario's subject, as the search found it.
func (t *turn) newest(s *scenario) *evidence {
	i := slices.IndexFunc(t.streams, s.isFor)
	if i < 0 {
		return nil
	}
	return &t.streams[i]
}

// search asks the API for evidence, with the components that it is about.
func (r *run) search(ctx context.Context, labels map[string]string) ([]evidence, error) {
	list, err := r.api.search(ctx, labels)
	if err != nil {
		return nil, err
	}
	asked := false
	for i := range list {
		if list[i].Subjects == nil {
			continue
		}
		for _, s := range *list[i].Subjects {
			if _, known := r.components[s.UUID]; !known && !asked {
				asked, r.components = true, map[string]component{}
				all, err := r.api.components(ctx)
				if err != nil {
					return nil, err
				}
				for _, c := range all {
					r.components[c.UUID] = c
				}
			}
			if c, known := r.components[s.UUID]; known {
				list[i].about = append(list[i].about, c)
			}
		}
	}
	return list, nil
}

// isFor tells whether an evidence is that of the scenario's check for its subject. The labels alone do not say it: evidence of a
// repository has the label of its organization too. What the API took it for does, and when it took it for nothing, the
// identity labels of the other subject types of the plan.
func (s *scenario) isFor(e evidence) bool {
	subject := s.doc.Check.Subject
	if e.label(policyLabel) != s.check.PolicyPackage() || !e.has(subject) {
		return false
	}
	if len(e.about) > 0 {
		return e.isAbout(subject) && !slices.ContainsFunc(e.about, func(c component) bool { return c.isWithin(subject) })
	}
	return !slices.ContainsFunc(s.wider, func(names []string) bool { return contract.HasLabels(e.label, names) })
}

// isOfType tells whether an evidence is about a subject of a type, whichever it is, by the same rules.
func (in *inputs) isOfType(e evidence, subject contract.Subject) bool {
	if len(e.about) > 0 {
		return slices.ContainsFunc(e.about, func(c component) bool {
			return c.names(subject.IdentityLabels) && len(c.Identity) == len(subject.IdentityLabels)
		}) &&
			!slices.ContainsFunc(e.about, func(c component) bool {
				return c.names(subject.IdentityLabels) && len(c.Identity) > len(subject.IdentityLabels)
			})
	}
	has := func(names []string) bool { return contract.HasLabels(e.label, names) }
	return has(subject.IdentityLabels) && !slices.ContainsFunc(in.widerThan(subject), has)
}

// names tells whether a component has all of these identity labels.
func (c component) names(labels []string) bool {
	has := map[string]bool{}
	for _, l := range c.Identity {
		has[strings.ToLower(strings.TrimSpace(l.Key))] = true
	}
	return !slices.ContainsFunc(labels, func(name string) bool { return !has[strings.ToLower(name)] })
}

func (e evidence) isAbout(subject map[string]string) bool {
	return slices.ContainsFunc(e.about, func(c component) bool { return c.is(subject) })
}

// until asks again until it is done, or until the time for it is over.
func (r *run) until(ctx context.Context, ask func() (done bool, err error)) error {
	for end := time.Now().Add(r.Wait); ; {
		done, err := ask()
		if err != nil || done || !time.Now().Add(r.Every).Before(end) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.Every):
		}
	}
}

func (r *run) write(out *contract.E2EReport) (*contract.E2EReport, error) {
	out.Notes = r.notes
	data, err := contract.JSON(out)
	if err != nil {
		return nil, err
	}
	return out, files.Write(r.Out, ReportFile, data, 0o644)
}

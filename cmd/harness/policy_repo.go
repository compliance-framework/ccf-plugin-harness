package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
	"github.com/compliance-framework/ccf-plugin-harness/policyrepo"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// policyRepo is a checkout of a policy repo beside one of its plugin, for the two commands that an author of policies has.
type policyRepo struct {
	env
	dir, plugin, policies string // absolute, the last one relative to dir
	repo                  *policyrepo.Repo
}

func (p *policyRepo) define(fs *flag.FlagSet) {
	fs.StringVar(&p.dir, "repo", ".", "the checkout of the policy repo")
	fs.StringVar(&p.plugin, "plugin", "", "a checkout of the plugin's repo, with emulator/ and e2e/plugin.yaml, at the version that scenarios/plugin.yaml of the policy repo names")
	fs.StringVar(&p.policies, "policies", "policies", "the folder of --repo with the policies")
}

func (p *policyRepo) emulator() string { return filepath.Join(p.plugin, emulatorDir) }

// open reads the repo. A policy that cannot be read is a problem of its author, and is said as one: wrong is then true.
func (p *policyRepo) open(ctx context.Context) (wrong bool, err error) {
	for _, dir := range []*string{&p.dir, &p.plugin} {
		if *dir, err = filepath.Abs(*dir); err != nil {
			return false, err
		}
	}
	bundle, err := policy.Archive(filepath.Join(p.dir, p.policies))
	if err != nil {
		return false, usagef("--policies: %w", err)
	}
	ev, err := p.evaluatorOrBuild(ctx)
	if err != nil {
		return false, err
	}
	p.harnessPolicy = ev.path
	resp, err := ev.evaluate(ctx, &policy.Request{Protocol: policy.Protocol, Bundles: map[string][]byte{"b": bundle}, Documents: map[string]json.RawMessage{}, Evaluations: []policy.Evaluation{}})
	if err != nil {
		return false, &exitError{code: exitInfra, err: fmt.Errorf("%s: %w", policy.Program, err)}
	}
	read := resp.Bundles["b"]
	if at := read.Problem; at != nil {
		p.say([]policyrepo.Problem{{File: filepath.ToSlash(filepath.Join(p.policies, at.File)), Line: at.Row, Text: at.Code + ": " + at.Message}})
		return true, nil
	}
	p.repo, err = policyrepo.Open(p.dir, p.policies, read.Sources)
	if err != nil {
		return false, err
	}
	data, err := files.Read(os.DirFS(p.emulator()), contract.ScopeFile)
	if err != nil {
		return false, usagef("--plugin: %s has no emulator, which these scenarios need: %w", p.plugin, err)
	}
	scope, err := contract.ParseScope(contract.ScopeFile, data)
	if err != nil {
		return false, err
	}
	if scope.Plugin != p.repo.Checks.Plugin {
		return false, usagef("--plugin: is a checkout of %s, and %s names %s", scope.Plugin, contract.ChecksFile, p.repo.Checks.Plugin)
	}
	return false, nil
}

// say writes problems. In a workflow of GitHub they are annotations, which stand at the file in the pull request.
func (p *policyRepo) say(list []policyrepo.Problem) {
	for _, one := range list {
		if p.getenv("GITHUB_ACTIONS") != "true" {
			fmt.Fprintln(p.stderr, "harness:", one)
			continue
		}
		at := "file=" + inProperty(one.File)
		if one.Line > 0 {
			at += fmt.Sprintf(",line=%d", one.Line)
		}
		fmt.Fprintf(p.stderr, "::error %s::%s\n", at, inMessage(one.String()))
	}
}

// inMessage and inProperty write a text as the workflow commands of GitHub want it.
func inMessage(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func inProperty(s string) string {
	return strings.NewReplacer(":", "%3A", ",", "%2C").Replace(inMessage(s))
}

func runInitScenarios(e env, args []string) error {
	fs := flag.NewFlagSet("init scenarios", flag.ContinueOnError)
	p := &policyRepo{env: e}
	p.define(fs)
	subject := fs.String("subject", "", "what a new policy is about, one of the subject types in scenarios/checks.json. It is needed when there are several")
	names, err := e.parseFiles(fs, args, "repo", "plugin")
	if err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	if wrong, err := p.open(ctx); err != nil || wrong {
		return cmp.Or[error](err, &exitError{code: exitGate})
	}
	which, err := p.repo.Select(names)
	if err != nil {
		return usagef("init scenarios: %w", err)
	}
	vendor, err := policyrepo.VendorOf(os.DirFS(p.emulator()))
	if err != nil {
		return err
	}
	done, err := p.repo.Create(which, vendor, *subject)
	if err != nil {
		return err
	}
	for _, id := range done.Listed {
		fmt.Fprintf(e.stderr, "harness: brought %s up to date for %s\n", contract.ChecksFile, id)
	}
	for _, file := range done.Files {
		fmt.Fprintf(e.stderr, "harness: wrote %s\n", file)
	}
	switch {
	case len(done.Files) > 0:
		id := ""
		if ids := checksOf(done.Files); len(ids) == 1 {
			id = ids[0]
		}
		fmt.Fprintf(e.stderr, "harness: next, write what each %s asks for, and run `%s`\n", policyrepo.Marker, p.repo.HowToTest(id))
	case len(done.Listed) == 0:
		fmt.Fprintln(e.stderr, "harness: nothing is missing")
	}
	return nil
}

// checksOf are the names of the folders that some files are in.
func checksOf(list []string) (out []string) {
	for _, file := range list {
		if name := filepath.Base(filepath.Dir(file)); !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

func runPolicyTest(e env, args []string) error {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	p := &policyRepo{env: e}
	p.define(fs)
	agent := fs.String("agent", "", "the program of the CCF agent (default: it is built, at the version that the plugin's go.mod has)")
	out := fs.String("out", "", "the folder for the reports, which has none yet (default: they are kept in a temporary folder when something fails)")
	var level report.Level
	levelFlag(fs, &level)
	names, err := e.parseFiles(fs, args, "repo", "plugin")
	if err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	p.ctx = ctx
	if wrong, err := p.open(ctx); err != nil || wrong {
		return cmp.Or[error](err, &exitError{code: exitGate})
	}
	which, err := p.repo.Select(names)
	if err != nil {
		return usagef("policy test: %w", err)
	}
	if len(which) == 0 {
		return usagef("policy test: %s has no policy that an agent evaluates", filepath.Join(p.dir, p.policies))
	}
	contractDir := os.DirFS(p.emulator())
	problems, err := p.repo.Problems(which, len(names) == 0, func(name string, data []byte) error { return kit.CheckScenario(contractDir, name, data) })
	if err != nil {
		return err
	}
	config, err := readFile(filepath.Join(p.plugin, "e2e", "plugin.yaml"), contract.ParsePluginE2E)
	if err != nil {
		return err
	}
	groups, more, err := p.groups(config, which)
	if err != nil {
		return err
	}
	if problems = append(problems, more...); len(problems) > 0 { // no time is spent on a run before all is there
		p.say(problems)
		return &exitError{code: exitGate, err: fmt.Errorf("nothing was run before this is right: %d to do", len(problems))}
	}
	private, err := os.MkdirTemp("", "harness-test-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(private) }()
	kept := *out == ""
	if kept {
		if *out, err = os.MkdirTemp("", "harness-policy-test-"); err != nil {
			return err
		}
	}
	p.reportsGo = kept
	err = p.test(ctx, private, *out, *agent, level, config.Emulator, groups)
	if kept && err == nil {
		return os.RemoveAll(*out)
	}
	if kept {
		fmt.Fprintln(e.stderr, "harness: the reports are in", *out)
	}
	return err
}

// group is the scenarios that go to one configuration of the plugin.
type group struct {
	run   string
	files []string // relative to the repo
}

// groups finds the configuration for each check. A scenario runs once: that every way to sign in works is for the plugin's own tests.
func (p *policyRepo) groups(config *contract.PluginE2E, which []policyrepo.Policy) ([]group, []policyrepo.Problem, error) {
	var out []group
	var problems []policyrepo.Problem
	for _, one := range which {
		run, err := p.repo.RunOf(one.ID, config)
		if err != nil {
			problems = append(problems, policyrepo.Problem{File: one.File, Text: err.Error()})
			continue
		}
		list, err := p.repo.Scenarios(one)
		if err != nil {
			return nil, nil, err
		}
		i := slices.IndexFunc(out, func(g group) bool { return g.run == run.Name })
		if i < 0 {
			i = len(out)
			out = append(out, group{run: run.Name})
		}
		out[i].files = append(out[i].files, list...)
	}
	return out, problems, nil
}

// test builds the programs, starts the emulator and has harness policy check look at each group. main is the folder of the
// emulator's main program in the plugin's repo, or empty for the one of emulator/.
func (p *policyRepo) test(ctx context.Context, private, out, agent string, level report.Level, main string, groups []group) error {
	if level != report.Warn {
		fmt.Fprintf(p.stderr, "harness: building %s, its emulator and the agent. The first time takes longer\n", p.repo.Checks.Plugin)
	}
	plugin, emulator := filepath.Join(private, "plugin"), filepath.Join(private, "emulator")
	jobs := []func() error{
		func() error {
			_, err := p.goRun(ctx, p.plugin, nil, "build", "-o", plugin, ".")
			return err
		},
		func() error {
			if err := p.specTool(p.emulator(), "").Fetch(ctx); err != nil { // the emulator embeds every subset
				return disagreed(err)
			}
			return p.buildEmulatorOf(ctx, main, emulator)
		},
	}
	if agent == "" {
		jobs = append(jobs, func() (err error) {
			agent, err = p.buildAgent(ctx)
			return err
		})
	}
	wrong := make([]error, len(jobs))
	var building sync.WaitGroup
	for i, job := range jobs {
		building.Go(func() { wrong[i] = job() })
	}
	building.Wait()
	if err := errors.Join(wrong...); err != nil {
		return usagef("policy test: %w", err)
	}

	address, err := unusedAddress()
	if err != nil {
		return err
	}
	creds := filepath.Join(private, "creds.json")
	running, end := context.WithCancel(context.WithoutCancel(ctx)) // it ends after the last run, which still needs it
	log, err := os.Create(filepath.Join(private, "emulator.log"))
	if err != nil {
		end()
		return err
	}
	program := exec.CommandContext(running, emulator, "--listen", address, "--creds-out", creds)
	program.Stdout, program.Stderr = log, log
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = runGroup(program, nil) // it is stopped below; when it ends before that, its log says why
	}()
	defer func() {
		end()
		<-ended
		_ = log.Close()
	}()

	worst := 0
	for _, g := range groups {
		to := out
		if len(groups) > 1 {
			to = filepath.Join(out, g.run)
			if err := os.MkdirAll(to, 0o755); err != nil {
				return err
			}
		}
		args := []string{"--contract", p.emulator(), "--upstream", "http://" + address, "--creds", creds, "--checks", filepath.Join(p.dir, contract.ChecksFile), "--agent", agent, "--plugin", plugin,
			"--policies", filepath.Join(p.dir, p.policies), "--config", filepath.Join(p.plugin, "e2e", "plugin.yaml"), "--run", g.run, "--out", to, "--log-level", level.String()}
		if fixed, err := p.fixedAddress(g.run); err != nil {
			return err
		} else if fixed {
			args = append(args, "--mode", "forward")
		}
		for _, file := range g.files {
			args = append(args, filepath.Join(p.dir, filepath.FromSlash(file)))
		}
		e := p.env
		e.ctx, e.namesFrom, e.over, e.otherStatuses = ctx, p.dir, p.repo.Plugin, true
		err := runPolicyCheck(e, args)
		if err != nil && err.Error() != "" {
			fmt.Fprintln(p.stderr, "harness:", err)
			if text, readErr := os.ReadFile(log.Name()); readErr == nil && exitCode(err) == exitInfra {
				_, _ = p.stderr.Write(text)
			}
		}
		if err != nil {
			worst = worse(worst, exitCode(err))
		}
		if err := p.advise(to, level); err != nil {
			return err
		}
	}
	if worst > 0 {
		return &exitError{code: worst}
	}
	return nil
}

// buildEmulatorOf builds the emulator that e2e/plugin.yaml names, or the one of emulator/ when it names none.
func (p *policyRepo) buildEmulatorOf(ctx context.Context, main, binary string) error {
	if main == "" {
		return p.buildEmulator(ctx, p.emulator(), binary)
	}
	if _, err := p.goRun(ctx, filepath.Join(p.plugin, filepath.FromSlash(main)), nil, "build", "-o", binary, "."); err != nil {
		return fmt.Errorf("e2e/plugin.yaml: emulator: %s does not build: %w", main, err)
	}
	return nil
}

// unusedAddress gives an address of this machine that nobody has now. An emulator of an older kit does not say which one it took.
func unusedAddress() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	return l.Addr().String(), l.Close()
}

// worse gives the exit code that counts of two runs: one that says something is wrong with a file comes first, and then one that
// nobody could judge.
func worse(a, b int) int {
	for _, code := range []int{exitUsage, exitInfra, exitGate} {
		if a == code || b == code {
			return code
		}
	}
	return max(a, b)
}

// fixedAddress tells whether a run of the plugin takes no address of the emulator, so that the plugin has the vendor's in its code.
func (p *policyRepo) fixedAddress(name string) (bool, error) {
	config, err := readFile(filepath.Join(p.plugin, "e2e", "plugin.yaml"), contract.ParsePluginE2E)
	if err != nil {
		return false, err
	}
	for _, run := range config.Runs {
		for _, value := range run.Config {
			if run.Name == name && (strings.Contains(value, "${EMU_URL}") || strings.Contains(value, "${EMU_GRAPHQL_URL}") || strings.Contains(value, "${EMU_GRPC_ENDPOINT}")) {
				return false, nil
			}
		}
	}
	return true, nil
}

// advise says of each scenario that is not as expected what its author can do about it.
func (p *policyRepo) advise(out string, level report.Level) error {
	data, err := files.Read(os.DirFS(out), contract.PolicyReportFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil // there was no run, and why has been said
	}
	if err != nil {
		return err
	}
	r, err := contract.ParsePolicyReport(contract.PolicyReportFile, data)
	if err != nil {
		return err
	}
	var problems []policyrepo.Problem
	for _, s := range r.Scenarios {
		if s.Result == contract.AsExpected {
			continue
		}
		text := policyrepo.Advice(s)
		inputs := filepath.Join(out, s.Reports, "inputs")
		if _, err := os.Stat(inputs); err == nil {
			text += ". The input that the policies got is in " + inputs
		} else if level != report.Debug && p.getenv("GITHUB_ACTIONS") != "true" {
			text += ". With --log-level debug the input that the policies got is kept too"
		}
		problems = append(problems, policyrepo.Problem{File: s.Scenario, Text: text})
	}
	p.say(problems)
	return nil
}

// evaluatorOrBuild finds harness-policy as harness policy check does, or builds the one of this version. An author of policies has
// harness by `go tool` in the plugin's emulator, and that brings harness alone.
func (e env) evaluatorOrBuild(ctx context.Context) (*evaluator, error) {
	found, err := e.findEvaluator(ctx)
	if err == nil {
		return found, nil
	}
	info, _ := debug.ReadBuildInfo()
	own := version
	if own == "" && info != nil {
		own = info.Main.Version
	}
	commit, commitErr := e.commitOfVersion(ctx, own)
	if commitErr != nil {
		return nil, fmt.Errorf("%w. It cannot be built either: %w", err, commitErr)
	}
	flags := ""
	if release := evaluatorRelease(version, info); release != "" {
		flags = "-X main.version=" + release // of a commit go would name another version
	}
	built, err := e.install(ctx, policy.Program, own, harnessModule+"/policycheck/harness-policy@"+commit, flags)
	if err != nil {
		return nil, err
	}
	e.harnessPolicy = built
	return e.findEvaluator(ctx)
}

var pseudoVersion = regexp.MustCompile(`^v[0-9][0-9A-Za-z.-]*[.-][0-9]{14}-([0-9a-f]{12})$`)

// commitOfVersion finds the commit of a version of the harness. The evaluator is a module of its own in the same repo, and has no
// versions, but every commit can be named.
func (e env) commitOfVersion(ctx context.Context, own string) (string, error) {
	if m := pseudoVersion.FindStringSubmatch(own); m != nil {
		return m[1], nil
	}
	if !releases.MatchString(own) {
		return "", errors.New("this harness is of no release and of no commit that was pushed")
	}
	out, err := e.goRun(ctx, os.TempDir(), nil, "mod", "download", "-json", harnessModule+"@"+own)
	if err != nil {
		return "", err
	}
	var about struct{ Origin struct{ Hash string } }
	if err := json.Unmarshal(out, &about); err != nil || about.Origin.Hash == "" {
		return "", fmt.Errorf("go does not say which commit %s is", own)
	}
	return about.Origin.Hash, nil
}

// buildAgent builds the agent at the version of its library in the plugin, so that both speak one protocol.
func (p *policyRepo) buildAgent(ctx context.Context) (string, error) {
	out, err := p.goRun(ctx, p.plugin, nil, "list", "-m", "-f", "{{.Version}}", agentModule)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return "", fmt.Errorf("go.mod of the plugin has no version of %s: give --agent", agentModule)
	}
	return p.install(ctx, "agent", v, agentModule+"@"+v, "")
}

// install builds a program of a module once for each version, and keeps it in the user's cache.
func (e env) install(ctx context.Context, name, version, pkg, ldflags string) (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "ccf-plugin-harness")
	target := filepath.Join(dir, name+"-"+version)
	if _, err := exec.LookPath(target); err == nil {
		return target, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	to, err := os.MkdirTemp(dir, ".build-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(to) }()
	fmt.Fprintf(e.stderr, "harness: building %s %s, once for this version\n", name, version)
	args := []string{"install"}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	if _, err := e.goRun(ctx, to, []string{"GOBIN=" + to}, append(args, pkg)...); err != nil {
		return "", err
	}
	return target, os.Rename(filepath.Join(to, name), target) // another run can have been faster, and wrote the same
}

// goRun runs go in a folder, and gives what it wrote to its standard output.
func (e env) goRun(ctx context.Context, dir string, environ []string, args ...string) ([]byte, error) {
	var out, wrong strings.Builder
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, append(slices.Clone(e.environ), environ...), &out, &wrong
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, strings.TrimSpace(wrong.String()+out.String()))
	}
	return []byte(out.String()), nil
}

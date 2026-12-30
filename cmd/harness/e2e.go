package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
)

// folders is a flag that can be there more than once.
type folders []string

func (f *folders) String() string { return strings.Join(*f, " ") }

func (f *folders) Set(value string) error {
	if value == "" {
		return errors.New("is empty")
	}
	*f = append(*f, value)
	return nil
}

func runE2E(e env, args []string) error {
	fs := flag.NewFlagSet("e2e run", flag.ContinueOnError)
	var o e2e.Options
	var policies folders
	root := rootFlag(fs)
	fs.StringVar(&o.Manifest, "manifest", "", "the plan of the plugin, a scope.yaml")
	fs.StringVar(&o.Plugin, "plugin", "", "the folder of the plugin's repo, with e2e/plugin.yaml")
	fs.Var(&policies, "policies", "the folder of a policy repo of the plan, once for each. The name of the folder is the repo's; NAME=DIR says another")
	fs.StringVar(&o.Out, "out", "", "the folder for expectations.json, e2e-report.json, the logs and the reports of each round")
	fs.StringVar(&o.Mode, "mode", proxy.ModeEndpoint, "how the plugin finds the vendor. endpoint: at ${EMU_URL} of e2e/plugin.yaml, and a call to any other address is an escape. forward: at the vendor's own address, for a plugin that has it fixed in its code; the hosts of harness.yaml are answered there, and any other is an escape")
	fs.BoolVar(&o.Keep, "keep", false, "leave what was built, the configurations of the agent, and the state of the emulator after the last round")
	fs.DurationVar(&o.Wait, "wait", 0, "how long evidence and risks have to arrive after the agent has ended (default 3m)")
	fs.DurationVar(&o.Patient, "agent-timeout", 0, "how long one run of the agent may take (default 15m)")
	if err := e.parse(fs, args, "root", "manifest", "plugin", "policies", "out"); err != nil {
		return err
	}
	if o.Wait < 0 || o.Patient < 0 {
		return usagef("e2e run: --wait and --agent-timeout cannot be negative")
	}
	if o.Mode != proxy.ModeEndpoint && o.Mode != proxy.ModeForward {
		return usagef("e2e run: --mode is %s or %s", proxy.ModeEndpoint, proxy.ModeForward)
	}
	ctx, stop := e.untilEnded()
	defer stop()
	// Before Open: another run that is about to end gives the stack other credentials.
	release, err := stack.Lock(*root, fmt.Sprintf("harness e2e run --out %s, which is process %d, since %s", o.Out, os.Getpid(), time.Now().Format(time.TimeOnly)))
	if err == nil {
		defer func() { _ = release() }()
	} else if !errors.Is(err, os.ErrNotExist) { // without a folder there is no stack, and Open says how to get one
		return &exitError{code: exitInfra, err: fmt.Errorf("e2e run: %w", err)}
	}
	s, err := stack.Open(ctx, *root)
	if err != nil {
		return &exitError{code: exitInfra, err: err}
	}
	o.Policies, o.Stack, o.StackPlugin = policies, s, s.Plugin
	if o.Work, err = s.WorkDir(o.Keep); err != nil {
		return &exitError{code: exitInfra, err: err}
	}
	o.Versions = contract.E2EVersions{Harness: s.Versions.Harness, API: s.Versions.API, Agent: s.Versions.Agent, Emulator: s.Versions.Emulator}
	o.Secrets = func() []string {
		return []string{s.Admin.Password, s.Agent.ClientSecret, s.Settings.DatabasePassword, s.Settings.JWTSecret}
	}
	o.API, o.EmulatorAdmin, o.Registry, o.AgentAPI, o.AgentRegistry = stack.API, stack.EmulatorAdmin, stack.Registry, s.AgentAPI, s.AgentRegistry
	o.Environ = withoutCredentials(e.environ)
	o.Evaluator = func(ctx context.Context) (policy.Evaluate, error) {
		ev, err := e.findEvaluator(ctx)
		if err != nil {
			return nil, err
		}
		return ev.evaluate, nil
	}
	o.Say = func(line string) { fmt.Fprintln(e.stderr, "harness:", line) }
	r, err := e2e.Run(ctx, o)
	if _, ok := errors.AsType[*e2e.InputError](err); ok {
		return usagef("e2e run: %w", err)
	}
	if err != nil {
		return &exitError{code: exitInfra, err: fmt.Errorf("e2e run: %w", err)}
	}
	return e.sayE2E(r, o.Out)
}

// withoutCredentials is the environment of a build, which runs code of the plugin's repo.
func withoutCredentials(environ []string) []string {
	return slices.DeleteFunc(slices.Clone(environ), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return holdsCredential(name)
	})
}

// sayE2E prints the outcome of a run, and gives its exit code.
func (e env) sayE2E(r *contract.E2EReport, out string) error {
	hinted := map[any]bool{}
	for _, f := range r.Failures {
		line := f.Kind
		if f.Reason != "" {
			line += " (" + f.Reason + ")"
		}
		if f.Round > 0 {
			line += fmt.Sprintf(", round %d", f.Round)
		}
		if run, ok := f.Facts["run"]; ok {
			line += fmt.Sprintf(", run %v", run)
		}
		if f.Facts["repeat"] == true {
			line += ", again"
		}
		for _, name := range []string{f.Repo, f.Check} {
			if name != "" {
				line += ", " + name
			}
		}
		for _, name := range []string{"op", "host", "item", "id", "subjectType", "step", "log"} {
			if v, ok := f.Facts[name]; ok && v != "" {
				line += fmt.Sprintf(", %s %v", name, v)
			}
		}
		if f.Facts["op"] == "" { // no operation has the call, and the gate says which one it is
			line += fmt.Sprintf(", %v", f.Facts["why"])
		}
		if f.Expected != "" || f.Got != "" {
			line += fmt.Sprintf(": want %s, got %s", f.Expected, f.Got)
		}
		if hint, ok := f.Facts["hint"]; ok && !hinted[hint] { // the runs of a plugin mostly fail alike
			hinted[hint] = true
			line += fmt.Sprintf(". %v", hint)
		}
		if f.Kind == "page-not-followed" && strings.Contains(f.Got, "no answer said") {
			if f.Facts["pagination"] == contract.PaginationPage {
				line += ". The emulator does not split such a list, because a client may count its pages. When the plugin does turn them, a scenario needs more objects than it asks for on a page, or config in e2e/plugin.yaml a smaller page"
			} else {
				line += ". When the plugin does turn the pages, no list was long enough: some scenario or the baseline needs two objects in it, and more than the plugin asks for on a page when it is one that the emulator does not split"
			}
		}
		fmt.Fprintln(e.stdout, line)
	}
	fmt.Fprintf(e.stdout, "%s: %d of %d checks passed, %d failures, %d notes, see %s\n", r.Result, r.Checks.Passed, r.Checks.Total, len(r.Failures), len(r.Notes), filepath.Join(out, e2e.ReportFile))
	if r.Result != "passed" {
		return &exitError{code: exitGate}
	}
	return nil
}

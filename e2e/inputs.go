package e2e

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// The outcomes of a scenario, and the names of its two files.
const (
	pass = "pass"
	fail = "fail"
)

// scenario is one of the two that a check has.
type scenario struct {
	check   contract.Check
	outcome string
	file    string // in the policy repo
	data    []byte
	doc     *contract.Scenario
	writes  []kit.Write
	reads   []string // the operations that the check decides by

	wider [][]string // the identity labels of each other subject type that has all of this one's, and more
}

func (s *scenario) name() string { return s.check.ID + "/" + s.outcome }

// inputs is everything that a run reads before it starts anything.
type inputs struct {
	manifest  *contract.Manifest
	runs      []contract.PluginRun
	policies  map[string]string // the folder of each policy repo
	hosts     hostmap.Map       // the vendor's, of harness.yaml
	places    *kit.Footprints
	judge     policy.Evaluate // nil when no scenario has check.at
	scenarios []*scenario     // in the order of the plan, pass before fail
}

func readInputs(ctx context.Context, o Options, now time.Time) (*inputs, error) {
	in := &inputs{policies: map[string]string{}}
	var err error
	if in.manifest, err = readFile(o.Manifest, contract.ParseManifest); err != nil {
		return nil, err
	}
	m := in.manifest
	if m.Emulator == nil {
		return nil, fmt.Errorf("%s has no emulator, so there is nothing to run the plugin against", o.Manifest)
	}
	if o.StackPlugin != "" && o.StackPlugin != m.Metadata.Name {
		return nil, fmt.Errorf("the stack is up for %s, and the plan is for %s", o.StackPlugin, m.Metadata.Name)
	}
	plugin, err := readFile(filepath.Join(o.Plugin, "e2e", "plugin.yaml"), contract.ParsePluginE2E)
	if err != nil {
		return nil, err
	}
	in.runs = plugin.Runs
	variables, err := o.Stack.AgentVariables(o.Mode)
	if err != nil {
		return nil, &NotJudgedError{err}
	}
	for _, r := range in.runs {
		if _, err := r.Expand(func(name string) (string, bool) { v, ok := variables[name]; return v, ok }); err != nil {
			return nil, fmt.Errorf("e2e/plugin.yaml: %w", err)
		}
		for _, id := range r.Without {
			if !slices.ContainsFunc(m.Checks, func(c contract.Check) bool { return c.ID == id }) {
				return nil, fmt.Errorf("e2e/plugin.yaml: run %s: without: the plan has no check %s", r.Name, id)
			}
		}
	}
	if err := in.findPolicies(o.Policies); err != nil {
		return nil, err
	}
	folder, err := contract.Open(os.DirFS(o.Stack.ContractDir()))
	if err != nil {
		return nil, &NotJudgedError{err} // the folder is the stack's
	}
	if err := sameScope(o, m, folder); err != nil {
		return nil, err
	}
	if in.hosts, err = hostmap.New(folder); err != nil {
		return nil, &NotJudgedError{err} // the same
	}
	if in.places, err = kit.OpenFootprints(os.DirFS(o.Stack.ContractDir())); err != nil {
		return nil, &NotJudgedError{err} // the folder is the stack's
	}
	for _, c := range m.Checks {
		for _, outcome := range []string{pass, fail} {
			s, err := in.readScenario(c, outcome, now)
			if err != nil {
				return nil, err
			}
			in.scenarios = append(in.scenarios, s)
			if s.doc.Check.At == nil || in.judge != nil {
				continue
			}
			if o.Evaluator == nil {
				return nil, errors.New(s.file + " has check.at, and there is nothing that evaluates a policy at another time")
			}
			if in.judge, err = o.Evaluator(ctx); err != nil {
				return nil, fmt.Errorf("%s has check.at: %w", s.file, err)
			}
		}
	}
	return in, nil
}

// sameScope compares the plan with the scope that the stack is up with: its proxy judges by that one, so what only the plan has
// would be missed by nobody.
func sameScope(o Options, m *contract.Manifest, folder *contract.Folder) error {
	zero := strings.Repeat("0", 40) // neither this nor the hash is compared
	differs, err := specs.Differ(folder, specs.Plan{Manifest: m, Commit: zero, SHA256: zero + zero[:24]})
	if err != nil {
		return fmt.Errorf("%s: %w", o.Manifest, err)
	}
	if len(differs) > 0 {
		return fmt.Errorf("the stack is up with an emulator that is not of the plan in %s: %s. Write the scope of the emulator anew with harness scope project when it is older than the plan, "+
			"and start the stack again: harness env down, and then harness env up ccf-e2e with this emulator", o.Manifest, strings.Join(differs, "; "))
	}
	return nil
}

func readFile[T any](name string, parse func(string, []byte) (*T, error)) (*T, error) {
	data, err := files.Read(os.DirFS(filepath.Dir(name)), filepath.Base(name))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return parse(name, data)
}

// findPolicies gives each policy repo of the plan its folder: by the name before a =, or by the folder's own.
func (in *inputs) findPolicies(given []string) error {
	var names []string
	for _, r := range in.manifest.Repos.Policies {
		names = append(names, r.Name)
	}
	for _, arg := range given {
		name, dir, named := strings.Cut(arg, "=")
		if !named {
			dir = arg
			abs, err := filepath.Abs(arg)
			if err != nil {
				return err
			}
			name = filepath.Base(abs)
		}
		if !slices.Contains(names, name) {
			return fmt.Errorf("--policies %s: the plan has no policy repo %s, only %s. NAME=DIR says which one a folder is", arg, name, strings.Join(names, ", "))
		}
		if in.policies[name] != "" {
			return fmt.Errorf("--policies: %s is there twice", name)
		}
		in.policies[name] = dir
	}
	for _, name := range names {
		if in.policies[name] == "" {
			return fmt.Errorf("--policies: the folder of %s is missing", name)
		}
	}
	return nil
}

func (in *inputs) readScenario(c contract.Check, outcome string, now time.Time) (*scenario, error) {
	s := &scenario{check: c, outcome: outcome, file: "scenarios/" + c.ID + "/" + outcome + ".yaml"}
	dir := in.policies[c.Repo]
	where := c.Repo + "/" + s.file
	if dir == "" {
		return nil, fmt.Errorf("the check %s is in %s, which is not among the policy repos of the plan", c.ID, c.Repo)
	}
	var err error
	if s.data, err = files.Read(os.DirFS(dir), s.file); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the check %s has no %s", c.ID, where)
	} else if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if s.doc, err = contract.ParseScenario(where, s.data); err != nil {
		return nil, err
	}
	subject := in.subject(c)
	switch is := s.doc.Check; {
	case is == nil:
		return nil, fmt.Errorf("%s has no check, so nothing says what to expect", where)
	case is.Outcome == contract.OutcomeSkip || is.Outcome == contract.OutcomeNotSent:
		return nil, fmt.Errorf("%s: check.outcome %s is for harness policy check: harness e2e run knows pass and fail only", where, is.Outcome)
	case is.Agent != "":
		return nil, fmt.Errorf("%s: check.agent is for harness policy check: harness e2e run judges no run whose agent fails", where)
	case is.As != "":
		return nil, fmt.Errorf("%s: check.as is for harness policy check: harness e2e run gives the plugin the credential that may do everything", where)
	case len(s.doc.Auth) > 0:
		return nil, fmt.Errorf("%s: auth has the credential %s, and harness e2e run gives the plugin the one that may do everything, so the run would say nothing of it. Such a scenario is for harness policy check, with as: %s under check", where, s.doc.Auth[0].Token, s.doc.Auth[0].Token)
	case is.ID != c.ID || is.Outcome != outcome:
		return nil, fmt.Errorf("%s is for %s of %s, by its check", where, is.Outcome, is.ID)
	case !slices.Equal(slices.Sorted(maps.Keys(is.Subject)), slices.Sorted(slices.Values(subject.IdentityLabels))):
		return nil, fmt.Errorf("%s: check.subject needs the identity labels of %s: %s", where, c.Subject, strings.Join(subject.IdentityLabels, ", "))
	}
	if s.writes, err = in.places.Writes(where, s.data, now); err != nil {
		return nil, err
	}
	s.wider = in.widerThan(subject)
	for _, f := range subject.Fields {
		if slices.Contains(c.Inputs, f.Path) {
			s.reads = append(s.reads, f.From...)
		}
	}
	slices.Sort(s.reads)
	s.reads = slices.Compact(s.reads)
	return s, nil
}

// widerThan gives the identity labels of each other subject type that has all of this one's, and more.
func (in *inputs) widerThan(subject contract.Subject) [][]string {
	return contract.WiderLabels(subject.IdentityLabels, in.manifest.IdentityLabels())
}

func (in *inputs) subject(c contract.Check) contract.Subject {
	i := slices.IndexFunc(in.manifest.Subjects, func(s contract.Subject) bool { return s.Type == c.Subject })
	return in.manifest.Subjects[i] // the loader has seen it
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...).Output()
	return string(out), err
}

// sources are the files of a checkout without those that git ignores: a release has none of these, and no commit tells of
// them. known is false for a folder that is in no checkout, or that git ignores as a whole.
func sources(ctx context.Context, dir string) (list []string, known bool) {
	out, err := git(ctx, dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--deduplicate", "--", ".")
	list = strings.FieldsFunc(out, func(r rune) bool { return r == 0 })
	return list, err == nil && len(list) > 0
}

// commitOf is the commit of a checkout, with a word when there are changes beside it.
func commitOf(ctx context.Context, dir string) string {
	commit, err := git(ctx, dir, "rev-parse", "HEAD")
	if _, known := sources(ctx, dir); err != nil || !known {
		return "unknown"
	}
	commit = strings.TrimSpace(commit)
	if changes, err := git(ctx, dir, "status", "--porcelain", "--untracked-files=normal", "--", "."); err != nil || changes != "" {
		commit += " with changes"
	}
	return commit
}

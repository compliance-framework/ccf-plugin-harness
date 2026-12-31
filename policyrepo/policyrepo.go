// Package policyrepo knows how a repo with policies is laid out: the policies in one folder, and in scenarios/ what each of them
// has to say of which state. It finds what is missing or does not fit together, and writes the first files for a new policy.
package policyrepo

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

// Marker stands in a new scenario where its author has to write something.
const Marker = "FILL_IN"

// The scenarios that every policy has.
const (
	Pass       = "pass.yaml"
	Fail       = "fail.yaml"
	Unreadable = "unreadable.yaml"
)

const folder = "scenarios"

// root is the package that an agent evaluates, with all that is below it.
const root = "compliance_framework"

// Problem is something that the author has to do. File is relative to the repo, with slashes, and Line is 0 for the whole file.
type Problem struct {
	File string
	Line int
	Text string
}

func (p Problem) String() string {
	if p.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Text)
	}
	return p.File + ": " + p.Text
}

// Policy is one package that the agent evaluates.
type Policy struct {
	ID         string // of its check, and the name of its folder in scenarios/
	File       string // the first one with the package, relative to the repo
	Package    string
	Violations []string // the ids that stand in its source
	Open       bool     // it can give others too
	Listed     bool     // it is in checks.json
	risks      []string // the violations that its risk templates name
	anyRisk    bool     // it has a template for every violation, or one that nobody can read off
	names      []string // by which an author can call it
}

// Repo is a checkout of a policy repo.
type Repo struct {
	Dir      string
	Checks   *contract.PolicyChecks
	Plugin   *contract.PolicyPlugin // nil when it has no scenarios/plugin.yaml
	Policies []Policy
	make     []byte // its Makefile
}

// Open reads a repo. policies is the folder with them, relative to dir, and sources what is in their files, by a path in it.
func Open(dir, policies string, sources map[string]policy.Source) (*Repo, error) {
	r := &Repo{Dir: dir}
	in := os.DirFS(dir)
	data, err := files.Read(in, contract.ChecksFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s is not there. A policy repo has it once, with the plugin's name and the labels of its subjects: docs/policy-test.md of the harness says how to write it", contract.ChecksFile)
	}
	if err != nil {
		return nil, err
	}
	if r.Checks, err = contract.ParsePolicyChecks(contract.ChecksFile, data); err != nil {
		return nil, err
	}
	data, err = files.Read(in, contract.PolicyPluginFile)
	if err == nil {
		r.Plugin, err = contract.ParsePolicyPlugin(contract.PolicyPluginFile, data)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if r.make, err = files.Read(in, "Makefile"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	at := map[string]int{}
	for _, file := range slices.Sorted(maps.Keys(sources)) {
		s := sources[file]
		if !strings.HasPrefix(s.Package, root+".") {
			continue // the agent does not evaluate it
		}
		stem := strings.TrimSuffix(path.Base(file), ".rego")
		full := path.Join(filepath.ToSlash(policies), file)
		i, known := at[s.Package]
		if !known {
			i = len(r.Policies)
			at[s.Package] = i
			p := Policy{ID: stem, File: full, Package: s.Package}
			if j := slices.IndexFunc(r.Checks.Checks, func(c contract.PolicyOfRepo) bool { return c.Package == s.Package }); j >= 0 {
				p.ID, p.Listed = r.Checks.Checks[j].ID, true
				p.names = append(p.names, p.ID)
			}
			r.Policies = append(r.Policies, p)
		}
		p := &r.Policies[i]
		p.names = append(p.names, stem, stem+".rego", file, full, s.Package)
		p.Open, p.anyRisk = p.Open || s.Open, p.anyRisk || s.AnyRisk
		p.risks = append(p.risks, s.Risks...)
		for _, id := range s.Violations {
			if !slices.Contains(p.Violations, id) {
				p.Violations = append(p.Violations, id)
			}
		}
		slices.Sort(p.Violations)
	}
	return r, nil
}

// Select gives the policies with these names: the file, with or without its folder and its ending, the package or the id of the
// check. No name is all of them.
func (r *Repo) Select(names []string) ([]Policy, error) {
	if len(names) == 0 {
		return r.Policies, nil
	}
	var out []Policy
	for _, name := range names {
		i := slices.IndexFunc(r.Policies, func(p Policy) bool { return slices.Contains(p.names, name) })
		if i < 0 {
			var all []string
			for _, p := range r.Policies {
				all = append(all, p.ID)
			}
			return nil, fmt.Errorf("there is no policy %q. The policies are %s", name, strings.Join(all, ", "))
		}
		if !slices.ContainsFunc(out, func(p Policy) bool { return p.Package == r.Policies[i].Package }) {
			out = append(out, r.Policies[i])
		}
	}
	return out, nil
}

// command is what the author types: the target of the Makefile when the repo has it, or else the command of the harness.
func (r *Repo) command(target, otherwise, id string) string {
	if regexp.MustCompile(`(?m)^` + target + `:`).Match(r.make) {
		if id != "" {
			return "make " + target + " POLICY=" + id
		}
		return "make " + target
	}
	return strings.TrimSpace(otherwise + " " + id)
}

// HowToCreate is the command that writes what a policy lacks, and HowToTest the one that tests it.
func (r *Repo) HowToCreate(id string) string {
	return r.command("scenarios", "harness init scenarios", id)
}

// HowToTest is the command that tests a policy, or all of them.
func (r *Repo) HowToTest(id string) string { return r.command("check", "harness policy test", id) }

// Scenarios are the files of a policy, relative to the repo.
func (r *Repo) Scenarios(p Policy) ([]string, error) {
	list, err := fs.Glob(os.DirFS(r.Dir), path.Join(folder, p.ID, "*.yaml"))
	slices.Sort(list)
	return list, err
}

// Problems looks at some policies, and when all is true at what belongs to none, too. apply says why a scenario does not fit the
// plugin's emulator.
func (r *Repo) Problems(which []Policy, all bool, apply func(name string, data []byte) error) ([]Problem, error) {
	var out []Problem
	add := func(file string, line int, format string, args ...any) {
		out = append(out, Problem{file, line, fmt.Sprintf(format, args...)})
	}
	byHand := "`harness scope project` writes the file from the plan"
	for _, p := range which {
		if text := p.wrong(); text != "" {
			add(p.File, 0, "%s", text)
			continue
		}
		missing := r.missing(p)
		if len(missing) > 0 {
			add(p.File, 0, "needs %s. `%s` creates what is missing, for you to fill in", inWords(missing), r.HowToCreate(p.ID))
		}
		if !p.Listed {
			if len(missing) == 0 {
				how := "`" + r.HowToCreate(p.ID) + "` adds it"
				if !r.Checks.ByHand() {
					how = byHand
				}
				add(p.File, 0, "is not in %s. %s", contract.ChecksFile, how)
			}
		} else if check, _ := r.Checks.Check(p.ID); r.Checks.ByHand() && !p.Open && !same(check.Violations, p.Violations) {
			add(p.File, 0, "gives the violations %s, and %s has %s for it. When that is meant, `%s` brings the file up to date", strings.Join(p.Violations, ", "), contract.ChecksFile, strings.Join(check.Violations, ", "), r.HowToCreate(p.ID))
		}
		if without := p.withoutRisk(); len(without) > 0 {
			add(p.File, 0, "gives the violations %s, and none of its risk_templates has them in violation_ids, so CCF would make no risk of them. The templates have %s", strings.Join(without, ", "), strings.Join(p.risks, ", "))
		}
		list, err := r.Scenarios(p)
		if err != nil {
			return nil, err
		}
		for _, file := range list {
			more, err := r.scenario(p, file, apply)
			if err != nil {
				return nil, err
			}
			out = append(out, more...)
		}
	}
	if !all {
		return out, nil
	}
	for _, c := range r.Checks.Checks {
		if !slices.ContainsFunc(r.Policies, func(p Policy) bool { return p.Package == c.Package }) {
			add(contract.ChecksFile, 0, "has the check %s, and no policy has its package %s. Correct the package, or take the check and its folder %s/%s away", c.ID, c.Package, folder, c.ID)
		}
	}
	entries, err := fs.ReadDir(os.DirFS(r.Dir), folder)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		known := func(p Policy) bool { return p.ID == e.Name() }
		if _, listed := r.Checks.Check(e.Name()); e.IsDir() && !listed && !slices.ContainsFunc(r.Policies, known) {
			add(path.Join(folder, e.Name()), 0, "is of no policy, so nothing tests it. A folder has the id that %s gives the policy, which for a new one is the name of its file", contract.ChecksFile)
		}
	}
	return out, nil
}

// wrong says what is wrong with the source of a policy, so that no scenario could be right.
func (p Policy) wrong() string {
	switch {
	case len(p.Violations) > 0:
		return ""
	case p.Open:
		return `gives its violations no id. Write one, as in violation[{"id": "mfa_not_enforced"}] if { ... }`
	}
	return "has no rule violation, so it can never fail. A package with helpers only belongs outside " + root + ", such as in ccf_libs, since the agent evaluates everything in there"
}

// withoutRisk are the violations that no risk template is for, when the policy has templates and all of them name theirs.
func (p Policy) withoutRisk() []string {
	if p.anyRisk || len(p.risks) == 0 {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(p.Violations), func(id string) bool { return slices.Contains(p.risks, id) })
}

// missing are the scenarios that a policy has to have and lacks.
func (r *Repo) missing(p Policy) (out []string) {
	for _, name := range []string{Pass, Fail, Unreadable} {
		file := path.Join(folder, p.ID, name)
		if _, err := os.Lstat(filepath.Join(r.Dir, filepath.FromSlash(file))); err != nil {
			out = append(out, file)
		}
	}
	return out
}

// scenario looks at one file.
func (r *Repo) scenario(p Policy, file string, apply func(name string, data []byte) error) ([]Problem, error) {
	data, err := files.Read(os.DirFS(r.Dir), file)
	if err != nil {
		return nil, err
	}
	var out []Problem
	n := 0
	for line := range strings.Lines(string(data)) {
		if n++; strings.Contains(line, Marker) {
			out = append(out, Problem{file, n, "still says " + Marker + ": write there what it asks for"})
		}
	}
	if len(out) > 0 {
		return out, nil // it cannot be read before that
	}
	s, err := contract.ParseScenario(file, data)
	if err == nil {
		err = apply(file, data)
	}
	if err != nil {
		return []Problem{{file, 0, strings.TrimPrefix(err.Error(), file+": ")}}, nil
	}
	wrong := func(format string, args ...any) ([]Problem, error) {
		return []Problem{{file, 0, fmt.Sprintf(format, args...)}}, nil
	}
	if s.Check == nil {
		return wrong("has no check, so nothing says what the policy has to make of it")
	}
	if s.Check.ID != p.ID {
		return wrong("check.id is %s, and the file is in the folder of %s", s.Check.ID, p.ID)
	}
	// A policy that finds something in all that it does not skip never passes, so what is good is skipped.
	want := map[string][]string{Pass: {"pass", contract.OutcomeSkip}, Fail: {"fail"}, Unreadable: {contract.OutcomeSkip, contract.OutcomeNotSent, "fail"}}[path.Base(file)]
	if want != nil && !slices.Contains(want, s.Check.Outcome) {
		why := ""
		if path.Base(file) == Unreadable {
			why = ", because nobody knows that all is well"
		}
		return wrong("check.outcome is %s, and in a file of this name it has to be %s%s", s.Check.Outcome, strings.Join(want, " or "), why)
	}
	return nil, nil
}

func same(a, b []string) bool {
	a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
	return slices.Equal(a, b)
}

// inWords gives files of one folder, the folder only once.
func inWords(list []string) string {
	out := slices.Clone(list)
	for i := range out[1:] {
		out[i+1] = path.Base(out[i+1])
	}
	if len(out) == 1 {
		return out[0]
	}
	return strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
}

// RunOf finds the run of the plugin's configurations for a check: the one that the repo names, or the first that can decide it.
func (r *Repo) RunOf(id string, config *contract.PluginE2E) (contract.PluginRun, error) {
	name := ""
	if r.Plugin != nil {
		name = r.Plugin.Run
	}
	for _, run := range config.Runs {
		if (name == "" || run.Name == name) && !slices.Contains(run.Without, id) {
			run, err := r.Plugin.Configure(run)
			if err != nil {
				return run, fmt.Errorf("%s: %w", contract.PolicyPluginFile, err)
			}
			return run, nil
		}
	}
	wanted := ""
	if name != "" {
		wanted = ", since " + contract.PolicyPluginFile + " wants the run " + name
	}
	return contract.PluginRun{}, fmt.Errorf("no run of the plugin's e2e/plugin.yaml can decide the check %s%s", id, wanted)
}

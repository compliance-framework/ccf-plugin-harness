package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// operationList is --operations: the ids of one emulator issue. The flag can be there and empty, for an
// issue that adds no operation, which is not the same as leaving it out.
type operationList struct{ ids *[]string }

func (l *operationList) String() string {
	if l == nil || l.ids == nil {
		return ""
	}
	return strings.Join(*l.ids, ",")
}

func (l *operationList) Set(text string) error {
	ids := []string{}
	for id := range strings.SplitSeq(text, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	l.ids = &ids
	return nil
}

func readPlan(name, commit string) (specs.Plan, error) {
	var sum string
	m, err := readFile(name, func(name string, data []byte) (*contract.Manifest, error) {
		sum = contract.Sum(data)
		return contract.ParseManifest(name, data)
	})
	return specs.Plan{Manifest: m, Commit: commit, SHA256: sum}, err
}

func runScopeProject(e env, args []string) error {
	flags := flag.NewFlagSet("scope project", flag.ContinueOnError)
	manifest := flags.String("manifest", "", "the plugin's scope.yaml")
	commit := flags.String("commit", "", "the commit that scope.yaml was read at")
	out := flags.String("out", "", "the scope.json to write")
	var operations operationList
	flags.Var(&operations, "operations", "only these operations of the plan, separated by commas; the others of --out stay (default: the whole plan)")
	if err := e.parse(flags, args, "manifest", "commit", "out"); err != nil {
		return err
	}
	plan, err := readPlan(*manifest, *commit)
	if err != nil {
		return err
	}
	have, err := readFile(*out, contract.ParseScope)
	if errors.Is(err, fs.ErrNotExist) || operations.ids == nil {
		have, err = nil, nil
	}
	if err != nil {
		return err
	}
	scope, err := specs.Project(plan, have, operations.ids)
	if err != nil {
		return err
	}
	data, err := contract.JSON(scope)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	return files.Write(filepath.Dir(*out), filepath.Base(*out), data, 0o644)
}

func runScopeCheck(e env, args []string) error {
	flags := flag.NewFlagSet("scope check", flag.ContinueOnError)
	dir := flags.String("dir", "", "the emulator's folder; alone, its scope is checked against its own files, without the network")
	manifest := flags.String("manifest", "", "the plugin's scope.yaml; alone, it is checked against the specifications that it names, which are downloaded")
	var operations operationList
	texts := licenceTexts{}
	flags.Var(texts, "licence-text", "with --manifest alone: as for harness init emulator, which will need it too")
	flags.Var(&operations, "operations", "with both: only these operations have to be as the plan has them (default: all, and the pins too)")
	if err := e.parse(flags, args); err != nil {
		return err
	}
	if *dir == "" && *manifest == "" || operations.ids != nil && (*dir == "" || *manifest == "") {
		return usagef("scope check: give --dir, --manifest or both; --operations needs both")
	}
	var plan specs.Plan
	var err error
	if *manifest != "" {
		if plan, err = readPlan(*manifest, strings.Repeat("0", 40)); err != nil { // nothing here looks at the commit
			return err
		}
	}
	if *dir == "" {
		return e.checkPlan(plan, specs.RootOf(*manifest), texts)
	}
	folder, err := contract.Open(os.DirFS(*dir))
	if err != nil {
		return disagreed(err)
	}
	e.signInNotes(folder)
	if err := errors.Join(folder.ToWrite(), specs.CheckFolder(folder)); err != nil {
		return disagreed(err)
	}
	for _, note := range specs.UnlistedIn(folder) {
		fmt.Fprintln(e.stderr, "harness: note:", note)
	}
	err = kit.CheckContract(os.DirFS(*dir))
	if _, isOther := errors.AsType[*openapi.GrantError](err); isOther {
		return disagreed(err)
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "harness: note: the scope and its files agree, and an emulator with them does not start: %v\n", err)
	}
	if *manifest == "" {
		return nil
	}
	return disagreed(specs.CheckProjection(folder, plan, operations.ids, func(text string) { fmt.Fprintln(e.stderr, "harness: warning:", text) }))
}

// checkPlan compares a plan with its specifications, and then tries to build it. Whatever keeps it from being built
// is a disagreement, but for a source that cannot be reached.
func (e env) checkPlan(plan specs.Plan, sources string, texts licenceTexts) error {
	e.transport = &remembering{next: e.transport}
	err := e.specTool("", sources).Download.CheckPlan(e.context(), plan, func(text string) { fmt.Fprintln(e.stderr, "harness: note:", text) })
	wrong, disagrees := errors.AsType[*specs.MismatchError](err)
	if err != nil && !disagrees {
		return err
	}
	if !disagrees {
		if err = e.tryPlan(e.context(), plan, sources, texts); err == nil {
			return nil
		}
		wrong = &specs.MismatchError{}
	} else if _, err = specs.Project(plan, nil, nil); err == nil {
		return disagreed(wrong)
	}
	if _, away := errors.AsType[*specs.UnreachableError](err); away {
		return err
	}
	return disagreed(&specs.MismatchError{Problems: append(wrong.Problems, "harness init emulator would refuse this plan: "+err.Error())})
}

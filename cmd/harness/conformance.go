package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func runConformance(e env, args []string) error {
	flags := flag.NewFlagSet("conformance run", flag.ContinueOnError)
	dir := flags.String("dir", "", "the emulator's folder")
	suite := flags.String("suite", "", "the folder of the Go package with TestConformance (default: conformance in --dir)")
	out := flags.String("out", "", "the folder for the reports, which has none yet (default: they are not kept)")
	asJSON := flags.Bool("json", false, "print conformance.json on standard output")
	var level report.Level
	levelFlag(flags, &level)
	if err := e.parse(flags, args, "dir"); err != nil {
		return err
	}
	if *suite == "" {
		*suite = filepath.Join(*dir, "conformance")
	}
	ctx, stop := signal.NotifyContext(e.context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := e.specTool(*dir, "").Fetch(ctx); err != nil { // the emulator embeds every subset
		return disagreed(err)
	}
	folder, err := contract.Open(os.DirFS(*dir))
	if err != nil {
		return disagreed(err)
	}
	e.warnOfDebug(level, *out)
	if *out == "" {
		temporary, err := os.MkdirTemp("", "harness-conformance-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(temporary) }()
		*out = temporary
	}
	reports, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	if err := report.Free(reports); err != nil {
		return usagef("%v", err)
	}
	if err := e.drives(ctx, *suite, *dir); err != nil {
		return err
	}
	failed, err := e.runSuite(ctx, *suite, reports, level)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(reports, contract.ConformanceFile))
	if errors.Is(err, fs.ErrNotExist) && failed {
		return usagef("%s gave no result: its test ended before the cases did, for the reason above", *suite)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return usagef("%s gave no result: its TestConformance has to call conformance.Run", *suite)
	}
	if err != nil {
		return err
	}
	result, err := contract.ParseConformanceResult(contract.ConformanceFile, data)
	if err != nil {
		return err
	}
	if result.Emulator != folder.Conformed() {
		return usagef("the suite drove an emulator with another %s, %s or %s than --dir has", contract.ScopeFile, contract.LockFile, contract.ConfigFile)
	}
	if *asJSON {
		if _, err := e.stdout.Write(data); err != nil {
			return err
		}
	}
	for _, c := range result.Cases {
		if c.Result != "pass" {
			fmt.Fprintf(e.stderr, "harness: %s: %s\n", c.ID, c.Reason)
		}
	}
	e.tellConformance(result, level)
	gate, err := report.NewGate("bar", "all")
	if err != nil {
		return err
	}
	judged, err := gate.Judge(reports)
	if err != nil {
		return err
	}
	if err := e.gateError(judged); err != nil {
		return err
	}
	if failed || result.Summary.Failed > 0 {
		return &exitError{code: exitGate}
	}
	return nil
}

// runSuite runs the suite's test, and tells whether it failed. Its error is a suite that did not run.
func (e env) runSuite(ctx context.Context, suite, reports string, level report.Level) (failed bool, err error) {
	cmd, err := e.goCommand(ctx, suite, "test", "-count=1", "-timeout=20m", "-run=^TestConformance$", ".")
	if err != nil {
		return false, err
	}
	cmd.Stdout, cmd.Env = e.stderr, append(cmd.Env, conformance.ReportDirVar+"="+reports, report.LevelVar+"="+level.String())
	var quiet bytes.Buffer
	if level == report.Warn { // a test that passes says that it did
		cmd.Stdout = &quiet
	}
	err = runGroup(cmd, nil)
	if err != nil {
		_, _ = quiet.WriteTo(e.stderr)
	}
	if _, ok := errors.AsType[*exec.ExitError](err); ok {
		return true, nil
	}
	if err != nil {
		return false, usagef("conformance run: %s: %w", suite, err)
	}
	return false, nil
}

// goCommand is a go command in a folder of the suite's author. It needs no credential, and a real one could
// only do harm.
func (e env) goCommand(ctx context.Context, dir string, args ...string) (*exec.Cmd, error) {
	program, err := exec.LookPath("go")
	if err != nil {
		return nil, usagef("conformance run: the suite is a Go test, and there is no go: %w", err)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir, cmd.Stderr = dir, e.stderr
	cmd.Env = slices.DeleteFunc(slices.Clone(e.environ), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return holdsCredential(name) || name == conformance.ReportDirVar || name == report.LevelVar
	})
	return cmd, nil
}

// drives refuses a suite that is built with another copy of the emulator than the one in dir. A replace in
// its go.mod leads there without a mistake by anybody, and the results would be those of the other copy.
func (e env) drives(ctx context.Context, suite, dir string) error {
	list := func(in, field, name string) (string, error) {
		cmd, err := e.goCommand(ctx, in, "list", "-f", "{{."+field+"}}", name)
		if err != nil {
			return "", err
		}
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	name, err := list(dir, "ImportPath", ".")
	if err != nil {
		return usagef("%s is no Go package, so no suite can drive it: %w", dir, err)
	}
	used, err := list(suite, "Dir", name)
	if err != nil {
		return usagef("%s cannot use the package %s of --dir: %w", suite, name, err)
	}
	one, err := os.Stat(used)
	if err != nil {
		return err
	}
	other, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !os.SameFile(one, other) {
		return usagef("the suite is built with the emulator in %s, and not with the one in --dir; look at the replace in its go.mod", used)
	}
	return nil
}

// tellNotes prints each note once, with the operations that have it.
func (e env) tellNotes(title string, cases []contract.CaseResult, notes func(contract.CaseResult) []string) {
	var order []string
	ops := map[string][]string{}
	for _, c := range cases {
		for _, note := range notes(c) {
			if ops[note] == nil {
				order = append(order, note)
			}
			if !slices.Contains(ops[note], c.Op) {
				ops[note] = append(ops[note], c.Op)
			}
		}
	}
	if len(order) > 0 {
		fmt.Fprintln(e.stderr, "harness:", title)
	}
	for i, note := range order {
		place, what, ok := strings.Cut(note, ": ")
		if ok && strings.HasPrefix(place, "/") { // the places of which the same is said stand in one line
			for j, other := range order[i+1:] {
				if at, same := strings.CutSuffix(other, ": "+what); same && strings.HasPrefix(at, "/") && slices.Equal(ops[note], ops[other]) {
					place, order[i+1+j] = place+", "+at, ""
				}
			}
			note = place + ": " + what
		}
		if order[i] != "" {
			fmt.Fprintf(e.stderr, "harness:   %s: %s\n", strings.Join(ops[order[i]], ", "), note)
		}
	}
}

// tellConformance ends the output with what the numbers do not say: what was not looked at.
func (e env) tellConformance(result *contract.ConformanceResult, level report.Level) {
	if result.Summary.Noted > 0 {
		e.tellNotes("what can be a mistake, in cases that passed:", result.Cases, func(c contract.CaseResult) []string { return c.Wary })
		e.tellNotes("what the cases that passed did not look at:", result.Cases, func(c contract.CaseResult) []string { return c.Notes })
	}
	if len(result.Unchecked) > 0 {
		fmt.Fprintf(e.stderr, "harness: the effect of %d parameters is not checked, as cases.yaml says:\n", len(result.Unchecked))
		for _, u := range result.Unchecked {
			fmt.Fprintf(e.stderr, "harness:   %s: %s: %s\n", u.Op, u.Param, u.Reason)
		}
	}
	if len(result.Unused) > 0 {
		fmt.Fprintln(e.stderr, "harness: these optional parameters are not used by the binding, and no case shows their effect:")
		for _, op := range slices.Sorted(maps.Keys(result.Unused)) {
			fmt.Fprintf(e.stderr, "harness:   %s: %s\n", op, strings.Join(result.Unused[op], ", "))
		}
	}
	if len(result.Unmapped) > 0 {
		const most = 20
		fmt.Fprintln(e.stderr, "harness: the client's types do not have these fields of the answers, so the plugin cannot read them:")
		for _, op := range slices.Sorted(maps.Keys(result.Unmapped)) {
			list, more := result.Unmapped[op], ""
			if len(list) > most {
				list, more = list[:most], fmt.Sprintf(" and %d more in %s", len(list)-most, contract.ConformanceFile)
			}
			fmt.Fprintf(e.stderr, "harness:   %s: %s%s\n", op, strings.Join(list, ", "), more)
		}
	}
	if slices.ContainsFunc(result.Cases, func(c contract.CaseResult) bool {
		return strings.Contains(c.Reason, said.Hidden) || strings.Contains(c.Reason, "/*")
	}) {
		fmt.Fprintf(e.stderr, "harness: note: %s stands for something that was sent or that came back, and * for a name that nothing declares; --log-level debug shows them\n", said.Hidden)
	}
	if level == report.Warn {
		return
	}
	fmt.Fprintf(e.stderr, "harness: %d of %d cases passed, %d of them with a note, and %d of %d operations were exercised\n",
		result.Summary.Passed, result.Summary.Cases, result.Summary.Noted, result.Coverage.Exercised, result.Coverage.Scoped)
}

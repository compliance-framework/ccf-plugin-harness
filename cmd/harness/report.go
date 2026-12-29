package main

import (
	"flag"
	"fmt"

	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func runReportGate(e env, args []string) error {
	fs := flag.NewFlagSet("report gate", flag.ContinueOnError)
	out := fs.String("out", "", "the folder with the reports of a run")
	failOn := fs.String("fail-on", "bar", failOnHelp)
	coverage := fs.String("coverage", "none", "which uses must have every operation exercised: read, all or none")
	if err := e.parse(fs, args, "out"); err != nil {
		return err
	}
	gate, err := report.NewGate(*failOn, *coverage)
	if err != nil {
		return err
	}
	result, err := gate.Judge(*out)
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stderr, "harness:", result.Summary)
	return e.gateError(result)
}

const failOnHelp = "bar, none, or a list of verdicts and kinds of finding that takes the bar's place; a foreign credential and an escape always fail"

// gateError prints what a gate found, and gives it its exit code. A run that could not be judged is not
// a failed one, also when it has findings.
func (e env) gateError(r *report.Result) error {
	for _, reason := range r.Reasons {
		fmt.Fprintln(e.stderr, "harness:", reason)
	}
	for _, reason := range r.NotJudged {
		fmt.Fprintln(e.stderr, "harness: not judged:", reason)
	}
	switch {
	case len(r.NotJudged) > 0:
		return &exitError{code: exitInfra}
	case len(r.Reasons) > 0:
		return &exitError{code: exitGate}
	}
	return nil
}

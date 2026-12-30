package main

import (
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func runReportGate(e env, args []string) error {
	fs := flag.NewFlagSet("report gate", flag.ContinueOnError)
	out := fs.String("out", "", "the folder with the reports of a run")
	failOn := fs.String("fail-on", "bar", failOnHelp)
	coverage := fs.String("coverage", "none", coverageHelp)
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
	e.summarise(result, report.Info)
	return e.gateError(result)
}

const coverageHelp = "which uses must have every operation exercised, and no list with a next page that nobody asked for: read, all or none"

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
	if slices.ContainsFunc(r.NotJudged, func(why string) bool { return strings.HasPrefix(why, "tls-failed,") }) {
		fmt.Fprintln(e.stderr, "harness: tls-failed: a client did not trust ca.pem of the run, so nobody knows what it would have asked. It has to take its roots from SSL_CERT_FILE. A Go client on macOS does so only when it is built with Go 1.27 or later. On Linux every version does. In endpoint mode EMU_URL needs no certificate, and a client of gRPC needs none with insecure transport credentials")
	}
	switch {
	case len(r.NotJudged) > 0:
		return &exitError{code: exitInfra}
	case len(r.Reasons) > 0:
		return &exitError{code: exitGate}
	}
	return nil
}

// summarise says how much a gate had to look at, and what nobody looked at.
func (e env) summarise(r *report.Result, level report.Level) {
	if level != report.Warn {
		fmt.Fprintln(e.stderr, "harness:", r.Summary)
	}
	for _, note := range r.Notes {
		fmt.Fprintln(e.stderr, "harness: note:", note)
	}
}

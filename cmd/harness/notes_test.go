package main

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// What can be a mistake stands first, and what several operations have in common stands there once.
func TestTheNotesOfASuite(t *testing.T) {
	const same, size, page = "the binding gives no value", "/count is the number of objects on each page", "/next: beside the list, and not compared"
	result := &contract.ConformanceResult{Summary: contract.ConformanceSummary{Cases: 4, Passed: 3, Noted: 3}, Cases: []contract.CaseResult{
		{ID: "a/valid/pat", Op: "a", Result: "pass", Reason: page + "; " + same, Wary: []string{page}, Notes: []string{same}},
		{ID: "a/paginated", Op: "a", Result: "pass", Reason: size + "; " + page, Wary: []string{size, page, "/self: beside the list, and not compared", "/limit: beside the list, and not compared"}},
		{ID: "b/valid/pat", Op: "b", Result: "pass", Reason: page + "; " + same, Wary: []string{page}, Notes: []string{same}},
		{ID: "b/error/404", Op: "b", Result: "fail", Reason: "it fails"},
	}}
	var out output
	env{stderr: &out}.tellConformance(result, report.Warn)
	want := "harness: what can be a mistake, in cases that passed:\nharness:   a, b: " + page + "\nharness:   a: " + size +
		"\nharness:   a: /self, /limit: beside the list, and not compared" +
		"\nharness: what the cases that passed did not look at:\nharness:   a, b: " + same + "\n"
	if out.String() != want {
		t.Errorf("got\n%swant\n%s", out.String(), want)
	}
}

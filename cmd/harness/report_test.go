package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportGateCommand(t *testing.T) {
	const run = "../../report/testdata" // its golden files: a run with one of everything
	clean, killed := t.TempDir(), t.TempDir()
	for name, text := range map[string]string{
		"state.json":        `{"complete": true, "exchanges": 0, "escapes": 0}`,
		"transcript.ndjson": "",
		"gap-report.json":   `{"gaps": []}`,
		"violations.json":   `{"violations": [], "recorded": [], "escapes": [], "bar": 1, "failOn": "bar"}`,
		"coverage.json":     `{"read": {"scoped": 1, "exercised": 0, "missing": ["a"]}, "auth": {"scoped": 0, "exercised": 0, "missing": []}, "seed": {"scoped": 0, "exercised": 0, "missing": []}, "operations": []}`,
	} {
		if err := os.WriteFile(filepath.Join(clean, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(killed, name), []byte(strings.Replace(text, `"complete": true`, `"complete": false`, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--out", clean}, 0, ""},
		{[]string{"--out", clean, "--coverage", "read"}, 1, "coverage: a, with use: read, was never exercised"},
		{[]string{"--out", killed}, 3, "not judged: the run did not end by itself"},
		{[]string{"--out", clean, "--fail-on", "x"}, 2, `"x" is no verdict`},
		{[]string{"--out", t.TempDir()}, 2, "has no report of a run"},
		{[]string{"--out", run}, 3, "run.escape: api.github.com:443, 2 times"},
		{[]string{"--out", run}, 3, "not judged: emulator-unreachable, once"},
		{nil, 2, "--out is required"},
	} {
		code, _, stderr := harness(append([]string{"report", "gate"}, tc.args...)...)
		if code != tc.code || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, stderr, tc.code, tc.want)
		}
	}
}

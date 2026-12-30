package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func transcriptOf(t *testing.T, reports string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(reports, contract.TranscriptFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestConformanceRun(t *testing.T) {
	t.Parallel()
	// more are variables that the suite reads. It must not get the first one.
	run := func(more []string, args ...string) (code int, stdout, stderr string) {
		t.Helper()
		var out, errs output
		err := run(append([]string{"conformance", "run", "--dir", referenceContract}, args...), env{environ: append(append(os.Environ(), "OTHER_TOKEN=x"), more...), stdout: &out, stderr: &errs})
		if err != nil {
			_, _ = errs.Write([]byte(err.Error()))
		}
		return exitCode(err), out.String(), errs.String()
	}
	t.Run("green", func(t *testing.T) {
		t.Parallel()
		reports := filepath.Join(t.TempDir(), "reports")
		code, stdout, stderr := run(nil, "--out", reports, "--json")
		var result contract.ConformanceResult
		if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 0 || result.Summary.Failed != 0 || result.Coverage.Exercised != 8 || !strings.Contains(stderr, "8 of 8 operations were exercised") ||
			!strings.Contains(stderr, "harness: what the cases that passed did not look at:\nharness:   teams/list: the 404 was played") || !strings.Contains(stderr, "repos/get-content: ref: The emulator holds one branch") || !strings.Contains(stderr, "\nharness:   teams/list: team_type\n") || !strings.Contains(stderr, "no case shows their effect:\nharness:   Query.organization: Organization.ipAllowListEntries.before, ") ||
			!strings.Contains(stderr, "do not have these fields of the answers, so the plugin cannot read them:\nharness:   repos/get-content: /_links\n") {
			t.Errorf("exit code %d with %+v, %v and %s", code, result.Summary, err, stderr)
		}
		if code, _, stderr := harness("report", "gate", "--out", reports, "--coverage", "all"); code != 0 {
			t.Errorf("the gate again: %d with %s", code, stderr)
		}
		if code, _, stderr := run(nil, "--out", reports); code != 2 || !strings.Contains(stderr, "has the reports of another run already") {
			t.Errorf("a second run in one folder: %d with %s", code, stderr)
		}
	})
	for level, want := range map[string]struct{ summary, values, says bool }{"info": {true, false, false}, "warn": {false, false, false}, "debug": {true, true, true}} {
		t.Run("at "+level, func(t *testing.T) {
			t.Parallel()
			reports := filepath.Join(t.TempDir(), "reports")
			code, _, stderr := run(nil, "--out", reports, "--log-level", level)
			if code != 0 || strings.Contains(stderr, "operations were exercised") != want.summary || strings.Contains(stderr, "ok  ") != want.summary || !strings.Contains(stderr, "the 404 was played") ||
				strings.Contains(transcriptOf(t, reports), `"/orgs/example-org"`) != want.values || strings.Contains(stderr, "not for sharing") != want.says {
				t.Errorf("%s: exit code %d with %s", level, code, stderr)
			}
		})
	}
	for level, want := range map[string]string{"loud": "no log level", "": "is empty"} {
		if code, _, stderr := run(nil, "--log-level", level); code != 2 || !strings.Contains(stderr, want) {
			t.Errorf("the level %q: %d with %s", level, code, stderr)
		}
	}
	t.Run("folders that are no suite", func(t *testing.T) {
		t.Parallel()
		if code, _, stderr := run(nil, "--suite", referenceContract); code != 2 || !strings.Contains(stderr, "has to call conformance.Run") {
			t.Errorf("a package without the test: %d with %s", code, stderr)
		}
		if code, _, stderr := run(nil, "--suite", t.TempDir()); code != 2 || !strings.Contains(stderr, "cannot use the package") {
			t.Errorf("a folder without a package: %d with %s", code, stderr)
		}
	})
	t.Run("a folder with a file of somebody else", func(t *testing.T) {
		t.Parallel()
		theirs := t.TempDir()
		if err := os.WriteFile(filepath.Join(theirs, contract.CoverageFile), []byte("theirs"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := run(nil, "--out", theirs); code != 2 || !strings.Contains(stderr, "has a coverage.json already, and a run does not replace it") {
			t.Errorf("%d with %s", code, stderr)
		}
	})
	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		code, stdout, stderr := run([]string{"REFEMU_FAULT=handler-missing"}, "--json")
		if code != 1 || !strings.Contains(stderr, "orgs/list-members/valid/pat: record") || !strings.Contains(stderr, "not-implemented: orgs/list-members") || !strings.Contains(stdout, `"result": "fail"`) {
			t.Errorf("an emulator with a fault: %d with %s", code, stderr)
		}
	})
	// The gate is clean, and a case fails.
	t.Run("a filter that is ignored", func(t *testing.T) {
		t.Parallel()
		if code, _, stderr := run([]string{"REFEMU_FAULT=filter-ignored"}); code != 1 || !strings.Contains(stderr, "the answer has the same objects without role") {
			t.Errorf("an emulator that ignores a filter: %d with %s", code, stderr)
		}
	})
	// An emulator that is broken is not judged, which is more than a case that fails.
	for level, shown := range map[string]bool{"warn": false, "debug": true} {
		t.Run("a panic at "+level, func(t *testing.T) {
			t.Parallel()
			if code, _, stderr := run([]string{"REFEMU_PANIC=yes"}, "--log-level", level); code != 3 || !strings.Contains(stderr, "emulator-failed: teams/list: panic at conformance/suite_test.go:") || !strings.Contains(stderr, ": emulator-failed: panic at conformance/suite_test.go:") ||
				!strings.Contains(stderr, "the emulator says: the handler of teams/list panics at conformance/suite_test.go:") || strings.Contains(stderr, ": planted\n") != shown {
				t.Errorf("a handler that panics, at %s: %d with %s", level, code, stderr)
			}
		})
	}
	// Every case passes, and the gate is not clean.
	t.Run("an escape", func(t *testing.T) {
		t.Parallel()
		if code, _, stderr := run([]string{"REFEMU_ESCAPE=yes"}); code != 1 || !strings.Contains(stderr, "run.escape: vendor.invalid") || strings.Contains(stderr, "\nharness: orgs/get/valid/pat: ") {
			t.Errorf("a client that misses the endpoint: %d with %s", code, stderr)
		}
	})
	t.Run("other contract files", func(t *testing.T) {
		t.Parallel()
		other := t.TempDir()
		if err := os.CopyFS(other, os.DirFS(referenceContract)); err != nil {
			t.Fatal(err)
		}
		config, err := os.ReadFile(filepath.Join(other, contract.ConfigFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, contract.ConfigFile), append(config, "\n# another one\n"...), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := run([]string{"REFEMU_CONTRACT=" + other}); code != 2 || !strings.Contains(stderr, "the suite drove an emulator with another scope.json, spec.lock or harness.yaml") {
			t.Errorf("a suite with other contract files: %d with %s", code, stderr)
		}
		for _, level := range []string{"info", "warn"} { // at warn the output of go test is kept back, until it fails
			if code, _, stderr := run([]string{"REFEMU_CONTRACT=" + other, "REFEMU_FAULT=no-such-fault"}, "--log-level", level); code != 2 || !strings.Contains(stderr, "its test ended before the cases did") || !strings.Contains(stderr, "suite_test.go:") || !strings.Contains(stderr, "no-such-fault") {
				t.Errorf("a suite that stops early, at %s: %d with %s", level, code, stderr)
			}
		}
	})
}

// A suite can be built with another copy of the emulator, by a replace that was right on another machine.
func TestConformanceRunOfAnotherEmulator(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(referenceContract)); err != nil {
		t.Fatal(err)
	}
	// The same package and the same contract files. Only the place is another.
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/compliance-framework/ccf-plugin-harness/internal/refemu\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var errs output
	err := run([]string{"conformance", "run", "--dir", dir, "--suite", filepath.Join(referenceContract, "conformance")}, env{environ: os.Environ(), stdout: &errs, stderr: &errs})
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "the suite is built with the emulator in ") {
		t.Errorf("got %v", err)
	}
}

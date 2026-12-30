package main

import (
	"bytes"
	"flag"
	"fmt"
	"runtime/debug"
	"strings"
	"testing"
)

// harness runs one command line in this process.
func harness(args ...string) (code int, stdout, stderr string) {
	var out, errs bytes.Buffer
	err := run(args, env{stdin: strings.NewReader(""), stdout: &out, stderr: &errs})
	if err != nil {
		fmt.Fprintln(&errs, err)
	}
	return exitCode(err), out.String(), errs.String()
}

func TestCommandLine(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string // a part of it
	}{
		{"no command", nil, 2, "", "usage: harness"},
		{"help", []string{"help"}, 0, "usage: harness", ""},
		{"help for some commands", []string{"spec", "--help"}, 0, "usage: harness spec <command>", ""},
		{"a word alone", []string{"scope"}, 0, "usage: harness scope <command>", ""},
		{"an unknown command of some", []string{"spec", "frobnicate"}, 2, "", `unknown command "spec frobnicate"`},
		{"unknown command", []string{"frobnicate"}, 2, "", `unknown command "frobnicate"`},
		{"unknown flag", []string{"version", "--nope"}, 2, "", "-nope"},
		{"unexpected argument", []string{"version", "x"}, 2, "", `unexpected argument "x"`},
		{"help of a command", []string{"version", "-h"}, 0, "", "Usage of version"},
		{"version", []string{"version"}, 0, "harness ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := harness(tc.args...)
			if code != tc.code {
				t.Errorf("exit code %d, want %d", code, tc.code)
			}
			if !strings.Contains(stdout, tc.stdout) || (tc.stdout == "") != (stdout == "") {
				t.Errorf("stdout %q, want %q in it", stdout, tc.stdout)
			}
			if !strings.Contains(stderr, tc.stderr) || (tc.stderr == "") != (strings.TrimSpace(stderr) == "") {
				t.Errorf("stderr %q, want %q in it", stderr, tc.stderr)
			}
		})
	}
}

func TestRequiredFlag(t *testing.T) {
	for args, want := range map[string]string{"": "--dir is required", "--dir=": "--dir is required", "--dir=x": ""} {
		fs := flag.NewFlagSet("example", flag.ContinueOnError)
		fs.String("dir", "", "")
		err := env{stderr: new(bytes.Buffer)}.parse(fs, strings.Fields(args), "dir")
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v, want %q", args, err, want)
		}
	}
}

func TestDescribeBuild(t *testing.T) {
	info := &debug.BuildInfo{
		Main:     debug.Module{Version: "v0.3.0"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "true"}},
	}
	for want, got := range map[string]string{
		"harness v1.2.3 (commit abc, modified, ": describeBuild("v1.2.3", info),
		"harness v0.3.0 (commit abc, modified, ": describeBuild("", info),
		"harness (devel) (commit unknown, ":      describeBuild("", nil),
	} {
		if !strings.HasPrefix(got, want) {
			t.Errorf("%q does not start with %q", got, want)
		}
	}
}

// Command harness runs a plugin against an emulator of its vendor's API and judges every exchange by
// the vendor's published specification. See the README.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// The exit codes, the same for every command.
const (
	exitGate    = 1 // the gate failed, or two things that must agree do not
	exitUsage   = 2 // a bad flag, or a file that is missing or invalid
	exitInfra   = 3 // a source, the emulator or the stack was unreachable
	exitCommand = 4 // harness run only: the gate passed and the command failed
)

func main() {
	err := run(os.Args[1:], env{environ: os.Environ(), stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr})
	if err != nil && err.Error() != "" {
		fmt.Fprintln(os.Stderr, "harness:", err)
	}
	os.Exit(exitCode(err))
}

// env is what a command may use of the outside. No package below cmd/ reads the environment.
type env struct {
	environ        []string
	stdin          io.Reader
	stdout, stderr io.Writer
	transport      http.RoundTripper // for downloads; nil is the default one
	patience       time.Duration     // how long to wait for an emulator; 0 is 30 seconds
	ctx            context.Context   //nolint:containedctx // tests stop a command with it; nil is the background
}

func (e env) context() context.Context {
	if e.ctx == nil {
		return context.Background()
	}
	return e.ctx
}

func (e env) getenv(name string) string {
	for _, entry := range slices.Backward(e.environ) { // the last one counts
		if value, ok := strings.CutPrefix(entry, name+"="); ok {
			return value
		}
	}
	return ""
}

// exitError is an error with the exit code it gives. One without an err has been reported already.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

func usagef(format string, args ...any) error {
	return &exitError{code: exitUsage, err: fmt.Errorf(format, args...)}
}

// exitCode is the code of an error. One without a code is about the input: a flag or a file.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if _, ok := errors.AsType[*specs.UnreachableError](err); ok || errors.Is(err, proxy.ErrUnreachable) {
		return exitInfra
	}
	if _, ok := errors.AsType[*specs.UnreadableError](err); ok {
		return exitInfra
	}
	if e, ok := errors.AsType[*exitError](err); ok {
		return e.code
	}
	return exitUsage
}

type command struct {
	name string // one word, or two
	args string
	help string
	run  func(e env, args []string) error
}

// commands are listed in the order the usage prints them.
func commands() []command {
	return []command{
		{"proxy", "--contract DIR --upstream URL --out DIR [--log-level debug|info|warn] [flags]", "judge the calls to an emulator until it is stopped", runProxy},
		{"spec pin", "--dir DIR [--scope FILE] [--spec ID --url URL --version V --licence SPDX [--sha256 HASH] [--upstream URL] [--licence-source URL] [--licence-text URL] [--no-vendor]]", "pin a specification, or take the pinned ones again for a changed scope", runSpecPin},
		{"spec fetch", "--dir DIR", "build the subsets that are not vendored", runSpecFetch},
		{"spec verify", "--dir DIR [--upstream]", "check that scope, lock, subsets and indexes agree; --upstream derives them again", runSpecVerify},
		{"spec latest", "--url URL", "the newest version behind an address (JSON)", runSpecLatest},
		{"spec diff", "--from LOCK|URL --to LOCK|URL [--spec ID] [--scope FILE] [--json]", "compare two versions by their operations and shapes; exit code 1 when they differ", runSpecDiff},
		{"scope project", "--manifest FILE --commit SHA --out FILE [--operations ID,...]", "write the scope of an emulator from the plugin's plan", runScopeProject},
		{"scope check", "[--dir DIR] [--manifest FILE [--operations ID,...]]", "check a scope against its specifications, a plan against the specifications it names, or a scope against the plan", runScopeCheck},
		{"run", "--contract DIR --upstream URL --out DIR [--log-level debug|info|warn] [flags] -- COMMAND [ARGS]", "judge the calls that one command makes", runRun},
		{"report gate", "--out DIR [--fail-on bar|none|KIND,...] [--coverage read|all|none]", "judge the reports of a run again", runReportGate},
		{"version", "", "print the build", runVersion},
	}
}

func run(args []string, e env) error {
	for _, c := range commands() {
		words := strings.Fields(c.name)
		if len(args) >= len(words) && strings.Join(args[:len(words)], " ") == c.name {
			err := c.run(e, args[len(words):])
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		usage(e.stdout)
		return nil
	}
	usage(e.stderr)
	if len(args) == 0 {
		return &exitError{code: exitUsage}
	}
	return usagef("unknown command %q", strings.Join(args, " "))
}

func usage(w io.Writer) {
	fmt.Fprint(w, "usage: harness <command> [flags]\n\n")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %s\n        %s\n", strings.TrimSpace(c.name+" "+c.args), c.help)
	}
	fmt.Fprint(w, `
exit codes:
  0  clean
  1  the gate failed, or two things that must agree do not
  2  usage, or a file that is missing or invalid
  3  a source, the emulator or the stack was unreachable
  4  harness run only: the gate passed and the command failed
`)
}

// parse reads a command's flags. It refuses an argument that is not a flag, and a required flag that
// is missing or empty.
func (e env) parse(fs *flag.FlagSet, args []string, required ...string) error {
	fs.SetOutput(e.stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &exitError{code: exitUsage} // the flag package has printed it
	}
	if fs.NArg() > 0 {
		return usagef("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}
	for _, r := range required {
		if fs.Lookup(r).Value.String() == "" {
			return usagef("%s: --%s is required", fs.Name(), r)
		}
	}
	return nil
}

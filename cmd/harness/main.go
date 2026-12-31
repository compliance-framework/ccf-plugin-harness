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

	"github.com/compliance-framework/ccf-plugin-harness/contract"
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
	transport      http.RoundTripper      // for downloads; nil is the default one
	patience       time.Duration          // how long to wait for an emulator; 0 is 30 seconds
	ctx            context.Context        //nolint:containedctx // tests stop a command with it; nil is the background
	tidy           func(dir string) error // completes a new module; nil runs go mod tidy, which needs the network
	harnessPolicy  string                 // the program that evaluates policies, when it is known; empty looks for it
	reportsGo      bool                   // the reports are in a folder that goes away, unless its caller keeps it and says so
	namesFrom      string                 // the folder that scenarios are named from; empty names them as they were given
	over           *contract.PolicyPlugin // what a policy repo puts over the configuration of --config; nil: nothing
	otherStatuses  bool                   // unreadable.yaml is run with the other statuses of a refusal too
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
		{"spec pin", "--dir DIR [--scope FILE] [--spec ID --url URL --version V --licence SPDX [--sha256 HASH] [--upstream URL] [--licence-source URL] [--licence-text URL] [--no-vendor]] [--manifest FILE [--spec ID]] [--source-root DIR]", "pin a specification, or take the pinned ones again for a changed scope", runSpecPin},
		{"spec fetch", "--dir DIR [--source-root DIR]", "build the subsets that are not vendored", runSpecFetch},
		{"spec verify", "--dir DIR [--upstream] [--source-root DIR]", "check that scope, lock, subsets and indexes agree; --upstream derives them again", runSpecVerify},
		{"spec latest", "--url URL", "the newest version behind an address (JSON)", runSpecLatest},
		{"spec diff", "--from LOCK|URL --to LOCK|URL [--spec ID] [--scope FILE] [--source-root DIR] [--json]", "compare two versions by their operations and shapes; exit code 1 when they differ", runSpecDiff},
		{"scope project", "--manifest FILE --commit SHA --out FILE [--operations ID,... | --policies NAME]", "write the scope of an emulator from the plugin's plan, or with --policies the checks.json of a policy repo", runScopeProject},
		{"scope check", "[--dir DIR] [--manifest FILE [--operations ID,...] [--licence-text ID=URL] [--policies NAME --checks FILE]]", "check a scope against its specifications, whether a plan can be built, or a scope or a checks.json against the plan", runScopeCheck},
		{"run", "--contract DIR --upstream URL --out DIR [--coverage read|all|none] [--log-level debug|info|warn] [flags] -- COMMAND [ARGS]", "judge the calls that one command makes. It gets EMU_URL, and by the plan's auth EMU_TOKEN, EMU_USER and EMU_PASSWORD, EMU_KEY_<NAME> for an API key in a header or in the query, EMU_CLIENT_ID, EMU_CLIENT_SECRET and EMU_TOKEN_URL for client credentials, or for a signed JWT GOOGLE_APPLICATION_CREDENTIALS, or EMU_CLIENT_ID, EMU_CLIENT_KEY_FILE, EMU_CLIENT_KEY_ID and EMU_TOKEN_URL", runRun},
		{"init emulator", "--plugin NAME --manifest FILE --commit SHA [--operations ID,...] [--harness VERSION|DIR] [--licence-text ID=URL] [--root DIR]", "write the first files of an emulator into a plugin's repo", runInitEmulator},
		{"init conformance", "--dir DIR | --from-emulator DIR --out DIR", "write an empty conformance suite, and propose objects from the examples of the specification", runInitConformance},
		{"init scenarios", "[--repo DIR] --plugin DIR [--policies FOLDER] [--subject TYPE] [POLICY...]", "write the scenarios that the policies of a repo lack, for their author to fill in, and bring its checks.json up to date", runInitScenarios},
		{"dev", "--dir DIR [--out DIR] [--emulator ADDRESS] [--listen ADDRESS] [--forward ADDRESS] [--log-level debug|info|warn]", "build an emulator and run it with the proxy, until it is stopped", runDev},
		{"env up", "emulated|ccf-e2e --plugin NAME [--root DIR] [--commit SHA|BRANCH|HEAD] [--emulator image|source|none] [--emulator-dir DIR | --emulator-image REF] [--api VERSION --agent VERSION] [--harness-image REF | --harness-binary FILE] [--engine docker|container] [--log-level debug|info|warn]", "start an emulator with the proxy, or the whole end-to-end stack, and leave it running", runEnvUp},
		{"env reload", "[--root DIR]", "build the emulator of env up --emulator source again, and start it and the proxy anew", runEnvReload},
		{"env down", "[--root DIR]", "stop what env up started, and nothing else", runEnvDown},
		{"env no-emulator", "[--id ID] [--state no-emulator|emulator-does-not-build]", "answer at the ready address while there is no emulator; env up starts it", runEnvNoEmulator},
		{"env wait", "[--relay ADDRESS=URL] DIR COMMAND...", "run a command when env put has brought the files of a folder; env starts it in a container", runEnvWait},
		{"env put", "DIR", "open a tar from the standard input in the folder of env wait; env runs it in a container", runEnvPut},
		{"env get", "[--end] DIR NAME...", "write files of the folder to the standard output as a tar; env runs it in a container", runEnvGet},
		{"e2e run", "--manifest FILE --plugin DIR --policies DIR [--policies DIR ...] --out DIR [--root DIR] [--mode endpoint|forward] [--keep] [--wait TIME] [--agent-timeout TIME]", "build a plugin and its policies, run them with the agent on the stack of env up ccf-e2e, and judge evidence, subjects, risks and calls", runE2E},
		{"scenario check", "--contract DIR FILE...", "check that scenarios apply on an emulator's baseline", runScenarioCheck},
		{"conformance run", "--dir DIR [--suite DIR] [--out DIR] [--json] [--log-level debug|info|warn]", "drive an emulator with the client library of its suite", runConformance},
		{"policy check", "--contract DIR --upstream URL --creds FILE --manifest scope.yaml|--checks checks.json --agent FILE --plugin FILE --policies DIR [--policies DIR ...] --config e2e/plugin.yaml [--run NAME] --out DIR [--mode endpoint|forward] [--coverage read|all|none] [--log-level debug|info|warn] SCENARIO...", "run the plugin and the CCF agent once for each scenario, and compare what the policy makes of it with the scenario's check, at the time that check.at names", runPolicyCheck},
		{"policy test", "[--repo DIR] --plugin DIR [--policies FOLDER] [--agent FILE] [--out DIR] [--log-level debug|info|warn] [POLICY...]", "check that the policies of a repo have their scenarios, and then build the plugin, its emulator and the agent, and run harness policy check on all of them", runPolicyTest},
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
	asksHelp := func(word string) bool { return word == "help" || word == "-h" || word == "--help" }
	if len(args) == 1 && asksHelp(args[0]) {
		usage(e.stdout, "")
		return nil
	}
	if len(args) > 0 && slices.ContainsFunc(commands(), func(c command) bool { return strings.HasPrefix(c.name, args[0]+" ") }) {
		if len(args) == 1 || len(args) == 2 && asksHelp(args[1]) {
			usage(e.stdout, args[0]+" ")
			return nil
		}
		usage(e.stderr, args[0]+" ")
		return usagef("unknown command %q", firstWords(args))
	}
	usage(e.stderr, "")
	if len(args) == 0 {
		return &exitError{code: exitUsage}
	}
	return usagef("unknown command %q", firstWords(args))
}

// looksLikeAddress tells whether an argument can hold a login. An error does not repeat such a one.
func looksLikeAddress(arg string) bool { return strings.ContainsAny(arg, ":@?#") }

// firstWords are the arguments that can be the name of a command: those before the first address.
func firstWords(args []string) string {
	end := slices.IndexFunc(args, looksLikeAddress)
	if end < 0 {
		end = len(args)
	}
	return strings.Join(args[:end], " ")
}

// usage prints the commands that begin with some words.
func usage(w io.Writer, words string) {
	fmt.Fprintf(w, "usage: harness %s<command> [flags]\n\n", words)
	for _, c := range commands() {
		if !strings.HasPrefix(c.name, words) {
			continue
		}
		fmt.Fprintf(w, "  %s\n        %s\n", strings.TrimSpace(c.name+" "+c.args), c.help)
	}
	if words != "" {
		return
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

// parse reads the flags of a command that takes nothing else. It refuses a required flag that is missing
// or empty.
func (e env) parse(fs *flag.FlagSet, args []string, required ...string) error {
	rest, err := e.parseFiles(fs, args, required...)
	if err == nil && len(rest) > 0 && looksLikeAddress(rest[0]) {
		return usagef("%s: unexpected argument, which could be an address: give it with its flag", fs.Name())
	}
	if err == nil && len(rest) > 0 {
		return usagef("%s: unexpected argument %q", fs.Name(), rest[0])
	}
	return err
}

// parseFiles reads the flags of a command that takes files after them, and gives those.
func (e env) parseFiles(fs *flag.FlagSet, args []string, required ...string) ([]string, error) {
	fs.SetOutput(e.stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, &exitError{code: exitUsage} // the flag package has printed it
	}
	var wrong error
	fs.Visit(func(f *flag.Flag) {
		if v, ok := f.Value.(interface{ check() error }); ok && wrong == nil {
			if err := v.check(); err != nil {
				wrong = usagef("%s: --%s: %w", fs.Name(), f.Name, err)
			}
		}
	})
	if wrong != nil {
		return nil, wrong
	}
	for _, r := range required {
		if fs.Lookup(r).Value.String() == "" {
			return nil, usagef("%s: --%s is required", fs.Name(), r)
		}
	}
	return fs.Args(), nil
}

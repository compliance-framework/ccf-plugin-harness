package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime/debug"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	environments "github.com/compliance-framework/ccf-plugin-harness/env"
	"github.com/compliance-framework/ccf-plugin-harness/internal/relay"
)

func (e env) system() (environments.System, error) {
	self, err := os.Executable()
	return environments.System{Environ: e.environ, Stderr: e.stderr, Self: self,
		Fetch: func(ctx context.Context, dir string) error { return e.specTool(dir, "").Fetch(ctx) }}, err
}

// readyAddress is where an Environment says how it is.
const readyAddress = stack.Endpoint + contract.ReadyPath

func rootFlag(fs *flag.FlagSet) *string {
	return fs.String("root", "/work", "the folder in which harness env has its folder emu. reload and down need the one that up had")
}

// runEnvUp starts an Environment. A flag goes before the version component of the task that has its name.
func runEnvUp(e env, args []string) error {
	fs := flag.NewFlagSet("env up", flag.ContinueOnError)
	o := environments.Options{Harness: releaseOf(version, e.getenv("FACTORY_VERSION_HARNESS"))}
	root := rootFlag(fs)
	component := func(target *string, name, component, help string) {
		variable := "FACTORY_VERSION_" + strings.ToUpper(strings.ReplaceAll(component, "-", "_"))
		fs.StringVar(target, name, e.getenv(variable), help+" (default: "+variable+")")
	}
	component(&o.Plugin, "plugin", "plugin", "the name of the plugin's repo")
	component(&o.Commit, "commit", "plugin-commit", "the commit of that repo whose emulator is wanted: 40 hex digits, a branch, or HEAD for its default branch")
	component(&o.Emulator, "emulator", "emulator", "image: the published one, or what --emulator-dir and --emulator-image name. source: a program built from ROOT/repo/emulator or --emulator-dir, for work on it. none: no emulator")
	component(&o.API, "api", "api", "ccf-e2e: the released version of the CCF API")
	component(&o.Agent, "agent", "agent", "ccf-e2e: the released version of the agent")
	fs.StringVar(&o.EmulatorDir, "emulator-dir", "", "build the emulator from this folder")
	fs.StringVar(&o.EmulatorImage, "emulator-image", "", "take this image of an emulator")
	fs.StringVar(&o.HarnessImage, "harness-image", "", "ccf-e2e: take this image for the proxy (default: the one of this release)")
	fs.StringVar(&o.HarnessBinary, "harness-binary", "", "ccf-e2e: take this build of harness for Linux for the proxy")
	fs.StringVar(&o.Engine, "engine", e.getenv("HARNESS_ENGINE"), "what runs the containers: docker, or container, which is Apple's (default: HARNESS_ENGINE, else the first one that works, docker before container)")
	levelFlag(fs, &o.Level)
	mode, args := firstArgument(args)
	if err := e.parse(fs, args, "root"); err != nil {
		return err
	}
	if mode == "" {
		return usagef("env up: name the Environment: %s or %s", environments.Emulated, environments.CCFE2E)
	}
	o.Mode, o.Root = mode, *root
	sys, err := e.system()
	if err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	return envError(environments.Up(ctx, sys, o))
}

func runEnvReload(e env, args []string) error {
	return e.onRoot("env reload", args, environments.Reload)
}

func runEnvDown(e env, args []string) error { return e.onRoot("env down", args, environments.Down) }

func (e env) onRoot(name string, args []string, do func(context.Context, environments.System, string) error) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	root := rootFlag(fs)
	if err := e.parse(fs, args, "root"); err != nil {
		return err
	}
	sys, err := e.system()
	if err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	return envError(do(ctx, sys, *root))
}

// runEnvNoEmulator is what `env up` starts in the place of the proxy when there is no emulator. The id marks the process and its answers.
func runEnvNoEmulator(e env, args []string) error {
	fs := flag.NewFlagSet("env no-emulator", flag.ContinueOnError)
	id := fs.String("id", "", "the start that this belongs to")
	state := fs.String("state", environments.StateNone, "what the ready address says: "+environments.StateNone+" or "+environments.StateBroken)
	if err := e.parse(fs, args); err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	return envError(environments.NoEmulator(ctx, *id, *state))
}

// runEnvWait is the first program of a container that gets its files after its start.
func runEnvWait(e env, args []string) error {
	fs := flag.NewFlagSet("env wait", flag.ContinueOnError)
	forAPI := fs.String("relay", "", "ADDRESS=URL: listen there for the command, and send its calls on to the CCF API at URL, whose clock can be behind")
	args, err := e.parseFiles(fs, args)
	if err != nil {
		return err
	}
	if len(args) < 2 {
		return usagef("env wait: name a folder, and the command to run when its files are there")
	}
	ctx, stop := e.untilEnded()
	defer stop()
	if *forAPI != "" {
		listen, to, _ := strings.Cut(*forAPI, "=")
		end, err := relay.Start(ctx, listen, to, e.stderr)
		if err != nil {
			return &exitError{code: exitInfra, err: fmt.Errorf("env wait: %w", err)}
		}
		defer end()
	}
	code, err := environments.Wait(ctx, args[0], args[1:], e.stdout, e.stderr)
	if err == nil && code != 0 {
		return &exitError{code: code}
	}
	return err
}

func runEnvPut(e env, args []string) error {
	args, err := e.parseFiles(flag.NewFlagSet("env put", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if len(args) != 1 {
		return usagef("env put: name one folder")
	}
	return environments.Put(os.Stdin, args[0])
}

func runEnvGet(e env, args []string) error {
	fs := flag.NewFlagSet("env get", flag.ContinueOnError)
	end := fs.Bool("end", false, "end the command of env wait first, and wait for its end")
	args, err := e.parseFiles(fs, args)
	if err != nil {
		return err
	}
	if len(args) < 2 {
		return usagef("env get: name a folder and what to take out of it")
	}
	ctx, stop := e.untilEnded()
	defer stop()
	return environments.Get(ctx, e.stdout, args[0], *end, args[1:]...)
}

// firstArgument takes the word before the flags. After them the flag package would leave it to the end.
func firstArgument(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

var publishedImage = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-rc\.?[0-9]+)?$`)

// releaseOf gives the version by which the image of this harness is published; empty when it is no release. What the task
// names goes first: the program came out of that image.
func releaseOf(build, named string) string {
	if named != "" {
		return named
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		build = cmp.Or(build, info.Main.Version)
	}
	if publishedImage.MatchString(build) {
		return build
	}
	return ""
}

// standsIn tells what answers in the place of an emulator, when an Environment has none. It is for an error about the
// emulator of an Environment, which has the address upstream; for any other it is empty.
func standsIn(ctx context.Context, upstream, ready string) string {
	if !strings.HasSuffix(strings.TrimSuffix(upstream, "/"), ":18090") {
		return ""
	}
	state := environments.StateAt(ctx, ready)
	if state == "" {
		return ""
	}
	return ". The Environment on this machine has the state " + state + ": when the emulator is right, harness env reload starts it"
}

func envError(err error) error {
	if _, ok := errors.AsType[*stack.InfraError](err); ok || errors.Is(err, context.Canceled) {
		return &exitError{code: exitInfra, err: err}
	}
	return err
}

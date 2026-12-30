package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/emuvars"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/google"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func runRun(e env, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var f proxyFlags
	f.define(fs, "127.0.0.1:0", "127.0.0.1:0")
	fs.StringVar(&f.coverage, "coverage", "none", coverageHelp)
	keep := fs.String("keep-env", "", "variables that the command gets although their name says that they hold a credential, separated by commas")
	var command []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, command = args[:i], args[i+1:]
	}
	if err := e.parse(fs, args, proxyRequired...); err != nil {
		return err
	}
	if len(command) == 0 {
		return usagef("run: the command is missing: harness run [flags] -- COMMAND [ARGS]")
	}
	if err := f.onThisMachine(); err != nil {
		return err
	}
	if _, err := report.NewGate(f.failOn, f.coverage); err != nil { // before the wait for an emulator
		return err
	}
	program, err := exec.LookPath(command[0])
	if err != nil {
		return usagef("run: %s cannot be started: %w", command[0], err)
	}
	ctx, stop := e.untilEnded()
	defer stop()
	if _, _, err := f.open(); err != nil { // before the wait for an emulator that cannot start with this folder either
		return err
	}
	if err := e.awaitStart(ctx, f); err != nil {
		return err
	}
	s, err := e.startProxy(ctx, f)
	if err != nil {
		return err
	}
	defer s.removeClientFile() // for a run without a command
	err = e.awaitEmulator(ctx, s, f.upstream)
	var environ []string
	if err == nil {
		environ, err = s.environ(e.environ, strings.Split(*keep, ","))
	}
	if err != nil {
		return errors.Join(err, s.abandon()) // no call was made, so there is nothing to judge
	}
	if filepath.Base(program) == "go" {
		e.downloadModules(ctx, program, command[1:])
	}
	run := contract.Run{Command: filepath.Base(program), FailOn: f.failOn, Coverage: f.coverage, Started: time.Now().UTC(), Reasons: []string{}}
	run.ExitCode = e.execute(ctx, program, command, environ, s.removeClientFile)
	run.Finished = time.Now().UTC()
	cut := run.ExitCode < 0 || ctx.Err() != nil // whatever came of it is not what a whole run gives
	result, err := e.finish(s, cut)
	if err != nil {
		return err
	}
	return e.endRun(f.out, run, result)
}

// untilEnded gives a context that ends with a signal which still lets the harness clean up.
func (e env) untilEnded() (ctx context.Context, stop func()) {
	ctx, cancel := signal.NotifyContext(e.context(), endings()...)
	// When the reader of the output goes away, the next line would end the harness on the spot. With somebody who takes the
	// signal it fails to write, and goes on. It is no ending: a client that leaves a connection sends one too.
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	return ctx, func() { cancel(); signal.Stop(pipe) }
}

// endings are the signals that end a run. A terminal that goes away sends SIGHUP; under nohup that is ignored, and it stays
// so, as SIGQUIT does for a command that a script starts in the background.
func endings() []os.Signal {
	out := []os.Signal{os.Interrupt, syscall.SIGTERM}
	for _, one := range []os.Signal{syscall.SIGHUP, syscall.SIGQUIT} {
		if !signal.Ignored(one) {
			out = append(out, one)
		}
	}
	return out
}

// onThisMachine refuses addresses that the command could not use, or that would let it reach the vendor.
func (f *proxyFlags) onThisMachine() error {
	for name, address := range map[string]string{"listen": f.listen, "forward": f.forward} {
		if address == "" {
			return usagef("run: --%s is empty; a call that misses the endpoint has to end in the trap", name)
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil || !slices.Contains(localHosts, host) {
			return usagef("run: --%s must be on this machine, such as 127.0.0.1:0: the command runs here too", name)
		}
	}
	return nil
}

// localHosts are the hosts that the command reaches without the trap.
var localHosts = []string{"localhost", "127.0.0.1", "::1"}

// awaitStart returns when the emulator is up and its credentials are there. It writes them before it answers: until then the
// file can be that of one that ran before.
func (e env) awaitStart(ctx context.Context, f proxyFlags) error {
	ask, err := proxy.Asker(ctx, f.upstream, f.allowPrivate)
	if err != nil {
		return err
	}
	if _, err := e.awaitInfo(ctx, ask, f.upstream); err != nil {
		return err
	}
	return e.awaitCredentials(ctx, f.creds)
}

// awaitCredentials returns when the file is there. An emulator writes it as the last thing before it serves.
func (e env) awaitCredentials(ctx context.Context, name string) error {
	if name == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, e.waits())
	defer cancel()
	for {
		if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return nil // what else is wrong with it, its reader says
		}
		select {
		case <-ctx.Done():
			return &exitError{code: exitInfra, err: fmt.Errorf("%s is not there after %v: the emulator writes it when it starts, and --creds-out says where", name, e.waits())}
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// waits is how long an emulator has to come up.
func (e env) waits() time.Duration { return cmp.Or(e.patience, 30*time.Second) }

// awaitEmulator returns when the emulator answers, speaks this contract and has made the credentials. Another scope or lock
// is only worth a warning, because a trial may cut the scope on purpose.
func (e env) awaitEmulator(ctx context.Context, s *session, upstream string) error {
	info, err := e.awaitInfo(ctx, s.Info, upstream)
	if err != nil {
		return err
	}
	if err := s.SameEmulator(info); err != nil {
		return &exitError{code: exitInfra, err: err}
	}
	if err := s.SameContract(info); err != nil {
		fmt.Fprintf(e.stderr, "harness: warning: %v than --contract\n", err)
	}
	return nil
}

// awaitInfo returns when the emulator answers and speaks this contract.
func (e env) awaitInfo(ctx context.Context, ask func(context.Context) (*contract.Info, error), upstream string) (*contract.Info, error) {
	whole := ctx
	ctx, cancel := context.WithTimeout(ctx, e.waits())
	defer cancel()
	var why error // the last answer that was not cut off by the end of the patience
	for {
		info, err := ask(ctx)
		if other, ok := errors.AsType[*proxy.OtherContractError](err); ok {
			return nil, &exitError{code: exitUsage, err: other}
		}
		if err == nil {
			return info, nil
		}
		if why == nil || ctx.Err() == nil {
			why = err
		}
		select {
		case <-ctx.Done():
			return nil, &exitError{code: exitInfra, err: fmt.Errorf("no emulator answers at %s: %w%s", upstream, why, standsIn(whole, upstream, readyAddress))}
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// holdsCredential tells whether a variable can hold a credential, by its name.
func holdsCredential(name string) bool {
	name = strings.ToUpper(name)
	return secret.Speaks(name) || strings.HasPrefix(name, "AWS_")
}

// environ is what the command gets: the environment without its credentials, with everything pointed at
// this proxy, and with the emulator's own credentials.
func (s *session) environ(base, keep []string) ([]string, error) {
	ca, err := filepath.Abs(s.caFile)
	if err != nil {
		return nil, err
	}
	if s.ForwardURL() == "" {
		return nil, errors.New("there is no trap, and without one the command could reach the vendor")
	}
	client := emuvars.Client{URL: s.URL(), Address: s.Address(), CredentialsFile: s.clientFile}
	var creds *contract.Creds
	if s.creds != nil {
		creds = &s.creds.Creds
		if s.as != "" {
			limited := creds.As(s.as, s.folder.SignIn)
			creds = &limited
		}
		if client.Folder, err = filepath.Abs(filepath.Dir(s.creds.KeyFile)); err != nil {
			return nil, err
		}
	}
	set, err := emuvars.Of(s.folder, creds, client)
	if err != nil {
		return nil, err
	}
	set["SSL_CERT_FILE"] = ca
	// A module that is missing fails with a clear message, and is not an escape.
	set["GOPROXY"] = "off"
	maps.Copy(set, google.Variables(strings.TrimPrefix(s.ForwardURL(), "http://")))
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		set[name], set[strings.ToLower(name)] = s.ForwardURL(), s.ForwardURL()
	}
	set["NO_PROXY"] = strings.Join(localHosts, ",")
	set["no_proxy"] = set["NO_PROXY"]
	godebug := "x509sslcertoverrideplatform=1" // without it Go on macOS leaves SSL_CERT_FILE alone
	var out []string
	for _, entry := range base {
		name, value, _ := strings.Cut(entry, "=")
		_, replaced := set[name]
		switch {
		case replaced || contract.IsEmuName(name) || google.LeadsElsewhere(name): // an old EMU_ value would lead somewhere else
		case holdsCredential(name) && !slices.Contains(keep, name):
		case name == "GODEBUG" && value != "":
			godebug = value + "," + godebug
		case name == "GODEBUG":
		default:
			out = append(out, entry)
		}
	}
	set["GODEBUG"] = godebug
	for name, value := range set {
		out = append(out, name+"="+value)
	}
	slices.Sort(out)
	return out, nil
}

// downloadModules gets what a go command needs before the network is closed to it. When it fails, the
// command says what is missing.
func (e env) downloadModules(ctx context.Context, program string, args []string) {
	download := []string{"mod", "download"}
	if len(args) > 1 && args[0] == "-C" {
		download = append(args[:2:2], download...)
	}
	cmd := exec.CommandContext(ctx, program, download...)
	cmd.Env, cmd.Stdout, cmd.Stderr = e.environ, e.stderr, e.stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(e.stderr, "harness: warning: go mod download: %v\n", err)
	}
}

// execute runs the command and gives its exit code; -1 when a signal ended it or it did not start. ended is called before
// anything is said of it: a line that nobody reads any more can be the harness's last.
func (e env) execute(ctx context.Context, program string, command, environ []string, ended func()) int {
	cmd := exec.CommandContext(ctx, program, command[1:]...)
	cmd.Env, cmd.Stdout, cmd.Stderr = environ, e.stdout, e.stderr
	err := runGroup(cmd, e.stdin)
	ended()
	if cmd.ProcessState == nil {
		fmt.Fprintf(e.stderr, "harness: %s did not start: %v\n", command[0], err)
		return -1
	}
	if _, failed := errors.AsType[*exec.ExitError](err); ctx.Err() != nil {
		fmt.Fprintf(e.stderr, "harness: %s was stopped\n", command[0])
	} else if err != nil && !failed { // such as an output that nobody takes
		fmt.Fprintf(e.stderr, "harness: %s: %v\n", command[0], err)
	}
	return cmd.ProcessState.ExitCode()
}

// endRun writes run.json. The gate comes before the command: a run that did not pass says so, also when
// the command failed because of it.
func (e env) endRun(out string, run contract.Run, result *report.Result) error {
	err := e.gateError(result)
	switch {
	case len(result.NotJudged) > 0:
		run.Gate, run.Reasons = "not-judged", append(result.NotJudged, result.Reasons...)
	case len(result.Reasons) > 0:
		run.Gate, run.Reasons = "failed", result.Reasons
	default:
		run.Gate = "passed"
		if run.ExitCode != 0 {
			err = &exitError{code: exitCommand, err: fmt.Errorf("the gate passed, and %s ended with %d", run.Command, run.ExitCode)}
		}
	}
	data, jsonErr := contract.JSON(run)
	if jsonErr != nil {
		return jsonErr
	}
	if writeErr := files.Write(out, contract.RunFile, data, 0o644); writeErr != nil {
		return writeErr
	}
	return err
}

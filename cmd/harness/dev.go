package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func runDev(e env, args []string) error {
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	dir := fs.String("dir", "", "the emulator's folder, which is a Go module or in one")
	address := fs.String("emulator", "127.0.0.1:18090", "the address for the emulator")
	f := proxyFlags{failOn: "bar", mode: "endpoint"}
	fs.StringVar(&f.listen, "listen", "127.0.0.1:18080", "the address that clients use as the vendor's")
	fs.StringVar(&f.forward, "forward", "127.0.0.1:18081", "the address that HTTPS_PROXY points to, a trap")
	fs.StringVar(&f.out, "out", "", "the folder for the reports, which has none yet (default: they are not kept)")
	levelFlag(fs, &f.level)
	if err := e.parse(fs, args, "dir"); err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	if err := e.specTool(*dir, "").Fetch(ctx); err != nil { // the emulator embeds every subset
		return disagreed(err)
	}
	private, err := os.MkdirTemp("", "harness-dev-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(private) }()
	f.contract, f.upstream, f.creds = *dir, "http://"+*address, filepath.Join(private, "creds.json")
	if f.out == "" {
		f.out = filepath.Join(private, "reports")
	}
	binary := filepath.Join(private, "emulator")
	if err := e.buildEmulator(ctx, *dir, binary); err != nil {
		return err
	}

	running, end := context.WithCancel(context.Background()) // it ends after the proxy, which still needs it
	defer end()
	ended := make(chan error, 1)
	command := []string{"--listen", *address, "--creds-out", f.creds}
	if f.level != report.Info { // an emulator that was built with an older kit has no such flag
		command = append(command, "--log-level", f.level.String())
	}
	emulator := exec.CommandContext(running, binary, command...)
	emulator.Stdout, emulator.Stderr = e.stderr, e.stderr
	alive, dead := context.WithCancel(ctx)
	defer dead()
	go func() {
		ended <- runGroup(emulator, nil)
		dead()
	}()
	defer func() {
		end()
		if err := <-ended; err != nil {
			fmt.Fprintln(e.stderr, "harness: the emulator ended with", err)
		}
	}()

	s, err := e.devProxy(alive, f, ended)
	if err != nil {
		return err
	}
	defer s.removeClientFile()
	if err := s.sayClientFile(); err != nil {
		return errors.Join(err, s.abandon())
	}
	graph := ""
	for _, spec := range s.folder.Specs {
		if spec.Format == contract.FormatGraphQL {
			graph = " and " + s.URL() + s.folder.GraphQLPath() + " for GraphQL"
		}
	}
	fmt.Fprintf(e.stderr, "harness: use %s/ as the vendor's address%s, with the credentials in %s; ctrl-c ends it\n", s.URL(), graph, f.creds)
	died := false
	select {
	case <-ctx.Done():
	case err := <-ended:
		ended <- err // for the one who waits at the end
		died = true
	}
	result, err := e.finish(s, died)
	if err != nil {
		return err
	}
	err = e.gateError(result)
	if died {
		return &exitError{code: exitInfra, err: errors.New("the emulator ended by itself")}
	}
	return err
}

// buildEmulator builds the main package of an emulator's folder: cmd, beside the package that the tests
// import, or the folder itself.
func (e env) buildEmulator(ctx context.Context, dir, binary string) error {
	program, err := exec.LookPath("go")
	if err != nil {
		return usagef("dev: the emulator is built with go, and there is none: %w", err)
	}
	pkg := "."
	if info, err := os.Stat(filepath.Join(dir, "cmd")); err == nil && info.IsDir() {
		pkg = "./cmd"
	}
	build := exec.CommandContext(ctx, program, "build", "-o", binary, pkg)
	build.Dir, build.Env, build.Stdout, build.Stderr = dir, e.environ, e.stderr, e.stderr
	if err := build.Run(); err != nil {
		return usagef("dev: %s does not build: %w", dir, err)
	}
	return nil
}

// devProxy waits for the emulator's credentials, which it writes when it starts, and puts the proxy before
// it. ctx ends with the emulator, which can write them and then find its address taken.
func (e env) devProxy(ctx context.Context, f proxyFlags, ended chan error) (*session, error) {
	stopped := func() error {
		select {
		case err := <-ended:
			ended <- err // for the one who waits at the end
			return usagef("dev: the emulator does not start: %v", err)
		default:
			return &exitError{code: exitInfra, err: errors.New("it was stopped before the emulator started")}
		}
	}
	for {
		if _, err := os.Stat(f.creds); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, stopped()
		case <-time.After(20 * time.Millisecond):
		}
	}
	s, err := e.startProxy(ctx, f)
	if err == nil {
		if err = e.awaitEmulator(ctx, s, f.upstream); err == nil {
			return s, nil
		}
		err = errors.Join(err, s.abandon())
	}
	if ctx.Err() != nil {
		return nil, stopped()
	}
	return nil, err
}

package kit

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/kit/auth"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Main is the whole main function of an emulator. It reads the command line, starts the server and
// serves until it is interrupted. register adds the handlers. A flag that the emulator defines before
// Main is read before register is called.
func Main(contractFiles fs.FS, register func(*Server)) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if code := run(ctx, flag.CommandLine, os.Args[1:], contractFiles, register, os.Stderr); code != 0 {
		stop()
		os.Exit(code) //nolint:gocritic // stop was called
	}
}

// run gives an exit code: 2 for the command line and the contract files, 3 when it cannot listen.
func run(ctx context.Context, flags *flag.FlagSet, args []string, contractFiles fs.FS, register func(*Server), stderr io.Writer) int {
	listen := flags.String("listen", "127.0.0.1:18090", "the address to serve")
	creds := flags.String("creds-out", "creds.json", "where to write the credentials that clients need; the App's key goes beside it")
	scenario := flags.String("scenario", Baseline, "the scenario to start with, a file of scenarios/ without its .yaml")
	clock := flags.String("clock", "", "the time of objects, such as 2026-01-15T12:00:00Z (default: the scenario's)")
	logLevel := flags.String("log-level", "info", "debug, info or warn. Only at debug the log has what the error of a handler says: it can hold a part of a request")
	check := flags.Bool("check", false, "open the contract files, say whether they are right, and serve nothing")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, err error) int {
		_, _ = fmt.Fprintln(stderr, "emulator:", err)
		return code
	}
	if flags.NArg() > 0 {
		return fail(2, fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}
	level, err := report.ParseLevel(*logLevel)
	if err != nil {
		return fail(2, err)
	}
	options := []Option{WithScenario(*scenario), WithLogLevel(level), WithLog(func(line string) { _, _ = fmt.Fprintln(stderr, "emulator:", line) })}
	if *clock != "" {
		t, err := time.Parse(time.RFC3339, *clock)
		if err != nil {
			return fail(2, errors.New("--clock must be a time such as 2026-01-15T12:00:00Z"))
		}
		options = append(options, WithClock(t))
	}
	if *check {
		s, err := New(contractFiles, options...)
		if err != nil {
			return fail(2, err)
		}
		register(s)
		_, _ = fmt.Fprintf(stderr, "emulator: the contract files of %s are right\n", s.world.folder.Scope.Plugin)
		return 0
	}
	if err := auth.RemoveOld(*creds); err != nil {
		return fail(2, err)
	}
	options = append(options, WithCredsFile(*creds))
	if err := os.MkdirAll(filepath.Dir(*creds), 0o700); err != nil {
		return fail(2, err)
	}
	s, err := New(contractFiles, options...)
	if err != nil {
		return fail(2, err)
	}
	register(s)
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail(3, err)
	}
	server := s.HTTP()
	_, missing := s.missing()
	_, _ = fmt.Fprintf(stderr, "emulator: serves %s on http://%s, with the credentials in %s; %d operations have no handler\n", s.world.folder.Scope.Plugin, l.Addr(), *creds, len(missing))
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	select {
	case err := <-done:
		return fail(3, err)
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(end); err != nil {
		_ = server.Close() // a client that holds on does not keep the emulator up
	}
	return 0
}

// HTTP is a server for the emulator. What net/http itself says of an exchange can repeat a part of it, and goes the way of
// the emulator's log.
func (s *Server) HTTP() *http.Server {
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(httpLog{s}, "", 0)}
	if s.world.folder.UsesProtobuf() {
		server.Protocols = &http.Protocols{}
		server.Protocols.SetHTTP1(true)
		server.Protocols.SetUnencryptedHTTP2(true) // a gRPC client comes with it when there is no proxy
	}
	return server
}

type httpLog struct{ s *Server }

func (l httpLog) Write(line []byte) (int, error) {
	l.s.log("net/http says: " + said.Value(strings.TrimSpace(string(line))))
	return len(line), nil
}

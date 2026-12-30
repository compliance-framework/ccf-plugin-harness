package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/roots"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// proxyFlags are what `harness proxy` and `harness run` have in common.
type proxyFlags struct {
	contract, manifest, upstream, creds, out, failOn string
	coverage                                         string // of `harness run`; empty is none
	mode, listen, forward, caOut, publicURL          string
	allowPrivate                                     bool
	level                                            report.Level
	names                                            []string // of `harness proxy`
	ownAddresses                                     bool     // the same
}

// levelFlag adds --log-level.
func levelFlag(fs *flag.FlagSet, level *report.Level) {
	fs.Func("log-level", logLevelHelp, func(text string) error {
		if text == "" {
			return errors.New("is empty")
		}
		var err error
		*level, err = report.ParseLevel(text)
		return err
	})
}

const logLevelHelp = "debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level"

// define adds the flags. listen and forward are the default addresses.
func (f *proxyFlags) define(fs *flag.FlagSet, listen, forward string) {
	fs.StringVar(&f.contract, "contract", "", "the folder with scope.json, spec.lock, spec/ and harness.yaml")
	fs.StringVar(&f.manifest, "manifest", "", "a plugin's scope.yaml: judge by the whole plan, and leave the folder's scope.json unread")
	fs.StringVar(&f.upstream, "upstream", "", "the emulator's address, such as http://127.0.0.1:18090")
	fs.StringVar(&f.creds, "creds", "", "the creds.json that the emulator wrote; without it a token exchange cannot be judged and is refused")
	fs.StringVar(&f.out, "out", "", "the folder for the reports, which has none yet")
	fs.StringVar(&f.failOn, "fail-on", "bar", failOnHelp)
	fs.StringVar(&f.mode, "mode", proxy.ModeEndpoint, "what --forward is for. endpoint: a trap, where every connection is an escape. forward: a way in, for a client whose hosts are fixed")
	fs.StringVar(&f.listen, "listen", listen, "the address that clients use as the vendor's")
	fs.StringVar(&f.forward, "forward", forward, "the address that HTTPS_PROXY points to; empty: there is none, and a call that misses the endpoint goes unseen")
	fs.StringVar(&f.caOut, "ca-out", "", "where to write the certificates that a client of --forward has to trust (default: ca.pem in --out)")
	fs.StringVar(&f.publicURL, "public-url", "", "how clients reach the proxy, when that is another address (default: the one that they send)")
	levelFlag(fs, &f.level)
	fs.BoolVar(&f.allowPrivate, "allow-private-upstream", false, "the emulator may be on a private network, as in compose")
}

var proxyRequired = []string{"contract", "upstream", "out"}

// session is a proxy with its reports.
type session struct {
	*proxy.Proxy
	folder *contract.Folder
	creds  *proxy.Credentials // nil without --creds
	report *report.Writer
	gate   *report.Gate
	out    string
	caFile string
	level  report.Level

	as string // the actor whose credential the client gets; empty: the ones that may do everything

	forward   bool         // clients have the vendor's own addresses
	say       func(string) // on the terminal
	public    string       // how clients reach the proxy, when that is not URL
	clientDir string       // what clientFile has written; empty: nothing

	askedHits bool             // the emulator said which of its faults hit
	unhit     []contract.Fault // those that did not
}

func (e env) startProxy(ctx context.Context, f proxyFlags) (*session, error) {
	gate, err := report.NewGate(f.failOn, cmp.Or(f.coverage, "none"))
	if err != nil {
		return nil, err
	}
	folder, plan, err := f.open()
	if err != nil {
		return nil, err
	}
	e.signInNotes(folder)
	e.warnOfDebug(f.level, f.out)
	var creds *proxy.Credentials
	if f.creds != "" {
		if creds, err = proxy.ReadCredentials(f.creds); err != nil {
			return nil, err
		}
	}
	if f.caOut == "" {
		f.caOut = filepath.Join(f.out, "ca.pem")
	}
	reads, err := e.readsOf(folder, plan)
	if err != nil {
		return nil, err
	}
	w, err := report.New(f.out, report.Options{Scope: folder.Scope, Config: folder.Config, SignIn: folder.SignIn, Reads: reads, FailOn: gate.Name(), Level: f.level})
	if err != nil {
		return nil, err
	}
	say := func(line string) { fmt.Fprintln(e.stderr, "harness:", line) }
	p, err := proxy.Start(ctx, proxy.Options{Folder: folder, Report: w, Run: filepath.Base(f.out), Upstream: f.upstream, AllowPrivate: f.allowPrivate,
		Mode: f.mode, Listen: f.listen, Forward: f.forward, CAFile: f.caOut, Roots: roots.Read(e.getenv), Credentials: creds, Names: f.names, OwnAddresses: f.ownAddresses, PublicURL: f.publicURL, OtherScope: f.manifest != "", Log: say})
	if _, foreign := errors.AsType[*files.ForeignError](err); foreign {
		err = fmt.Errorf("%w. Give another place with --ca-out, or move the file away", err)
	}
	if err != nil {
		return nil, errors.Join(err, w.Abandon())
	}
	return &session{Proxy: p, folder: folder, creds: creds, report: w, gate: gate, out: f.out, caFile: f.caOut, level: f.level, forward: f.mode == proxy.ModeForward, public: strings.TrimSuffix(f.publicURL, "/"), say: say}, nil
}

// warnOfDebug says that the reports hold what was sent.
func (e env) warnOfDebug(level report.Level, out string) {
	if level == report.Debug {
		fmt.Fprintln(e.stderr, "harness:", report.ForDebug(out))
	}
}

// signInNotes says which part of a sign-in nothing looks for.
func (e env) signInNotes(folder *contract.Folder) {
	for _, note := range folder.SignIn.Notes {
		fmt.Fprintf(e.stderr, "harness: note: %s\n", note)
	}
}

func (f *proxyFlags) open() (*contract.Folder, *specs.Plan, error) {
	if f.manifest == "" {
		folder, err := contract.Open(os.DirFS(f.contract))
		if err == nil {
			err = folder.ToWrite()
		}
		return folder, nil, err
	}
	plan, err := readPlan(f.manifest, strings.Repeat("0", 40)) // nobody reads the commit of this scope
	if err != nil {
		return nil, nil, err
	}
	scope, err := specs.Project(plan, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	data, err := contract.JSON(scope)
	if err != nil {
		return nil, nil, err
	}
	folder, err := contract.OpenWithScope(os.DirFS(f.contract), data)
	if err == nil {
		err = folder.ToWrite()
	}
	return folder, &plan, err
}

// finish stops the proxy, judges the run and says how much there was to judge.
func (e env) finish(s *session, cut bool) (*report.Result, error) {
	result, err := e.endOf(s, cut)
	if err == nil {
		e.summarise(result, s.level)
	}
	return result, err
}

// endOf stops the proxy and judges the run. One that was cut short stays incomplete.
func (e env) endOf(s *session, cut bool) (*report.Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), proxy.ClosingTime)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		return nil, &exitError{code: exitInfra, err: errors.Join(err, s.report.Abandon())}
	}
	end := s.report.Close
	if cut {
		end = s.report.Stop
	} else if err := e.askOfFaults(s); err != nil {
		return nil, &exitError{code: exitInfra, err: errors.Join(err, s.report.Stop())}
	}
	if err := end(); err != nil {
		return nil, &exitError{code: exitInfra, err: err}
	}
	return s.gate.Judge(s.out)
}

// faultsTime is how long the emulator has to say which of its faults hit.
const faultsTime = 5 * time.Second

// askOfFaults has the emulator say which faults hit no call. One that cannot say it, because it is older or has ended, is
// no failure of the run.
func (e env) askOfFaults(s *session) error {
	ctx, cancel := context.WithTimeout(context.Background(), faultsTime)
	defer cancel()
	list, err := s.NeverHit(ctx)
	if err != nil {
		if s.level == report.Debug {
			fmt.Fprintf(e.stderr, "harness: the emulator does not say which of its faults hit: %v\n", err)
		}
		return nil
	}
	s.askedHits, s.unhit = true, list
	if len(list) == 0 {
		return nil
	}
	return s.report.NeverHit(list)
}

// abandon stops the proxy of a run that did not take place.
func (s *session) abandon() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return errors.Join(s.Close(ctx), s.report.Abandon())
}

func runProxy(e env, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	var f proxyFlags
	f.define(fs, "127.0.0.1:18080", "127.0.0.1:18081")
	fs.Func("name", "a name of this proxy for clients on its network, such as its service in compose. The certificate of --listen has it beside localhost. It is one word without a dot, and the flag can stand more than once", func(name string) error {
		f.names = append(f.names, name)
		return nil
	})
	fs.BoolVar(&f.ownAddresses, "own-addresses", false, "the certificate of --listen has the private addresses of this machine too, for clients on a network without names")
	if err := e.parse(fs, args, proxyRequired...); err != nil {
		return err
	}
	ctx, stop := e.untilEnded()
	defer stop()
	s, err := e.startProxy(ctx, f)
	if err != nil {
		return err
	}
	defer s.removeClientFile()
	if err := s.sayClientFile(); err != nil {
		return errors.Join(err, s.abandon())
	}
	trap := "HTTPS_PROXY is " + s.ForwardURL()
	if s.ForwardURL() == "" {
		trap = "there is no trap for calls that miss it"
	}
	fmt.Fprintf(e.stderr, "harness: the proxy listens on %s, %s, and the reports go to %s\n", s.URL(), trap, f.out)
	<-ctx.Done()
	result, err := e.finish(s, false)
	if err != nil {
		return err
	}
	return e.gateError(result)
}

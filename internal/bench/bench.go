// Package bench runs an emulator and the harness's proxy before it in one process, for tests.
package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Options say what to run.
type Options struct {
	Contract fs.FS
	Register func(*kit.Server)
	Kit      []kit.Option
	Reports  string // the folder for the reports
	Planned  func(*contract.Record, contract.Finding) bool
	Cases    bool // the requests are those of a conformance suite
	Level    report.Level
	Watch    proxy.Watcher
}

// Bench is an emulator with its proxy. Both listen on free ports of this machine.
type Bench struct {
	Folder  *contract.Folder
	Report  *report.Writer
	Proxy   *proxy.Proxy
	Creds   *proxy.Credentials
	Network *http.Transport // reaches the proxy; whatever misses it ends in the trap

	address  string // of the emulator, for its admin API
	private  string // for the credentials, which do not belong to the reports
	emulator *http.Server
	admin    http.Transport // one connection for many calls: a suite makes hundreds, and a machine has a limit on them
	lost     error          // of an escape; the trap has the lock
	tried    []string       // the hosts of the escapes since Forget; the same

	mu      sync.Mutex
	records []*contract.Record
	log     []string // of the emulator
}

func (b *Bench) say(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.log = append(b.log, line)
}

// Log gives what the emulator said so far, as its own log has it at the level. A test shows it when it fails, because
// nobody else sees it.
func (b *Bench) Log() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.log)
}

func (b *Bench) keep(r *contract.Record) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.records = append(b.records, r)
}

// Records gives the exchanges so far with their values, which the files have only at the level debug.
func (b *Bench) Records() []*contract.Record {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.records)
}

// Start starts both. The caller has to call Stop.
func Start(ctx context.Context, o Options) (*Bench, error) {
	b := &Bench{}
	returned := false
	defer func() {
		if !returned { // Register panics for an operation that nobody has, and a test can end in it: the keys go all the same
			_ = b.Stop()
		}
	}()
	err := b.start(ctx, o)
	returned = true
	if err != nil {
		return nil, errors.Join(err, b.Stop())
	}
	return b, nil
}

func (b *Bench) start(ctx context.Context, o Options) error {
	var err error
	if b.Folder, err = contract.Open(o.Contract); err != nil {
		return err
	}
	if b.private, err = os.MkdirTemp("", "harness-bench-"); err != nil {
		return err
	}
	file := filepath.Join(b.private, "creds.json")
	s, err := kit.New(o.Contract, append(o.Kit, kit.WithCredsFile(file), kit.WithLogLevel(o.Level), kit.WithLog(b.say))...)
	if err != nil {
		return err
	}
	o.Register(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b.address = "http://" + l.Addr().String()
	b.emulator = s.HTTP()
	go func() { _ = b.emulator.Serve(l) }() // it returns when Stop closes it
	if b.Creds, err = proxy.ReadCredentials(file); err != nil {
		return err
	}
	if b.Report, err = report.New(o.Reports, report.Options{Scope: b.Folder.Scope, Config: b.Folder.Config, SignIn: b.Folder.SignIn, FailOn: "bar", Planned: o.Planned, Cases: o.Cases, Level: o.Level, Keep: b.keep}); err != nil {
		return err
	}
	if b.Folder.UsesProtobuf() { // its clients speak TLS to the endpoint
		if err := theCA.make(); err != nil {
			return err
		}
	}
	b.Proxy, err = proxy.Start(ctx, proxy.Options{Folder: b.Folder, Report: b.Report, Upstream: b.address, Credentials: b.Creds, Authority: theCA.known(), Watch: o.Watch,
		Listen: "127.0.0.1:0", Forward: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	trap, err := url.Parse(b.Proxy.ForwardURL())
	if err != nil {
		return err
	}
	ours := strings.TrimPrefix(b.Proxy.URL(), "http://")
	b.Network = &http.Transport{Proxy: func(r *http.Request) (*url.URL, error) {
		if r.URL.Host == ours {
			return nil, nil
		}
		return trap, nil
	}}
	return nil
}

// Stop ends both. The reports are complete then, unless there is an error.
func (b *Bench) Stop() error {
	theTrap.forget(b) // from here on it writes nothing
	err := b.lost
	ctx, cancel := context.WithTimeout(context.Background(), proxy.ClosingTime)
	defer cancel()
	if b.Network != nil {
		b.Network.CloseIdleConnections()
	}
	if b.Proxy != nil {
		err = errors.Join(err, b.Proxy.Close(ctx))
	}
	switch {
	case b.Report == nil:
	case err != nil || b.Proxy == nil:
		err = errors.Join(err, b.Report.Abandon())
	default:
		err = b.Report.Close()
	}
	b.admin.CloseIdleConnections()
	if b.emulator != nil {
		err = errors.Join(err, b.emulator.Close())
	}
	if b.private != "" {
		err = errors.Join(err, os.RemoveAll(b.private))
	}
	return err
}

// escaped keeps the first error of a report that could not be written.
func (b *Bench) escaped(err error) {
	if b.lost == nil {
		b.lost = err
	}
}

// Admin calls the emulator's admin API, which is not behind the proxy. body is sent as JSON, or as it is
// when it is text. A nil answer is not read; a number in one is a json.Number.
func (b *Bench) Admin(ctx context.Context, method, path string, body, answer any) error {
	data, isText := body.([]byte)
	if !isText {
		var err error
		if data, err = json.Marshal(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, b.address+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	resp, err := b.admin.RoundTrip(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, bytes.TrimSpace(text))
	}
	if answer == nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber() // an id can have more digits than a float64
	return dec.Decode(answer)
}

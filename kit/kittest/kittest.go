// Package kittest gives a plugin's own tests an emulator, with the harness's proxy before it.
package kittest

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/bench"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// reportDirVar names a folder that keeps the reports, one folder in it for each test.
const reportDirVar = "HARNESS_REPORT_DIR"

// Env is an emulator that a test can use. The test fails at its end when an exchange breaks the
// specification, or when a client misses the endpoint.
type Env struct {
	URL        string // the address to use as the vendor's, with a / at its end
	GraphQLURL string
	GRPC       string             // host:port of the same address, for a client of gRPC; empty without a protobuf specification
	Creds      *proxy.Credentials // the emulator's token, its App, and what the scope's auth needs beside them: Basic, or Keys by header
	// CredentialsFile is the file that a client of the auth jwt-bearer signs in with; empty without that kind.
	CredentialsFile string

	t       testing.TB
	bench   *bench.Bench
	reports string
	refused []string
}

// Option changes how an emulator starts.
type Option func(*bench.Options)

// Scenario starts with a scenario of the emulator's folder that is not the baseline.
func Scenario(name string) Option {
	return func(o *bench.Options) { o.Kit = append(o.Kit, kit.WithScenario(name)) }
}

// Start starts an emulator on free ports, and stops it when the test ends. Tests can run at the same time,
// each with its own.
//
// It changes the proxy variables of the process, so that a client which ignores URL does not reach the
// vendor. Go reads them once, at the first request, so Start has to come before that; when it comes too late
// the test fails, because nothing would hold such a client back. A package whose other tests make requests, in
// whatever order they run, calls Trap in its TestMain.
func Start(t testing.TB, contractFiles fs.FS, register func(*kit.Server), options ...Option) *Env {
	t.Helper()
	level, err := report.ParseLevel(os.Getenv(report.LevelVar))
	if err != nil {
		t.Fatalf("kittest: %v", err)
	}
	if level == report.Debug {
		t.Log(report.ForDebug(os.Getenv(reportDirVar)))
	}
	o := bench.Options{Contract: contractFiles, Register: register, Reports: reportDir(t), Level: level}
	for _, option := range options {
		option(&o)
	}
	b, err := bench.Start(t.Context(), o)
	if err != nil {
		t.Fatalf("kittest: %v", err)
	}
	if err := b.Enclose(); err != nil {
		t.Fatalf("kittest: %v", errors.Join(err, b.Stop()))
	}
	e := &Env{URL: b.Proxy.URL() + "/", GraphQLURL: b.Proxy.URL() + b.Folder.GraphQLPath(), Creds: b.Creds, t: t, bench: b, reports: o.Reports}
	if b.Folder.UsesProtobuf() {
		e.GRPC = b.Proxy.Address()
	}
	t.Cleanup(e.end)
	if call := b.Folder.SignIn.JWT; call != nil {
		if e.CredentialsFile, err = b.Creds.WriteClientFile(t.TempDir(), b.Proxy.URL()+call.Path); err != nil {
			t.Fatalf("kittest: %v", err)
		}
	}
	return e
}

// Trap does what Start does to the proxy variables of the process, without an emulator:
//
//	func TestMain(m *testing.M) {
//		kittest.Trap()
//		os.Exit(m.Run())
//	}
//
// Requests to this machine, such as those to a server of httptest, go where they went before. When it comes too
// late itself, every Start says so.
//
// It also has the process trust the address of every emulator, which a client of gRPC reaches by TLS. Go reads its roots
// once, at the first TLS connection, so this comes before that. A Start with a protobuf specification does the same.
func Trap() { _ = bench.SetTrap() }

func (e *Env) end() {
	e.t.Helper()
	if err := e.bench.Stop(); err != nil {
		e.t.Errorf("kittest: %v", err)
		return
	}
	for _, line := range e.bench.Log() { // go test shows it when the test fails
		e.t.Log("the emulator says:", line)
	}
	gate, err := report.NewGate("bar", "none")
	if err != nil {
		e.t.Errorf("kittest: %v", err)
		return
	}
	gate.ExpectRefused(e.refused...)
	result, err := gate.Judge(e.reports)
	if err != nil {
		e.t.Errorf("kittest: %v", err)
		return
	}
	for _, reason := range append(result.Reasons, result.NotJudged...) {
		if strings.HasPrefix(reason, "tls-failed,") {
			reason += ": " + bench.WhyRefused()
		}
		e.t.Errorf("kittest: %s", reason)
	}
}

var unsafeInPath = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func reportDir(t testing.TB) string {
	t.Helper()
	kept := os.Getenv(reportDirVar)
	if kept == "" {
		return filepath.Join(t.TempDir(), "reports")
	}
	name := filepath.Join(kept, strings.Trim(unsafeInPath.ReplaceAllString(t.Name(), "_"), "."))
	for i, dir := 2, name; ; i++ {
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			return dir
		}
		dir = fmt.Sprintf("%s-%d", name, i)
	}
}

// Refused says that the test is about a client which the vendor refuses: the last answer of these operations may be a 401,
// or the errors of GraphQL, which fail a test that does not say so.
func (e *Env) Refused(operations ...string) { e.refused = append(e.refused, operations...) }

// Seed applies a scenario, YAML or JSON, on what the emulator holds.
func (e *Env) Seed(scenario string) {
	e.t.Helper()
	e.admin(http.MethodPost, "/_emu/seed", []byte(scenario), nil)
}

// Reset brings a scenario of the emulator's folder back, and takes every fault away.
func (e *Env) Reset(scenario string) {
	e.t.Helper()
	e.admin(http.MethodPost, "/_emu/reset", contract.ResetRequest{Scenario: scenario}, nil)
}

// Faults plants failures that the vendor documents, in the place of those before.
func (e *Env) Faults(faults ...contract.Fault) {
	e.t.Helper()
	if faults == nil {
		faults = []contract.Fault{}
	}
	e.admin(http.MethodPut, "/_emu/faults", contract.FaultList{Faults: faults}, nil)
}

// State gives the objects that the emulator holds, by resource and key. A number is a json.Number.
func (e *Env) State() map[string]map[string]map[string]any {
	e.t.Helper()
	var out map[string]map[string]map[string]any
	e.admin(http.MethodGet, "/_emu/state", nil, &out)
	return out
}

func (e *Env) admin(method, path string, body, answer any) {
	e.t.Helper()
	if err := e.bench.Admin(e.t.Context(), method, path, body, answer); err != nil {
		e.t.Fatalf("kittest: %v", err)
	}
}

// Transcript gives the exchanges so far, each with its verdict and with its values. The files of the run have those only
// at the log level debug, which HARNESS_LOG_LEVEL sets.
func (e *Env) Transcript() []*contract.Record {
	e.t.Helper()
	return e.bench.Records()
}

// Package conformance shows that an emulator answers as its specifications say. It makes its cases from
// the specification, the scope and cases.yaml, runs them with the client library that the plugin uses,
// through the harness's proxy, and compares what comes back with what the emulator holds.
package conformance

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// ReportDirVar names the folder for the reports. harness conformance run sets it; without it they go
// away with the test.
const ReportDirVar = "HARNESS_REPORT_DIR"

// Suite is an emulator, and a client of type C to drive it with.
type Suite[C any] struct {
	Contract fs.FS             // the contract files of the emulator
	Register func(*kit.Server) // its handlers
	// NewClient makes a client. Every case has one of its own, because a client can remember a rate limit
	// or a token.
	NewClient func(Endpoint) (C, error)
	Bindings  map[string]Call[C] // by operation. One that has use: auth needs none: its client calls it
	Cases     fs.FS              // cases.yaml, and more in cases/; the folder of the test when it is nil
}

// Call calls one operation with a client.
type Call[C any] func(context.Context, C, Input) (Output, error)

// Endpoint says how a client reaches the emulator.
type Endpoint struct {
	URL        string // the address to use as the vendor's host, with a / at its end; a base path goes behind it
	GraphQLURL string
	Transport  http.RoundTripper // every request has to go through it
	Auth       Auth
}

// Auth is a credential of the emulator.
type Auth struct {
	Kind     string // as in the scope: pat, bearer, github-app, basic, api-key or oauth2-client-credentials
	Token    string // for pat and bearer
	App      App    // for github-app
	User     string // for basic
	Password string
	// For oauth2-client-credentials: what a client gets its token with, and the address to use as the vendor's token
	// address. The token call has to go through the Transport too.
	ClientID, ClientSecret, TokenURL string
	Keys                             map[string]string // for api-key: the key of each header, such as X-Api-Key
	Params                           map[string]string // and of each parameter in the query, such as api_key
	// Where an operation wants a key together with a token or a user, each kind has the fields of the others too, and a
	// client has to send both.
}

// and fills what is empty with what another kind has.
func (a Auth) and(b Auth) Auth {
	if a.Keys == nil && a.Params == nil {
		a.Keys, a.Params = b.Keys, b.Params
	}
	if a.Token+a.User+a.ClientID == "" && a.App.ID == 0 {
		a.Token, a.App, a.User, a.Password = b.Token, b.App, b.User, b.Password
		a.ClientID, a.ClientSecret, a.TokenURL = b.ClientID, b.ClientSecret, b.TokenURL
	}
	return a
}

// App is a GitHub App with its installation.
type App struct {
	ID, InstallationID int64
	Key                []byte // the PEM of its private key
}

// Input has the parameters of a call, by their names in the specification.
type Input struct {
	params map[string]any
	asked  *asked   // the names that the binding has read
	names  []string // of the parameters that the operation has
	raw    func(context.Context, map[string]any) (Output, error)
}

// asked keeps names. A binding can read its parameters from several goroutines.
type asked struct {
	mu    sync.Mutex
	names map[string]bool
}

func (a *asked) add(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.names == nil {
		a.names = map[string]bool{}
	}
	a.names[name] = true
}

func (a *asked) all() map[string]bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return maps.Clone(a.names)
}

// Has tells whether a parameter has a value.
func (in Input) Has(name string) bool {
	in.asked.add(name)
	_, ok := in.params[name]
	return ok
}

// Value is a parameter as cases.yaml has it; nil when it has no value.
func (in Input) Value(name string) any {
	in.asked.add(name)
	return in.params[name]
}

// Path is a parameter of the path.
func (in Input) Path(name string) string { return in.Query(name) }

// Query is a parameter as text; empty when it has no value.
func (in Input) Query(name string) string {
	switch v := in.Value(name).(type) {
	case nil:
		return ""
	case string:
		return v
	case float64: // from the specification; a number of cases.yaml is a json.Number, with every digit
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		data, _ := json.Marshal(v) // it came from JSON
		return string(data)
	}
}

// Int is a parameter as a number; 0 when it has no value.
func (in Input) Int(name string) int {
	n, _ := strconv.Atoi(in.Query(name))
	return n
}

// Output is what a call gave.
type Output struct {
	Value any    // of the client library's type; nil: there is nothing to compare
	Next  string // the number or the cursor of the next page; empty on the last one
}

// Out is the output of a call.
func Out(value any, next string) Output { return Output{Value: value, Next: next} }

// NextPage reads the next page from the response of a client library: a field called NextPage, a number
// that is not 0, or NextPageToken, After or Cursor, a text. A library that has something else needs its
// own code.
func NextPage(response any) string {
	v := reflect.ValueOf(response)
	for v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	if f := v.FieldByName("NextPage"); f.IsValid() && f.CanInt() && f.Int() != 0 {
		return strconv.FormatInt(f.Int(), 10)
	}
	for _, name := range []string{"NextPageToken", "After", "Cursor"} {
		if f := v.FieldByName(name); f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
			return f.String()
		}
	}
	return ""
}

// HTTP is a binding that needs no client library, for a vendor that has none. There is no type to compare
// then. It sends whatever it is given, so it counts as one that reads every parameter of the operation: each needs
// a case that shows its effect, or a line under unchecked.
func HTTP[C any](ctx context.Context, _ C, in Input) (Output, error) {
	for _, name := range in.names {
		in.asked.add(name)
	}
	return in.raw(ctx, in.params)
}

// Run runs every case of a suite, each as a subtest, and applies the bar and the whole coverage.
func Run[C any](t *testing.T, s Suite[C]) {
	t.Helper()
	dir := os.Getenv(ReportDirVar)
	if dir == "" {
		dir = t.TempDir()
	}
	if s.Cases == nil {
		s.Cases = os.DirFS(".")
	}
	level, err := report.ParseLevel(os.Getenv(report.LevelVar))
	if err != nil {
		t.Fatal(err)
	}
	if level == report.Debug {
		t.Log(report.ForDebug(os.Getenv(ReportDirVar)))
	}
	d, err := newDriver(t.Context(), s, dir, level)
	if err != nil {
		t.Fatal(err)
	}
	result, reasons, err := d.run(t.Context())
	for _, line := range d.Log() { // go test shows it when the test fails
		t.Log("the emulator says:", line)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range result.Cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.Result != passed {
				t.Error(c.Reason)
			}
		})
	}
	for _, reason := range reasons {
		t.Error(reason)
	}
}

const passed, failed = "pass", "fail"

// result makes conformance.json from what the cases said.
func (d *driver[C]) result(cases []contract.CaseResult, coverage *contract.CoverageReport) *contract.ConformanceResult {
	out := &contract.ConformanceResult{Emulator: d.folder.Conformed(), Cases: cases, Unmapped: d.unmapped, Undeclared: d.undeclared, Unused: map[string][]string{}, Unchecked: []contract.UncheckedParam{}}
	for _, c := range cases {
		out.Summary.Cases++
		if c.Result == passed {
			out.Summary.Passed++
			if c.Reason != "" {
				out.Summary.Noted++
			}
		} else {
			out.Summary.Failed++
		}
	}
	for _, use := range contract.Uses() {
		u := coverage.Of(use)
		out.Coverage.Scoped += u.Scoped
		out.Coverage.Exercised += u.Exercised
		out.Coverage.Missing += len(u.Missing)
	}
	return out
}

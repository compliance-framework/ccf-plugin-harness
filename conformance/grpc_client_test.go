package conformance_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	depotclient "github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	depot "github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/conformance"
	depothandlers "github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const (
	getCrate   = depotclient.Service + "GetCrate"
	listCrates = depotclient.Service + "ListCrates"
	watch      = depotclient.Service + "WatchCrates"
)

func ofDepot(s conformance.Suite[depot.Client]) conformance.Suite[depot.Client] {
	s.Cases = os.DirFS("../internal/refgrpc/conformance")
	return s
}

// mainCases are the cases without those of cases/.
func mainCases(t *testing.T) fs.FS {
	t.Helper()
	data, err := os.ReadFile("../internal/refgrpc/conformance/cases.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{"cases.yaml": {Data: data}}
}

func casesOf(t *testing.T, s conformance.Suite[depot.Client], dir string, level report.Level) (map[string]contract.CaseResult, []string, *contract.ConformanceResult) {
	t.Helper()
	result, reasons, err := conformance.ExecuteAt(t.Context(), s, dir, level)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]contract.CaseResult{}
	for _, c := range result.Cases {
		out[c.ID] = c
	}
	return out, reasons, result
}

// Every fault that can be planted fails a case, or is under defaults. Nothing of an operation that is right does.
func TestThePlantedFaultsOfTheDepot(t *testing.T) {
	faults := map[string]struct{ op, id, want string }{
		"field-undeclared":  {getCrate, "/valid/bearer", "res.field-undeclared at /#100"},
		"wrong-enum":        {getCrate, "/valid/bearer", "res.body-invalid at /state"},
		"no-status":         {getCrate, "/valid/bearer", "res.header-missing at trailer/grpc-status"},
		"error-details":     {getCrate, "/valid/jwt-bearer", "res.error-envelope at trailer/grpc-status-details-bin"},
		"status-undeclared": {getCrate, "/error/404", "res.status-undeclared at trailer/grpc-status"},
		"same-token":        {listCrates, "/paginated", "res.pagination at /nextPageToken"},
		"page-too-long":     {listCrates, "/paginated", "res.pagination at /crates"},
		"filter-ignored":    {listCrates, "/valid/bearer/state", "the answer has 5 objects, and the emulator holds 1"},
		"default-forgotten": {getCrate, "/valid/bearer/sealed", "what is stored is not what is read back: /sealed"},
		"handler-missing":   {watch, "/valid/bearer", "not-implemented"},
	}
	if want := append(slices.Sorted(maps.Keys(faults)), depothandlers.None); len(want) != len(depothandlers.Faults()) {
		t.Errorf("there are the faults %v", depothandlers.Faults())
	}
	for name, fault := range faults {
		for way, s := range map[string]conformance.Suite[depot.Client]{"gRPC": depot.Suite(), "REST": depot.OverREST()} {
			if way == "REST" && fault.op != listCrates {
				continue // the others have no form over REST
			}
			t.Run(name+" over "+way, func(t *testing.T) {
				var err error
				if s.Register, err = depothandlers.With(name); err != nil {
					t.Fatal(err)
				}
				cases, _, _ := casesOf(t, ofDepot(s), t.TempDir()+"/out", report.Debug)
				if c := cases[fault.op+fault.id]; c.Result != "fail" || !strings.Contains(c.Reason, fault.want) {
					t.Errorf("got %+v, want %q", c, fault.want)
				}
				for id, c := range cases {
					if c.Result != "pass" && c.Op != fault.op && c.Op != "oauth2/token" {
						t.Errorf("%s fails too: %s", id, c.Reason)
					}
				}
			})
		}
	}
}

// Without a case that has another value than the default one, the field is still named.
func TestADefaultThatNoCaseTellsFromNothing(t *testing.T) {
	s := ofDepot(depot.Suite())
	s.Cases = mainCases(t)
	dir := t.TempDir() + "/out"
	casesOf(t, s, dir, report.Info)
	data, err := os.ReadFile(filepath.Join(dir, contract.CoverageFile))
	if err != nil {
		t.Fatal(err)
	}
	coverage, err := contract.ParseCoverageReport(contract.CoverageFile, data)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range coverage.Operations {
		found = found || o.Op == getCrate && slices.Contains(o.Defaults, "/sealed")
	}
	if !found {
		t.Errorf("/sealed is not under defaults: %s", data)
	}
}

// changedBy gives a suite with another binding for GetCrate.
func changedBy(change func(right conformance.Call[depot.Client]) conformance.Call[depot.Client]) conformance.Suite[depot.Client] {
	s := ofDepot(depot.Suite())
	s.Bindings[getCrate] = change(s.Bindings[getCrate])
	return s
}

func TestClientsThatDoSomethingWrong(t *testing.T) {
	type binding = conformance.Call[depot.Client]
	fails := func(change func(error) error) func(binding) binding {
		return func(right binding) binding {
			return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
				out, err := right(ctx, c, in)
				if err != nil {
					err = change(err)
				}
				return out, err
			}
		}
	}
	for name, tc := range map[string]struct {
		change   func(binding) binding
		id, want string // of a case that fails
	}{
		"an error without a code": {fails(func(error) error { return errors.New("it failed") }), "/error/404", "the client's error has no code of gRPC, so a plugin cannot tell that it stands for the status 404"},
		"another code":            {fails(func(error) error { return status.Error(codes.Internal, "x") }), "/error/401", "the client's error has the code INTERNAL, which does not stand for the status 401"},
		"no error":                {fails(func(error) error { return nil }), "/error/403", "the client takes the status 403 for an answer"},
		"another value": {func(right binding) binding {
			return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
				out, err := right(ctx, c, in)
				if crate, ok := out.Value.(depotclient.Object); ok && err == nil {
					crate["weight"] = "7"
				}
				return out, err
			}
		}, "/valid/bearer", "the client reads something else than the answer has: /weight"},
		"a field that is not sent": {func(right binding) binding {
			return func(ctx context.Context, c depot.Client, _ conformance.Input) (conformance.Output, error) {
				crate, err := c.Call(ctx, "GetCrate", depotclient.Object{"name": "depots/north/crates/open"})
				return conformance.Out(crate, ""), err
			}
		}, "/error/404", "the answer has the status 200"},
	} {
		t.Run(name, func(t *testing.T) {
			cases, _, _ := casesOf(t, changedBy(tc.change), t.TempDir()+"/out", report.Debug)
			if c := cases[getCrate+tc.id]; c.Result != "fail" || c.Reason != tc.want {
				t.Errorf("got %+v, want %q", c, tc.want)
			}
		})
	}
}

// A client over REST has what a host of its own has before every path, and one of gRPC has not.
func TestADepotBehindAPrefix(t *testing.T) {
	config, err := refgrpc.Contract.ReadFile(contract.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	if err := os.CopyFS(folder, refgrpc.Contract); err != nil {
		t.Fatal(err)
	}
	config = []byte(strings.Replace(string(config), "hosts: [depot.example.com]", "hosts: [depot.example.com], endpointPrefix: /api", 1))
	if err := os.WriteFile(filepath.Join(folder, contract.ConfigFile), config, 0o600); err != nil {
		t.Fatal(err)
	}
	s := ofDepot(depot.OverREST())
	s.Contract = os.DirFS(folder)
	right := s.NewClient
	s.NewClient = func(e conformance.Endpoint) (depot.Client, error) {
		e.URL += "api/"
		return right(e)
	}
	cases, reasons, _ := casesOf(t, s, t.TempDir()+"/out", report.Debug)
	for id, c := range cases {
		if c.Result != "pass" {
			t.Errorf("%s: %s", id, c.Reason)
		}
	}
	if len(reasons) > 0 {
		t.Errorf("got %q", reasons)
	}
}

func TestAnErrorThatWrapsItsCodeIsRight(t *testing.T) {
	s := changedBy(func(right conformance.Call[depot.Client]) conformance.Call[depot.Client] {
		return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
			out, err := right(ctx, c, in)
			if err != nil {
				err = fmt.Errorf("get a crate: %w", err)
			}
			return out, err
		}
	})
	cases, reasons, _ := casesOf(t, s, t.TempDir()+"/out", report.Debug)
	for id, c := range cases {
		if c.Result != "pass" {
			t.Errorf("%s: %s", id, c.Reason)
		}
	}
	if len(reasons) > 0 {
		t.Errorf("got %q", reasons)
	}
}

func TestAMissingBinding(t *testing.T) {
	s := ofDepot(depot.Suite())
	delete(s.Bindings, watch)
	cases, _, _ := casesOf(t, s, t.TempDir()+"/out", report.Debug)
	if c := cases[watch+"/binding"]; c.Result != "fail" || c.Reason != "the suite has no binding for it" {
		t.Errorf("got %+v", c)
	}
}

// A client that does not pass its context on is found by the time of its calls, and the case says so.
func TestAClientThatLosesTheNameOfTheCase(t *testing.T) {
	losing := func(right conformance.Call[depot.Client]) conformance.Call[depot.Client] {
		return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
			return right(metadata.NewOutgoingContext(ctx, metadata.MD{}), c, in)
		}
	}
	cases, reasons, _ := casesOf(t, changedBy(losing), t.TempDir()+"/out", report.Debug)
	for id, c := range cases {
		loses := slices.ContainsFunc(c.Notes, func(note string) bool {
			return strings.Contains(note, "does not pass the context of the binding on")
		})
		// An invalid request is made without the client.
		if want := c.Op == getCrate && !strings.Contains(id, "/invalid/") || c.Op == "oauth2/token"; c.Result != "pass" || loses != want {
			t.Errorf("%s: %+v, and the note is there: %v", id, c, loses)
		}
	}
	if len(reasons) > 0 {
		t.Errorf("got %q", reasons)
	}
}

// Without TLS that fits, the reason says what to do.
func TestAClientThatDoesNotTrustTheEmulator(t *testing.T) {
	s := ofDepot(depot.Suite())
	s.Cases = mainCases(t)
	right := s.NewClient
	var conns []*grpc.ClientConn // the suite closes what the right client has, and these would go on trying
	s.NewClient = func(e conformance.Endpoint) (depot.Client, error) {
		conn, err := grpc.NewClient(e.GRPC, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: x509.NewCertPool()})))
		if err != nil {
			return depot.Client{}, err
		}
		conns = append(conns, conn)
		c, err := right(e)
		if err != nil {
			return c, err
		}
		_ = c.Close()
		c.Client, err = depotclient.New(conn)
		return c, err
	}
	_, reasons, _ := casesOf(t, s, t.TempDir()+"/out", report.Debug)
	for _, conn := range conns {
		_ = conn.Close()
	}
	if !slices.ContainsFunc(reasons, func(r string) bool {
		return strings.HasPrefix(r, "tls-failed,") && strings.Contains(r, "take its roots from the system")
	}) {
		t.Errorf("got %q", reasons)
	}
}

// What a depot answers stands in no file and in no reason below the level debug.
func TestTheValuesOfTheDepotStayHidden(t *testing.T) {
	value := "zq" + strings.ToLower(rand.Text()[:12]) + "w"
	var results []string
	for _, level := range []report.Level{report.Info, report.Warn, report.Debug} {
		s := changedBy(func(right conformance.Call[depot.Client]) conformance.Call[depot.Client] {
			return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
				if _, err := right(ctx, c, in); err != nil {
					return conformance.Output{}, status.Error(status.Code(err), "no "+value)
				}
				return conformance.Out(map[string]any{value: value, "labels": map[string]any{value: value}}, ""), nil
			}
		})
		s.Register = func(k *kit.Server) {
			for op, h := range depothandlers.All() {
				k.Handle(op, func(r *kit.Request) (*kit.Response, error) {
					resp, err := h(r)
					if err != nil {
						return nil, kit.Code("NOT_FOUND", "no "+value)
					}
					if crate, ok := resp.Body.(kit.Object); ok && op == getCrate {
						crate = maps.Clone(crate)
						crate["labels"] = map[string]any{"owner": value, value: "x"}
						resp.Body = crate
					}
					return resp, nil
				})
			}
		}
		dir := filepath.Join(t.TempDir(), "out")
		cases, reasons, result := casesOf(t, s, dir, level)
		text := fmt.Sprint(reasons, result)
		for _, file := range textsOf(t, dir) {
			text += file
		}
		if at := strings.Index(text, value); at >= 0 != (level == report.Debug) {
			t.Errorf("%s: the value is there: %v: %s", level, at >= 0, text[max(0, at-200):min(len(text), max(at, 0)+100)])
		}
		all := ""
		for _, id := range slices.Sorted(maps.Keys(cases)) {
			all += fmt.Sprintln(id, cases[id].Result, cases[id].Verdicts)
		}
		if results = append(results, all); all != results[0] {
			t.Errorf("%s gives other results:\n%s\nat info\n%s", level, all, results[0])
		}
	}
}

// A client can have calls of several operations under way. Each is held against its own record, whichever ends first.
func TestCallsSideBySide(t *testing.T) {
	s := changedBy(func(right conformance.Call[depot.Client]) conformance.Call[depot.Client] {
		return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
			var others sync.WaitGroup
			for range 12 {
				others.Go(func() { _, _ = c.Call(ctx, "ListCrates", depotclient.Object{"parent": "depots/north"}) })
			}
			defer others.Wait()
			return right(ctx, c, in)
		}
	})
	for range 3 {
		cases, reasons, _ := casesOf(t, s, t.TempDir()+"/out", report.Info)
		for id, c := range cases {
			if c.Result != "pass" {
				t.Errorf("%s: %+v", id, c)
			}
		}
		if len(reasons) > 0 {
			t.Errorf("got %q", reasons)
		}
	}
}

// A case that fails says first that its calls were found by their time: they can be those of another one.
func TestAFailedCaseOfALostContext(t *testing.T) {
	const lost = "the client does not pass the context of the binding on, so its calls were taken for those of this case by their time; "
	s := changedBy(func(right conformance.Call[depot.Client]) conformance.Call[depot.Client] {
		return func(ctx context.Context, c depot.Client, in conformance.Input) (conformance.Output, error) {
			out, err := right(metadata.NewOutgoingContext(ctx, metadata.MD{}), c, in)
			if err == nil {
				out.Value = map[string]any{"name": "another"}
			}
			return out, err
		}
	})
	cases, _, _ := casesOf(t, s, t.TempDir()+"/out", report.Info)
	if got := cases[getCrate+"/valid/bearer"]; got.Reason != lost+"the client reads something else than the answer has: /name" || len(got.Notes) > 0 {
		t.Errorf("got %+v", got)
	}
}

// An emulator that looks whether the parent is there, and then has the same crates for each, breaks no specification.
func TestAParentThatNobodyFollows(t *testing.T) {
	always := func(right kit.Handler) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			if r.Body["parent"] == "depots/south" {
				r.Body["parent"] = "depots/north"
			}
			return right(r)
		}
	}
	for way, s := range map[string]conformance.Suite[depot.Client]{"gRPC": depot.Suite(), "REST": depot.OverREST()} {
		s = ofDepot(s)
		s.Register = func(k *kit.Server) {
			for op, h := range depothandlers.All() {
				if op == listCrates || op == watch {
					h = always(h)
				}
				k.Handle(op, h)
			}
		}
		cases, _, _ := casesOf(t, s, t.TempDir()+"/out", report.Info)
		for _, op := range []string{listCrates, watch} {
			if c := cases[op+"/valid/bearer/south"]; c.Reason != "the answer has 5 objects, and expect says that it is empty" {
				t.Errorf("%s, %s: %+v", way, op, c)
			}
		}
	}
}

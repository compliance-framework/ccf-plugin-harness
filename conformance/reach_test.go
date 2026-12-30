package conformance

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// dialled is a client of the depot with grpc-go.
type dialled struct {
	*client.Client
	conn  *grpc.ClientConn
	close func() error
}

func (d dialled) Close() error { return d.close() }

const depotService = "depot.v1.Depot/"

// overGRPC is the depot with grpc-go, and with one kind of auth. address gives where a client goes.
func overGRPC(t *testing.T, cases string, address func(Endpoint) string, more ...grpc.DialOption) Suite[dialled] {
	t.Helper()
	s := Suite[dialled]{Contract: refgrpc.Contract, Register: handlers.Register, Cases: fstest.MapFS{"cases.yaml": {Data: []byte(cases)}}, Bindings: map[string]Call[dialled]{}}
	s.NewClient = func(e Endpoint) (dialled, error) {
		if e.Auth.Token == "" {
			e.Auth.Token = "none" // the cases of jwt-bearer are not looked at here
		}
		options := append([]grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{})), grpc.WithPerRPCCredentials(fixed(e.Auth.Token))}, more...)
		conn, err := grpc.NewClient(address(e), options...)
		if err != nil {
			return dialled{}, err
		}
		c, err := client.New(conn)
		return dialled{c, conn, conn.Close}, err
	}
	call := func(method string, names ...string) {
		s.Bindings[depotService+method] = func(ctx context.Context, c dialled, in Input) (Output, error) {
			request := client.Object{}
			for _, name := range names {
				if in.Has(name) {
					request[name] = in.Value(name)
				}
			}
			if method == "WatchCrates" {
				events, err := c.Stream(ctx, method, request)
				return Out(events, ""), err
			}
			answer, err := c.Call(ctx, method, request)
			next, _ := answer["nextPageToken"].(string)
			return Out(answer, next), err
		}
	}
	call("GetCrate", "name")
	call("ListCrates", "parent", "state", "pageSize", "pageToken")
	call("WatchCrates", "parent")
	return s
}

type fixed string

func (f fixed) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(f)}, nil
}

func (fixed) RequireTransportSecurity() bool { return true }

func itsAddress(e Endpoint) string { return e.GRPC }

// ran runs a suite whose driver was changed, and gives the cases of one kind of auth by id.
func ran[C any](t *testing.T, s Suite[C], change func(*driver[C])) (map[string]contract.CaseResult, []string) {
	t.Helper()
	d, err := newDriver(t.Context(), s, t.TempDir()+"/out", report.Debug)
	if err != nil {
		t.Fatal(err)
	}
	change(d)
	result, reasons, err := d.run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]contract.CaseResult{}
	for _, c := range result.Cases {
		if c.Op != contract.TokenOperation && !strings.Contains(c.ID, "/"+contract.AuthJWTBearer) {
			out[c.ID] = c
		}
	}
	return out, reasons
}

func unchanged[C any](*driver[C]) {}

// The name of a file is a part of the id, and metadata is ASCII.
func TestAFileWithAnotherAlphabet(t *testing.T) {
	t.Parallel()
	const name = "größe 100%"
	s := overGRPC(t, depotCases, itsAddress)
	s.Cases.(fstest.MapFS)["cases/"+name+".yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  depot.v1.Depot/ListCrates:\n    params: { parent: depots/north, state: MOVING }\n    expect: { resource: crate, parent: depots/north, where: { state: MOVING } }\n")}
	cases, _ := ran(t, s, unchanged)
	for id, c := range cases {
		if c.Result != passed || len(c.Notes) > 0 && strings.Contains(strings.Join(c.Notes, ""), "context of the binding") {
			t.Errorf("%s: %+v", id, c)
		}
	}
	if c := cases[depotService+"ListCrates/valid/bearer/"+name]; len(c.Seqs) != 1 {
		t.Errorf("its call has another case: %+v", c)
	}
}

// What a client does when it is closed fails its own case, and no other.
func TestACloseThatGoesWrong(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		close func() error
		want  string
	}{
		"panics": {func() error { panic("closed twice") }, "Close of the client panics: closed twice"},
		"hangs":  {func() error { select {} }, "Close of the client does not end in time"},
	} {
		s := overGRPC(t, depotCases, itsAddress)
		right, first := s.NewClient, true
		s.NewClient = func(e Endpoint) (dialled, error) {
			c, err := right(e)
			if first {
				c.close = func() error { _ = c.conn.Close(); return tc.close() }
			}
			first = false
			return c, err
		}
		cases, _ := ran(t, s, func(d *driver[dialled]) { d.waits.closing = 2 * time.Second })
		for id, c := range cases {
			want := ""
			if id == depotService+"GetCrate/valid/bearer" {
				want = tc.want
			}
			if c.Reason != want && (want != "" || c.Result != passed) {
				t.Errorf("%s: %s: %+v", name, id, c)
			}
		}
	}
}

// A client that tries again by itself has a whole case for it. It is given up, its other cases are not tried, and the
// result says where it went and what NewClient has to do.
func TestAClientThatDoesNotReachTheEmulator(t *testing.T) {
	// Not side by side with others: the trap is that of the process, and what comes to it fails every suite that runs.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	const todo = "NewClient has to give the client the address that is in its Endpoint: GRPC for a client of gRPC"
	for name, tc := range map[string]struct {
		address string
		want    []string
	}{
		"the vendor's address": {"depot.example.com:443", []string{"nothing of the client came to the emulator", "it tried depot.example.com:443 instead", todo}},
		"nobody listens":       {closed.Addr().String(), []string{"nothing of the client came to the emulator", "it has no connection", todo}},
	} {
		s := overGRPC(t, depotCases, func(Endpoint) string { return tc.address }, grpc.WithDefaultCallOptions(grpc.WaitForReady(true)))
		begun := time.Now()
		cases, _ := ran(t, s, func(d *driver[dialled]) {
			d.waits.elsewhere, d.waits.first = 200*time.Millisecond, 600*time.Millisecond
		})
		if took := time.Since(begun); took > 50*time.Second {
			t.Errorf("%s: it took %v", name, took)
		}
		for _, method := range []string{"GetCrate", "ListCrates", "WatchCrates"} {
			first := depotService + method + "/valid/bearer"
			for _, want := range tc.want {
				if !strings.Contains(cases[first].Reason, want) {
					t.Errorf("%s: %s: %q has no %q", name, method, cases[first].Reason, want)
				}
			}
			if c := cases[depotService+method+"/error/404"]; c.Result != failed || !strings.HasSuffix(c.Reason, "the client does not reach the emulator: see "+first) {
				t.Errorf("%s: another case of it: %+v", name, c)
			}
		}
	}
}

// One that fails at once has nothing to be given up for, and the way out all the same.
func TestAClientThatGoesElsewhereAndSaysSo(t *testing.T) {
	// Not side by side with others either.
	cases, _ := ran(t, overGRPC(t, depotCases, func(Endpoint) string { return "depot.example.com:443" }), unchanged)
	for _, kind := range []string{"/valid/bearer", "/error/404"} {
		if reason := cases[depotService+"GetCrate"+kind].Reason; !strings.Contains(reason, "the client made no call of the operation") || !strings.Contains(reason, "it tried depot.example.com:443 instead. NewClient has to give") {
			t.Errorf("%s: %q", kind, reason)
		}
	}
}

// A client that takes its time is no lost one, and neither is one that hangs after it asked.
func TestASlowClientThatReachesTheEmulator(t *testing.T) {
	s := overGRPC(t, depotCases, itsAddress)
	right := s.Bindings[depotService+"GetCrate"]
	var calls atomic.Int32
	const nobody = "depots/north/crates/none" // which one case asks for
	s.Bindings[depotService+"GetCrate"] = func(ctx context.Context, c dialled, in Input) (Output, error) {
		if calls.Add(1) == 1 {
			time.Sleep(400 * time.Millisecond)
		}
		out, err := right(ctx, c, in)
		if in.Query("name") == nobody {
			<-ctx.Done()
		}
		return out, err
	}
	cases, _ := ran(t, s, func(d *driver[dialled]) {
		d.waits.elsewhere, d.waits.first, d.limit = 100*time.Millisecond, 2*time.Second, 3*time.Second
	})
	var bad []string
	for id, c := range cases {
		if c.Result != passed {
			bad = append(bad, id+": "+c.Reason)
		}
	}
	if want := []string{depotService + "GetCrate/error/404: it does not end in time"}; !slices.Equal(bad, want) {
		t.Errorf("got %q", bad)
	}
}

// NewClient is the client's code too.
func TestANewClientThatGoesWrong(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		do   func() error
		want string
	}{
		"panics": {func() error { panic("no file") }, "NewClient with bearer panics: no file"},
		"hangs":  {func() error { select {} }, "nothing of the client came to the emulator in 1 seconds"},
	} {
		s := overGRPC(t, depotCases, itsAddress)
		right := s.NewClient
		s.NewClient = func(e Endpoint) (dialled, error) {
			if err := tc.do(); err != nil {
				return dialled{}, err
			}
			return right(e)
		}
		cases, _ := ran(t, s, func(d *driver[dialled]) {
			d.waits.elsewhere, d.waits.first = 100*time.Millisecond, 200*time.Millisecond
		})
		if c := cases[depotService+"GetCrate/valid/bearer"]; c.Result != failed || !strings.HasPrefix(c.Reason, tc.want) {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// go test ends a process that takes too long, and what it had found is gone. The cases that there is no time for say so.
func TestTheResultsOfASuiteWithoutTime(t *testing.T) {
	s := overGRPC(t, depotCases, itsAddress)
	right := s.Bindings[depotService+"ListCrates"]
	s.Bindings[depotService+"ListCrates"] = func(ctx context.Context, c dialled, in Input) (Output, error) {
		if _, err := right(ctx, c, in); err != nil {
			return Output{}, err
		}
		<-ctx.Done()
		return Output{}, ctx.Err()
	}
	begun := time.Now()
	cases, _ := ran(t, s, func(d *driver[dialled]) { d.lastStart = time.Now().Add(3 * time.Second) })
	if took := time.Since(begun); took > 15*time.Second {
		t.Errorf("it took %v", took)
	}
	if c := cases[depotService+"GetCrate/valid/bearer"]; c.Result != passed {
		t.Errorf("a case before it: %+v", c)
	}
	if c := cases[depotService+"ListCrates/valid/bearer"]; c.Reason != "it does not end in time" {
		t.Errorf("the case that hangs: %+v", c)
	}
	if c := cases[depotService+"WatchCrates/valid/bearer"]; c.Result != failed || !strings.Contains(c.Reason, "go test -timeout") {
		t.Errorf("a case after it: %+v", c)
	}
	now := time.Now()
	for limit, want := range map[time.Duration]time.Duration{time.Minute: 45 * time.Second, 20 * time.Minute: 20*time.Minute - ending} {
		if got := lastStart(now, now.Add(limit)).Sub(now); got != want {
			t.Errorf("with %v the last case begins after %v, want %v", limit, got, want)
		}
	}
}

// A client that lists, and then asks for the details of each, is right.
func TestDetailsAfterAListOverGRPC(t *testing.T) {
	t.Parallel()
	s := overGRPC(t, depotCases, itsAddress)
	list := s.Bindings[depotService+"ListCrates"]
	s.Bindings[depotService+"ListCrates"] = func(ctx context.Context, c dialled, in Input) (Output, error) {
		out, err := list(ctx, c, in)
		if err != nil {
			return out, err
		}
		crates, _ := out.Value.(client.Object)["crates"].([]any)
		for _, crate := range crates {
			if _, err := c.Call(ctx, "GetCrate", client.Object{"name": crate.(map[string]any)["name"]}); err != nil {
				return out, err
			}
		}
		return out, nil
	}
	cases, _ := ran(t, s, unchanged)
	if _, there := cases[depotService+"ListCrates/effect/state"]; !there {
		t.Error("no case shows the effect of state")
	}
	for id, c := range cases {
		if c.Result != passed {
			t.Errorf("%s: %s", id, c.Reason)
		}
	}
}

// A mask on a list leaves the rest to a call for each item.
func TestDetailsThatAListOverGRPCDoesNotHave(t *testing.T) {
	t.Parallel()
	for name, wrong := range map[string]bool{"as they are": false, "those of another": true} {
		cases := depotCases
		if wrong { // with both crates in one list
			cases = strings.NewReplacer(", state: STORED }", " }", ", where: { state: STORED } }", " }").Replace(cases)
		}
		s := overGRPC(t, cases, itsAddress)
		s.Bindings[depotService+"ListCrates"] = func(ctx context.Context, c dialled, in Input) (Output, error) {
			request := client.Object{"readMask": "name,state"}
			for _, name := range []string{"parent", "state", "pageSize", "pageToken"} {
				if in.Has(name) {
					request[name] = in.Value(name)
				}
			}
			answer, err := c.Call(ctx, "ListCrates", request)
			if err != nil {
				return Output{}, err
			}
			next, _ := answer["nextPageToken"].(string)
			crates, _ := answer["crates"].([]any)
			for i, crate := range crates {
				if crates[i], err = c.Call(ctx, "GetCrate", client.Object{"name": crate.(map[string]any)["name"]}); err != nil {
					return Output{}, err
				}
			}
			if wrong && len(crates) > 1 {
				one, other := crates[0].(client.Object), crates[1].(client.Object)
				one["createTime"], other["createTime"] = other["createTime"], one["createTime"]
			}
			return Out(answer, next), nil
		}
		results, reasons := ran(t, s, unchanged)
		for id, c := range results {
			if !wrong && c.Result != passed {
				t.Errorf("%s: %s: %s", name, id, c.Reason)
			}
		}
		if got := results[depotService+"ListCrates/valid/bearer"].Reason; wrong && !strings.Contains(got, "/crates/createTime. The answer has no such field there") {
			t.Errorf("%s: %q, %q", name, got, reasons)
		}
	}
}

// The address works as it is also in the cases of the token, whose address belongs to no specification.
func TestAnAddressWithASlashInEveryCase(t *testing.T) {
	t.Parallel()
	s := ofDepot(depotCases)
	s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "returns (Crate);", "returns (Crate) {\n    option (google.api.http) = { get: \"/v1/{name=depots/*/crates/*}\" };\n  }"},
		[3]string{"spec/depot.index.json", "\"path\": \"/depot.v1.Depot/GetCrate\"", "\"path\": \"/depot.v1.Depot/GetCrate\", \"rest\": [{ \"method\": \"GET\", \"path\": \"/v1/{name=depots/*/crates/*}\" }]"})
	s.Bindings[depotService+"GetCrate"] = func(ctx context.Context, e Endpoint, in Input) (Output, error) {
		do := func(r *http.Request, err error, into any) error {
			if err != nil {
				return err
			}
			resp, err := e.Transport.RoundTrip(r)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				return statusError(resp.StatusCode)
			}
			return json.NewDecoder(resp.Body).Decode(into)
		}
		if e.Auth.signs() {
			assertion, err := e.Auth.sign(e.Auth.TokenURL)
			if err != nil {
				return Output{}, err
			}
			form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, e.Auth.TokenURL, strings.NewReader(form.Encode()))
			if err == nil {
				r.Header.Set("Content-Type", formType)
			}
			var answer struct {
				Token string `json:"access_token"`
			}
			if err := do(r, err, &answer); err != nil {
				return Output{}, err
			}
			e.Auth.Token = answer.Token
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, e.URL+"/v1/"+in.Query("name"), nil)
		if err == nil {
			r.Header.Set("Authorization", "Bearer "+e.Auth.Token)
		}
		var crate map[string]any
		if err := do(r, err, &crate); err != nil {
			return Output{}, err
		}
		return Out(crate, ""), nil
	}
	if got, reasons := fails(t, s); len(got)+len(reasons) > 0 {
		t.Errorf("got %v, %q", got, reasons)
	}
}

package handlers_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/forged"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// rig is the emulator behind the proxy, with grpc-go as its client.
type rig struct {
	depot
	conn   *grpc.ClientConn
	creds  *proxy.Credentials
	key    *rsa.PrivateKey // of the emulator's client
	proxy  *proxy.Proxy
	report *report.Writer
	out    string
}

func newRig(t *testing.T, fault string) *rig {
	t.Helper()
	register, err := handlers.With(fault)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &rig{out: filepath.Join(dir, "out")}
	s, err := kit.New(refgrpc.Contract, kit.WithCredsFile(filepath.Join(dir, "creds.json")), kit.WithLog(func(line string) { t.Log(line) }))
	if err != nil {
		t.Fatal(err)
	}
	register(s)
	emulator := httptest.NewServer(s.Handler())
	t.Cleanup(emulator.Close)
	if r.creds, err = proxy.ReadCredentials(filepath.Join(dir, "creds.json")); err != nil {
		t.Fatal(err)
	}
	r.key = keyIn(t, filepath.Join(dir, r.creds.JWT.CredentialsFile))
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	if r.report, err = report.New(r.out, report.Options{Scope: folder.Scope, Config: folder.Config, SignIn: folder.SignIn, FailOn: "bar"}); err != nil {
		t.Fatal(err)
	}
	r.proxy, err = proxy.Start(t.Context(), proxy.Options{Folder: folder, Report: r.report, Upstream: emulator.URL, Credentials: r.creds, Listen: "127.0.0.1:0", Forward: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.proxy.Close(context.Background()) })
	r.conn = dial(t, strings.TrimPrefix(r.proxy.URL(), "http://"))
	c, err := client.New(r.conn)
	if err != nil {
		t.Fatal(err)
	}
	r.depot = depot{c, as(t, r.creds.Bearer)}
	return r
}

func dial(t *testing.T, target string, options ...grpc.DialOption) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(target, append(options, grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// as is the context of a client with a token.
func as(t *testing.T, token string) context.Context {
	return metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+token)
}

func keyIn(t *testing.T, name string) *rsa.PrivateKey {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Key string `json:"private_key"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(file.Key))
	if block == nil {
		t.Fatal("the credentials file has no key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key.(*rsa.PrivateKey)
}

// signed is a JWT of the emulator's client. aud is empty for one that goes to the API.
func (r *rig) signed(t *testing.T, key *rsa.PrivateKey, aud string) string {
	t.Helper()
	return forged.Sign(t, key, r.creds.JWT.KeyID, forged.Good(r.creds.JWT.ClientID, aud, time.Now()), nil)
}

// end stops the proxy, and gives the records and what the bar says of them.
func (r *rig) end(t *testing.T) ([]*contract.Record, *report.Result) {
	t.Helper()
	_ = r.conn.Close()
	if err := errors.Join(r.proxy.Close(t.Context()), r.report.Close()); err != nil {
		t.Fatal(err)
	}
	gate, err := report.NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(r.out)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(r.out, contract.TranscriptFile))
	if err != nil {
		t.Fatal(err)
	}
	var records []*contract.Record
	for line := range strings.Lines(string(data)) {
		record, err := contract.ParseRecord("record.json", []byte(line))
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records, result
}

// defaults are the fields of an operation that had their default value in every answer.
func (r *rig) defaults(t *testing.T, op string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.out, contract.CoverageFile))
	if err != nil {
		t.Fatal(err)
	}
	var coverage contract.CoverageReport
	if err := json.Unmarshal(data, &coverage); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(coverage.Operations, func(o contract.OperationCoverage) bool { return o.Op == op })
	if i < 0 {
		t.Fatalf("%s is not in the coverage", op)
	}
	return coverage.Operations[i].Defaults
}

const (
	getCrate   = client.Service + "GetCrate"
	listCrates = client.Service + "ListCrates"
)

// The table of the design: what the harness has to say of each fault, planted in the emulator or in the client.
func TestPlantedFaults(t *testing.T) {
	get := func(r *rig, _ *testing.T) error {
		_, err := r.call("GetCrate", client.Object{"name": north + "/crates/c-1"})
		return err
	}
	getAs := func(token func(*rig, *testing.T) string) func(*rig, *testing.T) error {
		return func(r *rig, t *testing.T) error {
			_, err := r.Call(as(t, token(r, t)), "GetCrate", client.Object{"name": north + "/crates/c-1"})
			return err
		}
	}
	list := func(size, pages int) func(*rig, *testing.T) error {
		return func(r *rig, _ *testing.T) error {
			request := client.Object{"parent": north, "pageSize": size, "state": "STORED"}
			for range pages {
				page, err := r.call("ListCrates", request)
				if err != nil {
					return err
				}
				request["pageToken"] = page["nextPageToken"]
			}
			return nil
		}
	}
	// endless opens a call whose client never ends its side, and waits a second for the answer.
	endless := func(path string) func(*rig, *testing.T) error {
		return func(r *rig, t *testing.T) error {
			ctx, stop := context.WithTimeout(r.ctx, 3*time.Second)
			defer stop()
			stream, err := r.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, path)
			if err != nil {
				return err
			}
			if err := stream.SendMsg(&emptypb.Empty{}); err != nil {
				t.Log("the message:", err)
			}
			begun, err := time.Now(), stream.RecvMsg(&emptypb.Empty{})
			if status.Code(err) != codes.Unimplemented || time.Since(begun) > time.Second {
				t.Errorf("after %s the client has %v", time.Since(begun), err)
			}
			return err
		}
	}
	// foreign has a good token, and somewhere else a JWT that another key signed.
	foreign := func(ctx func(context.Context, string) context.Context, name func(string) string) func(*rig, *testing.T) error {
		return func(r *rig, t *testing.T) error {
			other, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			text := r.signed(t, other, "")
			_, err = r.Call(ctx(r.ctx, text), "GetCrate", client.Object{"name": name(text)})
			return err
		}
	}
	in := func(header string) func(context.Context, string) context.Context {
		return func(ctx context.Context, text string) context.Context {
			return metadata.AppendToOutgoingContext(ctx, header, text) // grpc-go encodes it for -bin
		}
	}
	crate := func(string) string { return north + "/crates/c-1" }
	seen := map[string]bool{}
	for _, tc := range []struct {
		name    string // a value of --fault, or a fault of the client
		call    func(*rig, *testing.T) error
		verdict contract.Verdict
		op      string
		kind    string     // of the only finding
		code    codes.Code // that the client has
		more    int        // records before the one in question
	}{
		{"none", get, contract.OK, getCrate, "", codes.OK, 0},
		{"field-undeclared", get, contract.ResponseViolation, getCrate, contract.ResFieldUndeclared, codes.OK, 0},
		{"wrong-enum", get, contract.ResponseViolation, getCrate, contract.ResBodyInvalid, codes.OK, 0},
		{"no-status", get, contract.ResponseViolation, getCrate, contract.ResHeaderMissing, codes.Internal, 0},
		{"error-details", get, contract.ResponseViolation, getCrate, contract.ResErrorEnvelope, codes.Internal, 0},
		{"status-undeclared", get, contract.ResponseViolation, getCrate, contract.ResStatusUndeclared, codes.Aborted, 0},
		{"same-token", list(1, 2), contract.ResponseViolation, listCrates, contract.ResPagination, codes.OK, 1},
		{"page-too-long", list(2, 1), contract.ResponseViolation, listCrates, contract.ResPagination, codes.OK, 0},
		{"default-forgotten", get, contract.OK, getCrate, "", codes.OK, 0},       // the wire does not tell it, and coverage.json has the field
		{"filter-ignored", list(9, 1), contract.OK, listCrates, "", codes.OK, 0}, // no specification says that this is wrong; a case of the conformance suite does
		{"handler-missing", func(r *rig, _ *testing.T) error {
			_, err := r.Stream(r.ctx, "WatchCrates", client.Object{"parent": north})
			return err
		}, contract.NotImplemented, client.Service + "WatchCrates", "", codes.Unimplemented, 0},

		{"request-required", func(r *rig, _ *testing.T) error { _, err := r.call("GetCrate", client.Object{}); return err },
			contract.RequestViolation, getCrate, contract.ReqBodyInvalid, codes.InvalidArgument, 0},
		{"request-field", func(r *rig, _ *testing.T) error {
			request := wrapperspb.String(open) // its field 1 is a text too
			request.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
			return r.conn.Invoke(r.ctx, "/"+getCrate, request, &emptypb.Empty{})
		}, contract.RequestViolation, getCrate, contract.ReqBodyFieldUndeclared, codes.OK, 0},
		{"request-unscoped", endless("/" + client.Service + "Load"), contract.UnscopedOperation, client.Service + "Load", "", codes.Unimplemented, 0},
		{"request-unknown", endless("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"), contract.UnknownOperation, "", "", codes.Unimplemented, 0},

		{"jwt", getAs(func(r *rig, t *testing.T) string { return r.signed(t, r.key, "") }), contract.OK, getCrate, "", codes.OK, 0},
		{"foreign-jwt", getAs(func(r *rig, t *testing.T) string {
			other, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			return r.signed(t, other, "")
		}), contract.RequestViolation, getCrate, contract.ReqForeignCredential, codes.Unauthenticated, 0},
		{"foreign-jwt-in-metadata", foreign(in("x-goog-iam-authorization-token"), crate), contract.RequestViolation, getCrate, contract.ReqForeignCredential, codes.Unauthenticated, 0},
		{"foreign-jwt-in-binary-metadata", foreign(in("x-goog-token-bin"), crate), contract.RequestViolation, getCrate, contract.ReqForeignCredential, codes.Unauthenticated, 0},
		{"foreign-jwt-in-a-message", foreign(func(ctx context.Context, _ string) context.Context { return ctx }, func(text string) string { return north + "/crates/" + text }),
			contract.RequestViolation, getCrate, contract.ReqForeignCredential, codes.Unauthenticated, 0},
		{"assertion-as-token", getAs(func(r *rig, t *testing.T) string {
			return r.signed(t, r.key, "https://auth.depot.example.com/token")
		}),
			contract.RequestViolation, getCrate, contract.ReqAuthShape, codes.Unauthenticated, 0},
	} {
		seen[tc.name] = true
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fault := tc.name
			if !slices.Contains(handlers.Faults(), fault) {
				fault = handlers.None
			}
			r := newRig(t, fault)
			if err := tc.call(r, t); status.Code(err) != tc.code {
				t.Errorf("the client has the error %v", err)
			}
			records, result := r.end(t)
			if len(records) != tc.more+1 || records[tc.more].Verdict != tc.verdict || records[tc.more].Op != tc.op {
				t.Fatalf("got %+v", records)
			}
			for _, before := range records[:tc.more] {
				if before.Verdict != contract.OK {
					t.Errorf("before it: %+v", before)
				}
			}
			findings := records[tc.more].Findings
			if tc.kind == "" && len(findings) > 0 || tc.kind != "" && (len(findings) != 1 || findings[0].Kind != tc.kind) {
				t.Errorf("got the findings %+v, want %q", findings, tc.kind)
			}
			if (len(result.Reasons) > 0) != (tc.verdict != contract.OK) || len(result.NotJudged) != 0 {
				t.Errorf("the gate says %+v", result)
			}
			if tc.op != getCrate || tc.verdict != contract.OK {
				return
			}
			// The crate is sealed. Without the field a client reads the opposite, and only the report shows it.
			if forgotten := slices.Contains(r.defaults(t, getCrate), "/sealed"); forgotten != (tc.name == "default-forgotten") {
				t.Errorf("sealed is among the fields with their default value: %v", forgotten)
			}
		})
	}
	for _, name := range handlers.Faults() {
		if !seen[name] {
			t.Errorf("%s is not tried", name)
		}
	}
}

// A client that calls the vendor's own address, and one that has no credentials and asks the machine it runs on for some.
func TestEscapes(t *testing.T) {
	for name, tc := range map[string]struct {
		call func(*rig, *testing.T, string)
		host string
	}{
		"base-url-ignored": {func(r *rig, t *testing.T, forward string) {
			through := func(ctx context.Context, address string) (net.Conn, error) { // as grpc-go does with HTTPS_PROXY
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", forward)
				if err != nil {
					return nil, err
				}
				if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", address, address); err != nil {
					return nil, err
				}
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					return nil, err
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return nil, errors.Join(errors.New(resp.Status), conn.Close())
				}
				return conn, nil
			}
			c, err := client.New(dial(t, "passthrough:///depot.example.com:443", grpc.WithContextDialer(through)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Call(r.ctx, "GetCrate", client.Object{"name": open}); status.Code(err) != codes.Unavailable {
				t.Errorf("the vendor answered: %v", err)
			}
		}, "depot.example.com:443"},
		"no-credentials": {func(_ *rig, t *testing.T, forward string) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+forward+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Metadata-Flavor", "Google")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if _ = resp.Body.Close(); resp.StatusCode == http.StatusOK {
				t.Error("the metadata server answered")
			}
		}, "metadata.google.internal:80"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, handlers.None)
			tc.call(r, t, strings.TrimPrefix(r.proxy.ForwardURL(), "http://"))
			if records, result := r.end(t); len(records) != 0 || len(result.Reasons) != 1 || !strings.HasPrefix(result.Reasons[0], "run.escape: "+tc.host+", ") {
				t.Errorf("got %+v with %+v", records, result)
			}
		})
	}
}

// The same handler answers the REST form of a method, and nothing in it is another one for that.
func TestTheDepotOverREST(t *testing.T) {
	r := newRig(t, handlers.None)
	get := func(path string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.proxy.URL()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+r.creds.Bearer)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	code, page := get("/v1/depots/north/crates?pageSize=2&state=STORED")
	if crates, _ := page["crates"].([]any); code != 200 || len(crates) != 2 || page["nextPageToken"] == nil {
		t.Errorf("got %d %v", code, page)
	}
	token, _ := page["nextPageToken"].(string)
	code, page = get("/v1/depots/north/crates?page_size=2&state=STORED&page_token=" + token)
	if crates, _ := page["crates"].([]any); code != 200 || len(crates) != 2 {
		t.Errorf("the next page: %d %v", code, page)
	}
	code, page = get("/v1/depots/none/crates")
	if e, _ := page["error"].(map[string]any); code != 404 || e["status"] != "NOT_FOUND" || e["message"] != "Not Found" {
		t.Errorf("an error: %d %v", code, page)
	}
	records, result := r.end(t)
	if len(records) != 3 || len(result.Reasons)+len(result.NotJudged) != 0 {
		t.Errorf("%d records, and the gate says %+v", len(records), result)
	}
}

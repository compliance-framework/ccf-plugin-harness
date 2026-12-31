package kit

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	refclient "github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
)

func (d *depot) plant(t *testing.T, fault string) {
	t.Helper()
	knownToken = d.Creds().Token
	plant(t, d.Handler(), fault)
}

func TestFaultsOfMessages(t *testing.T) {
	d := newDepot(t, nil)
	d.Handle(getCrate, crate)
	for fault, want := range map[string]codes.Code{
		`{"kind": "rate-limit", "op": "*", "times": 1, "resetIn": "1500ms"}`:                      codes.ResourceExhausted,
		`{"kind": "server-error", "op": "` + getCrate + `", "times": 1, "status": 500}`:           codes.Internal,
		`{"kind": "server-error", "op": "*", "times": 1, "status": 503}`:                          codes.Unavailable,
		`{"kind": "server-error", "op": "*", "times": 1, "status": 504}`:                          codes.DeadlineExceeded,
		`{"kind": "server-error", "op": "*", "times": 1, "status": 502}`:                          codes.Unavailable,
		`{"kind": "status", "op": "*", "times": 1, "status": 403}`:                                codes.PermissionDenied,
		`{"kind": "status", "op": "*", "times": 1, "status": 422}`:                                codes.InvalidArgument,
		`{"kind": "status", "op": "*", "times": 1, "status": 400, "code": "FAILED_PRECONDITION"}`: codes.FailedPrecondition,
	} {
		d.plant(t, fault)
		var header metadata.MD
		_, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}, grpc.Trailer(&header))
		kind := strings.Split(fault, `"`)[3]
		if status.Code(err) != want || len(header.Get(contract.FaultHeader)) != 1 || header.Get(contract.FaultHeader)[0] != kind {
			t.Errorf("%s: got %v with %v", fault, err, header)
		}
		details := status.Convert(err).Details()
		if kind != "rate-limit" && len(details) > 0 || kind == "rate-limit" && (len(details) != 1 || details[0].(*errdetails.RetryInfo).GetRetryDelay().AsDuration() != 1500*time.Millisecond) {
			t.Errorf("%s: the details are %v", fault, details)
		}
		if _, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}); err != nil {
			t.Errorf("%s: the call after it: %v", fault, err)
		}
	}
	d.plant(t, `{"kind": "disconnect", "op": "*", "times": 1}`)
	if _, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}); err == nil {
		t.Error("a connection that is cut gives an answer")
	}
}

func TestFaultsThatDoNotFitMessages(t *testing.T) {
	for faults, want := range map[string]string{
		"[{ kind: secondary-rate-limit, op: '*', retryAfter: 1s }]":                                                 "faults[0].kind: does not go with a protobuf specification",
		"[{ kind: status, op: " + listCrates + ", status: 403, code: NOT_FOUND }]":                                  "faults[0].code: is no code of gRPC with the status 403",
		"[{ kind: status, op: " + listCrates + ", status: 409 }]":                                                   "faults[0].status: " + listCrates + " does not list the status 409",
		"[{ kind: status, op: " + listCrates + ", status: 404 }]":                                                   "",
		"[{ kind: rate-limit, op: " + listCrates + ", resetIn: 1s}]":                                                "",
		"[{ kind: rate-limit, op: " + listCrates + ", resetIn: 1s, where: { parent: depots/north, pageSize: 5 } }]": "",
		"[{ kind: rate-limit, op: " + listCrates + ", resetIn: 1s, where: { name: x } }]":                           "faults[0].where.name: is no parameter of " + listCrates + ", which has pageSize, pageToken, parent, readMask, state",
	} {
		err := CheckScenario(depotWith(t, nil), "test.yaml", []byte(scenario("state: {}\nfaults: "+faults)))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", faults, err)
		}
	}
}

// A client that tries again, as Google's do, gets over an UNAVAILABLE.
func TestAClientThatTriesAgain(t *testing.T) {
	d := newDepot(t, nil)
	d.Handle(getCrate, crate)
	conn, err := grpc.NewClient(d.conn.Target(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultServiceConfig(
		`{"methodConfig": [{"name": [{}], "retryPolicy": {"maxAttempts": 3, "initialBackoff": "0.01s", "maxBackoff": "0.1s", "backoffMultiplier": 2, "retryableStatusCodes": ["UNAVAILABLE"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c, err := refclient.New(conn)
	if err != nil {
		t.Fatal(err)
	}
	for times, want := range map[string]codes.Code{"1": codes.OK, "3": codes.Unavailable} {
		d.plant(t, `{"kind": "server-error", "op": "*", "times": `+times+`, "status": 503}`)
		if _, err := c.Call(d.context(t), "GetCrate", refclient.Object{"name": openCrate}); status.Code(err) != want {
			t.Errorf("%s times: got %v", times, err)
		}
	}
}

func TestFaultsForOneMessage(t *testing.T) {
	d := newDepot(t, nil)
	d.Handle(getCrate, crate)
	d.Handle(listCrates, func(r *Request) (*Response, error) { return List(r, "crates", r.Store.List("crate", "")) })
	d.plant(t, `{"kind": "status", "op": "`+getCrate+`", "where": {"name": "`+openCrate+`"}, "times": 1, "status": 403}`)
	for i, tc := range []struct {
		name string
		want codes.Code
	}{{"depots/north/crates/c-1", codes.OK}, {openCrate, codes.PermissionDenied}, {openCrate, codes.OK}} {
		if _, err := d.Call(d.context(t), "GetCrate", refclient.Object{"name": tc.name}); status.Code(err) != tc.want {
			t.Errorf("call %d, of %s: got %v, want %v", i+1, tc.name, err, tc.want)
		}
	}
	d.plant(t, `{"kind": "status", "op": "`+listCrates+`", "where": {"parent": "depots/south", "page_size": 5}, "status": 403}`)
	for address, want := range map[string]int{"/v1/depots/north/crates?pageSize=5": 200, "/v1/depots/south/crates": 200, "/v1/depots/south/crates?pageSize=5": 403} {
		if w := send(t, d.Handler(), "GET "+address, ""); w.Code != want {
			t.Errorf("%s: got %d %s, want %d", address, w.Code, w.Body, want)
		}
	}
}

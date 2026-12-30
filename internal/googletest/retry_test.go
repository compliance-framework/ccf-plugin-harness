package googletest

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// The library with which Google's clients try a call again gets over an UNAVAILABLE, and does not try again after a
// RESOURCE_EXHAUSTED or when there is no handler.
func TestRetries(t *testing.T) {
	s, err := kit.New(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("depot.v1.Depot/GetCrate", handlers.All()["depot.v1.Depot/GetCrate"])
	server := httptest.NewUnstartedServer(nil)
	server.Config = s.HTTP()
	server.Start()
	defer server.Close()
	conn, err := grpc.NewClient(server.Listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c, err := client.New(conn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+s.Creds().Bearer)
	retry := gax.WithRetry(func() gax.Retryer {
		return gax.OnCodes([]codes.Code{codes.Unavailable}, gax.Backoff{Initial: time.Millisecond, Max: 10 * time.Millisecond, Multiplier: 2})
	})
	for name, tc := range map[string]struct {
		fault   string
		method  string
		request client.Object
		calls   int
		code    codes.Code
	}{
		"unavailable once": {`{"kind": "server-error", "op": "*", "times": 1, "status": 503}`, "GetCrate", client.Object{"name": "depots/north/crates/open"}, 2, codes.OK},
		"too many calls":   {`{"kind": "rate-limit", "op": "*", "times": 1, "resetIn": "1s"}`, "GetCrate", client.Object{"name": "depots/north/crates/open"}, 1, codes.ResourceExhausted},
		"no handler":       {"", "ListCrates", client.Object{"parent": "depots/north"}, 1, codes.Unimplemented},
	} {
		w, r := httptest.NewRecorder(), httptest.NewRequest("PUT", "http://localhost/_emu/faults", strings.NewReader(`{"faults": [`+tc.fault+`]}`))
		if s.Handler().ServeHTTP(w, r); w.Code != 204 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		calls := 0
		err := gax.Invoke(ctx, func(ctx context.Context, _ gax.CallSettings) error {
			calls++
			_, err := c.Call(ctx, tc.method, tc.request)
			return err
		}, retry)
		if status.Code(err) != tc.code || calls != tc.calls {
			t.Errorf("%s: %d calls and %v", name, calls, err)
		}
	}
}

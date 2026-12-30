package handlers_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/client"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func TestMain(m *testing.M) { offline.Main(m) }

const (
	north = "depots/north"
	open  = north + "/crates/open"
)

// depot is a client of the emulator.
type depot struct {
	*client.Client
	ctx context.Context //nolint:containedctx // of one test, with the token
}

// direct starts the emulator with a fault, and a client that calls it without the proxy.
func direct(t *testing.T, fault string) depot {
	t.Helper()
	register, err := handlers.With(fault)
	if err != nil {
		t.Fatal(err)
	}
	s, err := kit.New(refgrpc.Contract, kit.WithLog(func(line string) { t.Log(line) }))
	if err != nil {
		t.Fatal(err)
	}
	register(s)
	server := httptest.NewUnstartedServer(nil)
	server.Config = s.HTTP()
	server.Start()
	t.Cleanup(server.Close)
	conn, err := grpc.NewClient(server.Listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	c, err := client.New(conn)
	if err != nil {
		t.Fatal(err)
	}
	return depot{c, metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+s.Creds().Bearer)}
}

func (d depot) call(method string, request client.Object) (client.Object, error) {
	return d.Call(d.ctx, method, request)
}

// names reads all pages of the crates that a request asks for, but no more than ten.
func (d depot) names(t *testing.T, request client.Object) (found []string, pages int) {
	t.Helper()
	for {
		page, err := d.call("ListCrates", request)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		crates, _ := page["crates"].([]any)
		for _, one := range crates {
			found = append(found, strings.TrimPrefix(one.(client.Object)["name"].(string), north+"/crates/"))
		}
		if page["nextPageToken"] == nil || pages == 10 {
			return found, pages
		}
		request["pageToken"] = page["nextPageToken"]
	}
}

func TestTheDepot(t *testing.T) {
	d := direct(t, handlers.None)
	crate, err := d.call("GetCrate", client.Object{"name": open})
	if err != nil || crate["weight"] != "1200" || crate["fragile"] != false {
		t.Errorf("got %v %v", crate, err)
	}
	for want, request := range map[string]client.Object{
		"[open c-1 c-2 c-3 c-4] in 3": {"parent": north, "pageSize": 2},
		"[open c-1 c-2 c-3 c-4] in 1": {"parent": north},
		"[open] in 1":                 {"parent": north, "state": "MOVING", "pageSize": 1},
		"[c-1 c-2 c-3 c-4] in 2":      {"parent": north, "state": "STORED", "pageSize": 3},
		"[] in 1":                     {"parent": "depots/south"},
	} {
		found, pages := d.names(t, request)
		if got := fmt.Sprint(found, " in ", pages); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	page, err := d.call("ListCrates", client.Object{"parent": north, "pageSize": 1, "readMask": "name,size.width"})
	if err != nil {
		t.Fatal(err)
	}
	if one := page["crates"].([]any)[0].(client.Object); len(one) != 2 || len(one["size"].(client.Object)) != 1 {
		t.Errorf("the mask gives %v", one)
	}
	events, err := d.Stream(d.ctx, "WatchCrates", client.Object{"parent": north})
	if err != nil || len(events) != 5 || events[0]["time"] != "2026-01-10T08:00:00Z" {
		t.Errorf("got %v %v", events, err)
	}
	for method, request := range map[string]client.Object{"GetCrate": {"name": north + "/crates/none"}, "ListCrates": {"parent": "depots/none"}} {
		if _, err := d.call(method, request); status.Code(err) != codes.NotFound {
			t.Errorf("%s of nothing: %v", method, err)
		}
	}
	if _, err := d.Stream(d.ctx, "WatchCrates", client.Object{"parent": "depots/none"}); status.Code(err) != codes.NotFound {
		t.Errorf("WatchCrates of nothing: %v", err)
	}
}

// What a client sees of each fault. That the harness finds it is another test.
func TestFaults(t *testing.T) {
	get := func(sees func(crate client.Object, err error) bool) func(*testing.T, depot) bool {
		return func(_ *testing.T, d depot) bool { return sees(d.call("GetCrate", client.Object{"name": open})) }
	}
	sees := map[string]func(*testing.T, depot) bool{
		"field-undeclared":  get(func(crate client.Object, err error) bool { return err == nil && crate["name"] == open }),
		"wrong-enum":        get(func(crate client.Object, err error) bool { return err == nil && fmt.Sprint(crate["state"]) == "9" }),
		"no-status":         get(func(_ client.Object, err error) bool { return status.Code(err) == codes.Internal }),
		"error-details":     get(func(_ client.Object, err error) bool { return err != nil }),
		"status-undeclared": get(func(_ client.Object, err error) bool { return status.Code(err) == codes.Aborted }),
		"default-forgotten": func(_ *testing.T, d depot) bool {
			crate, err := d.call("GetCrate", client.Object{"name": north + "/crates/c-1"})
			return err == nil && crate["sealed"] == nil
		},
		"same-token": func(t *testing.T, d depot) bool {
			_, pages := d.names(t, client.Object{"parent": north, "pageSize": 1})
			return pages == 10
		},
		"page-too-long": func(t *testing.T, d depot) bool {
			found, pages := d.names(t, client.Object{"parent": north, "pageSize": 1})
			return len(found) == 5 && pages == 1
		},
		"filter-ignored": func(t *testing.T, d depot) bool {
			found, _ := d.names(t, client.Object{"parent": north, "state": "MOVING"})
			return len(found) == 5
		},
		"handler-missing": func(_ *testing.T, d depot) bool {
			_, err := d.Stream(d.ctx, "WatchCrates", client.Object{"parent": north})
			return status.Code(err) == codes.Unimplemented
		},
	}
	for _, fault := range handlers.Faults()[1:] {
		t.Run(fault, func(t *testing.T) {
			if sees[fault] == nil || !sees[fault](t, direct(t, fault)) {
				t.Error("the client does not see it")
			}
		})
	}
	if _, err := handlers.With("other"); err == nil || !strings.Contains(err.Error(), "same-token") {
		t.Errorf("got %v", err)
	}
}

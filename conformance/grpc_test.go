package conformance

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const depotCases = `apiVersion: harness.ccf.dev/v1alpha1
kind: ConformanceCases
operations:
  depot.v1.Depot/GetCrate:
    params: { name: depots/north/crates/open }
    expect: { resource: crate, key: depots/north/crates/open }
    notFound: { name: depots/north/crates/none }
  depot.v1.Depot/ListCrates:
    params: { parent: depots/north, state: STORED }
    expect: { resource: crate, parent: depots/north, where: { state: STORED } }
    notFound: { parent: depots/none }
    paginate: { pageSize: 2, repeat: 5, resource: crate }
    unchecked: { readMask: The plugin sends none }
  depot.v1.Depot/WatchCrates:
    params: { parent: depots/north }
    expect: { resource: crate, parent: depots/north }
    notFound: { parent: depots/none }
`

// ofDepot is a suite without a client library.
func ofDepot(cases string) Suite[Endpoint] {
	s := Suite[Endpoint]{Contract: refgrpc.Contract, Register: handlers.Register, Bindings: map[string]Call[Endpoint]{},
		NewClient: func(e Endpoint) (Endpoint, error) { return e, nil }, Cases: fstest.MapFS{"cases.yaml": {Data: []byte(cases)}}}
	for _, method := range []string{"GetCrate", "ListCrates", "WatchCrates"} {
		s.Bindings["depot.v1.Depot/"+method] = HTTP[Endpoint]
	}
	return s
}

func fails(t *testing.T, s Suite[Endpoint]) (map[string]string, []string) {
	t.Helper()
	result, reasons, err := Execute(t.Context(), s, t.TempDir()+"/out")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, c := range result.Cases {
		if c.Result != passed {
			out[c.ID] = c.Reason
		}
	}
	return out, reasons
}

// Without a client library every case of the depot passes too, over gRPC.
func TestTheDepotWithoutAClientLibrary(t *testing.T) {
	if got, reasons := fails(t, ofDepot(depotCases)); len(got)+len(reasons) > 0 {
		t.Errorf("got %v, %q", got, reasons)
	}
}

// A list of a method that goes on is read to its end. A page of it may have fewer than were asked for, or none, as AIP-158 has
// it, and then a note says so.
func TestAFirstPageOfTheDepot(t *testing.T) {
	t.Parallel()
	const list = "depot.v1.Depot/ListCrates"
	short := func(size json.Number) func(*kit.Request) { return func(r *kit.Request) { r.Body["pageSize"] = size } }
	const long = "far smaller pages behind the first" // of 40 crates
	for name, tc := range map[string]struct {
		asked        string
		before       func(r *kit.Request) // of the pages of this size
		change       func(page kit.Object)
		note, reason string
	}{
		"right":                     {"2", func(*kit.Request) {}, func(kit.Object) {}, "", ""},
		"fewer than were asked for": {"3", short("2"), func(kit.Object) {}, "page 1 has 2 objects and leads on, and 3 would fit: a server of gRPC may give fewer than were asked for, and the pages after it have the others", ""},
		"a size that nobody says":   {"0", short("2"), func(kit.Object) {}, "page 1 has 2 of the 4 objects, and neither the request nor the specification says how many fit on a page", ""},
		long: {"20", func(r *kit.Request) {
			if r.Body["pageToken"] != nil {
				short("1")(r)
			}
		}, func(kit.Object) {}, "page 2 has 1 objects and leads on, and 20 would fit: a server of gRPC may give fewer", ""},
		"one is lost, and nothing leads on": {"2", func(*kit.Request) {}, func(page kit.Object) { delete(page, "nextPageToken") }, "", "the answer has 2 objects, and the emulator holds 4, and nothing in the answer leads to a next page"},
		"two are lost":                      {"2", func(*kit.Request) {}, func(page kit.Object) { page["crates"] = []kit.Object{} }, "", "the 2 pages that the client followed have 2 objects together, and the emulator holds 4"},
		"another value":                     {"2", func(*kit.Request) {}, func(page kit.Object) { page["crates"].([]kit.Object)[1]["weight"] = "7" }, "", "what is stored is not what is read back: /weight"},
	} {
		s := ofDepot(strings.NewReplacer("state: STORED }\n", "state: STORED, pageSize: "+tc.asked+" }\n", "pageSize: 2, repeat: 5", "pageSize: 1, repeat: 5").Replace(depotCases))
		if name == long {
			s.Contract = depotWith(t, [3]string{"scenarios/baseline.yaml", "repeat: 4", "repeat: 40"})
		}
		s.Register = func(k *kit.Server) {
			for op, h := range handlers.All() {
				if right := h; op == list {
					h = func(r *kit.Request) (*kit.Response, error) {
						size := r.Body["pageSize"]
						if ours := size == nil && tc.asked == "0" || fmt.Sprint(size) == tc.asked; ours {
							tc.before(r)
						}
						resp, err := right(r)
						if err == nil && r.Body["pageToken"] == nil && fmt.Sprint(size) == tc.asked {
							tc.change(resp.Body.(kit.Object))
						}
						return resp, err
					}
				}
				k.Handle(op, h)
			}
		}
		result, _, err := Execute(t.Context(), s, t.TempDir()+"/out")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range result.Cases {
			if tc.reason == "" && c.Result != passed || c.ID == list+"/valid/bearer" && (c.Result == passed) != (tc.reason == "") {
				t.Errorf("%s: %s: %s", name, c.ID, c.Reason)
			}
			if c.ID == list+"/valid/bearer" && (tc.reason != "" && c.Reason != tc.reason || strings.Contains(c.Reason, " fit") != (tc.note != "") || !strings.Contains(c.Reason, tc.note)) {
				t.Errorf("%s: got %q", name, c.Reason)
			}
		}
	}
}

// A walk that brings what is missing goes on, however short the pages are, and any other one ends soon.
func TestHowFarAWalkGoes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		held  int
		pages func(n int) int // the objects of a page, from 1
		most  int             // so many pages are read
	}{
		"one on each page behind a full one": {1000, func(n int) int { return map[bool]int{true: 100, false: 1}[n == 1] }, 901 + 10},
		"nine empty ones before each":        {50, func(n int) int { return map[bool]int{true: 1}[n%10 == 0] }, 500 + 10},
		"empty ones only":                    {50, func(int) int { return 0 }, 10},
		"one page again and again":           {45, func(int) int { return 30 }, 2 + 10},
		"nothing is held":                    {0, func(int) int { return 3 }, 10},
	} {
		walk, n := progress{held: tc.held}, 1
		for walk.goesOn(tc.pages(n)) && n < 5000 {
			n++
		}
		if n != tc.most {
			t.Errorf("%s: %d pages, want %d", name, n, tc.most)
		}
	}
}

// A server inside a cluster often wants no credential: auth: [] in the plan.
func TestTheDepotWithoutSignIn(t *testing.T) {
	t.Parallel()
	s := ofDepot(depotCases)
	s.Contract = depotWith(t, [3]string{"scope.json", `"auth": ["bearer", "jwt-bearer"]`, `"auth": []`},
		[3]string{"harness.yaml", "jwtBearer:\n  uses: [bearer, grant]\n  tokenUrl: https://auth.depot.example.com/token\n  credentialsFile: google-service-account\n", ""})
	result, reasons, err := Execute(t.Context(), s, t.TempDir()+"/out")
	if err != nil {
		t.Fatal(err)
	}
	if len(reasons) > 0 {
		t.Errorf("got %q", reasons)
	}
	valid := 0
	for _, c := range result.Cases {
		if c.Result != passed || strings.Contains(c.ID, "/401") || strings.Contains(c.ID, "/valid/") {
			t.Errorf("%s: %s", c.ID, c.Reason)
		}
		if strings.HasSuffix(c.ID, "/valid") {
			valid++
		}
	}
	if valid != 3 {
		t.Errorf("%d operations have a valid case", valid)
	}
}

// An object of a stream has to be the stored one, and none may be missing.
func TestAStreamThatIsNotWhatIsStored(t *testing.T) {
	watch := "depot.v1.Depot/WatchCrates"
	for name, tc := range map[string]struct {
		change func([]kit.Object) []kit.Object
		want   string
	}{
		"one is missing": {func(all []kit.Object) []kit.Object { return all[1:] }, "the answer has 4 objects, and the emulator holds 5"},
		"another value": {func(all []kit.Object) []kit.Object {
			crate := kit.Object{}
			for k, v := range all[0]["crate"].(kit.Object) {
				crate[k] = v
			}
			crate["weight"] = "7"
			return append([]kit.Object{{"crate": crate}}, all[1:]...)
		}, "what is stored is not what is read back: /weight"},
		"no crate at all": {func([]kit.Object) []kit.Object { return []kit.Object{{}} }, "message 1 of the stream has nothing at /crate, and every message has to have an object there"},
	} {
		s := ofDepot(depotCases)
		s.Register = func(k *kit.Server) {
			for op, h := range handlers.All() {
				if op == watch {
					h = func(r *kit.Request) (*kit.Response, error) {
						if r.Body["parent"] != "depots/north" {
							return nil, kit.NotFound()
						}
						var all []kit.Object
						for _, crate := range r.Store.List("crate", "depots/north") {
							all = append(all, kit.Object{"crate": crate})
						}
						return kit.Stream(tc.change(all)...), nil
					}
				}
				k.Handle(op, h)
			}
		}
		if got, _ := fails(t, s); got[watch+"/valid/bearer"] != tc.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// What at says counts, also where the specification shows another place.
func TestAPlaceThatACaseNames(t *testing.T) {
	s := ofDepot(strings.Replace(depotCases, "key: depots/north/crates/open }", "key: depots/north/crates/open, at: /size }", 1))
	got, _ := fails(t, s)
	if reason := got["depot.v1.Depot/GetCrate/valid/bearer"]; !strings.Contains(reason, "what is stored is not what is read back") {
		t.Errorf("got %v", got)
	}
}

func TestCasesThatTheSpecificationOfTheDepotForbids(t *testing.T) {
	s := ofDepot(`apiVersion: harness.ccf.dev/v1alpha1
kind: ConformanceCases
operations:
  depot.v1.Depot/GetCrate:
    params: { crate: open }
  depot.v1.Depot/ListCrates:
    params: { parent: north, state: 9 }
    paginate: { pageSize: 2, repeat: 5, resource: crate }
  depot.v1.Depot/WatchCrates: { params: {} }
`)
	got, _ := fails(t, s)
	for id, want := range map[string]string{
		"depot.v1.Depot/GetCrate/params/cases":    "crate is no field of depot.v1.GetCrateRequest",
		"depot.v1.Depot/ListCrates/params/cases":  "parent is no name that the pattern of the resource allows",
		"depot.v1.Depot/WatchCrates/params/cases": "parent is missing",
	} {
		if !strings.Contains(got[id], want) {
			t.Errorf("%s: %q, want %q", id, got[id], want)
		}
	}
}

// depotWith is the contract of the depot with other texts in its files.
func depotWith(t *testing.T, changes ...[3]string) fs.FS {
	t.Helper()
	const lock = "spec.lock"
	out := fstest.MapFS{}
	err := fs.WalkDir(refgrpc.Contract, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := refgrpc.Contract.ReadFile(name)
		out[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := func(name string) string { return fmt.Sprintf("%x", sha256.Sum256(out[name].Data)) }
	for _, change := range changes {
		data := strings.Replace(string(out[change[0]].Data), change[1], change[2], 1)
		if data == string(out[change[0]].Data) {
			t.Fatalf("%s has no %q", change[0], change[1])
		}
		before := sum(change[0])
		out[change[0]].Data = []byte(data)
		out[lock].Data = []byte(strings.Replace(string(out[lock].Data), before, sum(change[0]), 1))
	}
	return out
}

// A client has the bytes of an answer, and so has the store. What the reports show of them is another thing: a text, or how
// many they are.
func TestBytesOfAnAnswer(t *testing.T) {
	const get, object = "depot.v1.Depot/GetCrate", `size: { width: 400, height: 300 }`
	for name, tc := range map[string]struct{ stored, read, want string }{
		"a text":             {"YWJj", "YWJj", ""},
		"no text":            {"/+8B", "/+8B", ""},
		"in another base64":  {"_-8B", "/+8B", ""},
		"what the view has":  {"YWJj", "abc", "the client reads something else than the answer has: /etag"},
		"something else":     {"YWJj", "YWJk", "the client reads something else than the answer has: /etag"},
		"as many other ones": {"/+8B", "/+8C", "the client reads something else than the answer has: /etag"},
	} {
		s := ofDepot(depotCases)
		s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "  int64 weight = 5;", "  int64 weight = 5;\n  bytes etag = 90;"}, [3]string{"scenarios/baseline.yaml", object, object + "\n        etag: " + tc.stored})
		s.Bindings[get] = func(ctx context.Context, e Endpoint, in Input) (Output, error) {
			if _, err := HTTP[Endpoint](ctx, e, in); err != nil {
				return Output{}, err
			}
			return Out(map[string]any{"name": in.Query("name"), "state": "MOVING", "weight": "1200", "fragile": false, "size": map[string]any{"width": 400, "height": 300},
				"labels": map[string]any{"owner": "example"}, "createTime": "2026-01-10T08:00:00Z", "etag": tc.read}, ""), nil
		}
		if got, reasons := fails(t, s); got[get+"/valid/bearer"] != tc.want || tc.want == "" && len(got)+len(reasons) > 0 {
			t.Errorf("%s: got %v, %q", name, got, reasons)
		}
	}
}

// The emulator changes bytes on their way from the store, and the reports would show both alike.
func TestBytesThatAreNotTheStoredOnes(t *testing.T) {
	const get, object = "depot.v1.Depot/GetCrate", `size: { width: 400, height: 300 }`
	s := ofDepot(depotCases)
	s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "  int64 weight = 5;", "  int64 weight = 5;\n  bytes etag = 90;"}, [3]string{"scenarios/baseline.yaml", object, object + "\n        etag: /+8B"})
	s.Register = func(k *kit.Server) {
		for op, h := range handlers.All() {
			if op == get {
				right := h
				h = func(r *kit.Request) (*kit.Response, error) {
					resp, err := right(r)
					if err == nil {
						resp.Body.(kit.Object)["etag"] = "/+8C"
					}
					return resp, err
				}
			}
			k.Handle(op, h)
		}
	}
	if got, _ := fails(t, s); got[get+"/valid/bearer"] != "what is stored is not what is read back: /etag" {
		t.Errorf("got %v", got)
	}
}

// overREST is a binding for a client of REST at an address, through a transport. It answers with what it read.
func overREST(client func(Endpoint) (string, http.RoundTripper)) Call[Endpoint] {
	return func(ctx context.Context, e Endpoint, in Input) (Output, error) {
		address, through := client(e)
		query := url.Values{}
		for name, param := range map[string]string{"state": "state", "pageSize": "pageSize", "pageToken": "pageToken"} {
			if in.Has(name) {
				query.Set(param, in.Query(name))
			}
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"/v1/"+in.Query("parent")+"/crates?"+query.Encode(), nil)
		if err != nil {
			return Output{}, err
		}
		r.Header.Set("Authorization", "Bearer "+e.Auth.Token)
		resp, err := (&http.Client{Transport: through}).Do(r)
		if err != nil {
			return Output{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return Output{}, fmt.Errorf("status %d", resp.StatusCode)
		}
		var page struct {
			Crates []map[string]any `json:"crates"`
			Next   string           `json:"nextPageToken"`
		}
		err = json.NewDecoder(resp.Body).Decode(&page)
		return Out(page.Crates, page.Next), err
	}
}

// A client of Google adds its paths to the address with a slash of their own, and most others want one at its end. Both have
// to work with the address that they get.
func TestAClientOverREST(t *testing.T) {
	const list = "depot.v1.Depot/ListCrates"
	const past = "the client made no call of the operation: calls came past e.Transport, which a client over REST needs in its http.Client: for Google's libraries by option.WithHTTPClient, and then it signs in by itself"
	for name, tc := range map[string]struct {
		client func(Endpoint) (string, http.RoundTripper)
		want   string
	}{
		"with the slash":        {func(e Endpoint) (string, http.RoundTripper) { return e.URL, e.Transport }, ""},
		"without the slash":     {func(e Endpoint) (string, http.RoundTripper) { return strings.TrimSuffix(e.URL, "/"), e.Transport }, ""},
		"past the transport":    {func(e Endpoint) (string, http.RoundTripper) { return strings.TrimSuffix(e.URL, "/"), nil }, past},
		"past it and not there": {func(e Endpoint) (string, http.RoundTripper) { return e.URL, nil }, past},
	} {
		s := ofDepot(depotCases)
		s.Bindings[list] = overREST(tc.client)
		s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "  int64 weight = 5;", "  int64 weight = 5;\n  bytes etag = 90;"}, [3]string{"scenarios/baseline.yaml", "sealed: true", "sealed: true\n        etag: /+8B"},
			[3]string{"scope.json", `"auth": ["bearer", "jwt-bearer"]`, `"auth": ["bearer"]`})
		got, reasons := fails(t, s)
		if reason := got[list+"/valid/bearer"]; !strings.HasPrefix(reason, tc.want) || tc.want == "" && len(got)+len(reasons) > 0 {
			t.Errorf("%s: got %v, %q", name, got, reasons)
		}
	}
}

// The case says which field of an answer the message cannot hold, and not what stood there.
func TestAnAnswerThatNoMessageHolds(t *testing.T) {
	const get = "depot.v1.Depot/GetCrate"
	s := ofDepot(depotCases)
	s.Register = func(k *kit.Server) {
		for op, h := range handlers.All() {
			if op == get {
				h = func(*kit.Request) (*kit.Response, error) { return kit.JSON(200, kit.Object{"state": "secret"}), nil }
			}
			k.Handle(op, h)
		}
	}
	got, _ := fails(t, s)
	if reason := got[get+"/valid/bearer"]; !strings.Contains(reason, "emulator-failed: message at conformance/grpc_test.go:") || !strings.HasSuffix(reason, ": /state: is no value of depot.v1.Crate.State") {
		t.Errorf("got %q", reason)
	}
}

func TestOtherContractsOfTheDepot(t *testing.T) {
	for name, tc := range map[string]struct {
		change  [3]string
		handler func(kit.Handler) kit.Handler // of ListCrates
	}{
		// gRPC has one form for a client that calls too often.
		"a secondary limit": {change: [3]string{"harness.yaml", "requiredResponseHeaders", "rateLimit: { headers: { limit: L, remaining: R, reset: S }, status: 429, secondary: { status: 403, documentationUrlSuffix: x } }\nrequiredResponseHeaders"}},
		"a prefix":          {change: [3]string{"harness.yaml", "hosts: [depot.example.com]", "hosts: [depot.example.com], endpointPrefix: /api"}},
		// Many lists of Google have one beside the items, and only the schema tells which is meant.
		"a second list": {change: [3]string{"spec/depot.proto.txt", "string next_page_token = 2;", "string next_page_token = 2;\n  repeated string unreachable = 3;"}},
		"a token like an address": {change: [3]string{"harness.yaml", "undeclaredParams: []", "undeclaredParams: [] # as it was"}, handler: func(right kit.Handler) kit.Handler {
			const before = "https://depot.example.com/v1/depots/south/crates?pageToken="
			return func(r *kit.Request) (*kit.Response, error) {
				if token, ok := r.Body["pageToken"].(string); ok {
					r.Body["pageToken"] = strings.TrimPrefix(token, before)
				}
				resp, err := right(r)
				if err == nil {
					if page := resp.Body.(kit.Object); page["nextPageToken"] != nil && page["nextPageToken"] != "" {
						page["nextPageToken"] = before + page["nextPageToken"].(string)
					}
				}
				return resp, err
			}
		}},
	} {
		s := ofDepot(depotCases)
		s.Contract = depotWith(t, tc.change)
		if tc.handler != nil {
			s.Register = func(k *kit.Server) {
				for op, h := range handlers.All() {
					if op == "depot.v1.Depot/ListCrates" {
						h = tc.handler(h)
					}
					k.Handle(op, h)
				}
			}
		}
		if got, reasons := fails(t, s); len(got)+len(reasons) > 0 {
			t.Errorf("%s: got %v, %q", name, got, reasons)
		}
	}
}

// What counts the page beside two lists is found, because the schema says which list is meant.
func TestACountOfThePageOfADepot(t *testing.T) {
	const list = "depot.v1.Depot/ListCrates"
	s := ofDepot(depotCases)
	s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "string next_page_token = 2;", "string next_page_token = 2;\n  repeated string unreachable = 3;\n  int32 item_count = 4;"})
	s.Register = func(k *kit.Server) {
		for op, h := range handlers.All() {
			if op == list {
				right := h
				h = func(r *kit.Request) (*kit.Response, error) {
					resp, err := right(r)
					if err == nil {
						page := resp.Body.(kit.Object)
						page["itemCount"] = reflect.ValueOf(page["crates"]).Len()
					}
					return resp, err
				}
			}
			k.Handle(op, h)
		}
	}
	got, _ := fails(t, s)
	if reason := got[list+"/paginated"]; !strings.Contains(reason, "/itemCount is the number of objects on each page") {
		t.Errorf("got %v", got)
	}
}

// Many lists of Google say how many there are in all. The kit writes it when a handler asks for it, and the suite finds a
// handler that forgets it.
func TestATotalOfTheDepot(t *testing.T) {
	const list = "depot.v1.Depot/ListCrates"
	for name, options := range map[string][]kit.ListOption{"none": nil, "a total": {kit.WithTotal("totalSize")}} {
		s := ofDepot(depotCases)
		s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "string next_page_token = 2;", "string next_page_token = 2;\n  int32 total_size = 3;"})
		s.Register = func(k *kit.Server) {
			for op, h := range handlers.All() {
				if op == list {
					h = func(r *kit.Request) (*kit.Response, error) {
						parent, _ := r.Body["parent"].(string)
						if _, ok := r.Store.Get("depot", parent); !ok {
							return nil, kit.NotFound()
						}
						found := slices.DeleteFunc(r.Store.List("crate", parent), func(c kit.Object) bool { return r.Body["state"] != nil && r.Body["state"] != c["state"] })
						return kit.List(r, "crates", found, options...)
					}
				}
				k.Handle(op, h)
			}
		}
		got, reasons := fails(t, s)
		if options != nil && len(got)+len(reasons) > 0 {
			t.Errorf("%s: got %v, %q", name, got, reasons)
		}
		if reason := got[list+"/paginated"]; options == nil && !strings.Contains(reason, "/totalSize is not the number of objects, which is 5. It is 0 when the handler sets none: kit.WithTotal does it in kit.List") {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// closing is a client that has a connection to close.
type closing struct {
	Endpoint
	open *atomic.Int32
}

func (c closing) Close() error {
	c.open.Add(-1)
	return nil
}

// Every client is closed after its case, and what is beside a list says nothing about its next page.
func TestClientsAreClosed(t *testing.T) {
	var made, open atomic.Int32
	depot := ofDepot(depotCases)
	s := Suite[closing]{Contract: depot.Contract, Register: depot.Register, Cases: depot.Cases, Bindings: map[string]Call[closing]{}, NewClient: func(e Endpoint) (closing, error) {
		made.Add(1)
		open.Add(1)
		return closing{e, &open}, nil
	}}
	for op := range depot.Bindings {
		s.Bindings[op] = HTTP[closing]
	}
	result, _, err := Execute(t.Context(), s, t.TempDir()+"/out")
	if err != nil {
		t.Fatal(err)
	}
	if made.Load() == 0 || open.Load() != 0 {
		t.Errorf("%d of %d clients are open", open.Load(), made.Load())
	}
	for _, c := range result.Cases {
		if strings.Contains(fmt.Sprint(c.Wary), "nextPageToken") {
			t.Errorf("%s: %q", c.ID, c.Wary)
		}
	}
}

// A call that the proxy refuses has nothing that could be read.
func TestACallWithoutAMessage(t *testing.T) {
	d, err := newDriver(t.Context(), ofDepot(depotCases), t.TempDir(), report.Info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Stop() })
	op, _ := d.folder.Scope.Operation("depot.v1.Depot/ListCrates")
	request := map[string]any{"parent": "depots/north", "state": "MOVING"}
	if _, was := d.callWith(op, request, "state", []exchange{{status: 501}}); was {
		t.Error("it has a state")
	}
}

// timesOfNorth has the time of the event of each crate.
const timesOfNorth = `{ "*.time": { depots/north/crates/open: "2026-01-10T08:00:00Z", depots/north/crates/c-1: "2026-01-12T08:00:00Z", depots/north/crates/c-2: "2026-01-12T08:00:00Z", depots/north/crates/c-3: "2026-01-12T08:00:00Z", depots/north/crates/c-4: "2026-01-12T08:00:00Z" } }`

// What stands beside an object in its message is held against that object, and not against the whole stream.
func TestWhatAStreamHasBesideAnObject(t *testing.T) {
	const times = timesOfNorth
	const formOfAKey = "A key is written as in a scenario: that of an object with a parent has the parent's before it, as PARENT/KEY"
	const id, value = "depot.v1.Depot/WatchCrates/valid/bearer", "2026-01-10T08:00:00Z"
	change := func(all []kit.Object, do func(first, last kit.Object)) []kit.Object {
		do(all[0], all[len(all)-1])
		return all
	}
	for name, tc := range map[string]struct {
		fields string
		change func([]kit.Object) []kit.Object
		want   string
	}{
		"the right ones": {times, nil, ""},
		"two that change their crates": {times, func(all []kit.Object) []kit.Object {
			return change(all, func(a, b kit.Object) { a["crate"], b["crate"] = b["crate"], a["crate"] })
		}, "what stands beside an object in its message is not as expect has it: /*.time"},
		"another time": {times, func(all []kit.Object) []kit.Object {
			return change(all, func(a, _ kit.Object) { a["time"] = "2026-01-11T08:00:00Z" })
		}, "what stands beside an object in its message is not as expect has it: /*.time"},
		"an event without a crate at the end": {"{}", func(all []kit.Object) []kit.Object { return append(all, kit.Object{}) }, "message 6 of the stream has nothing at /crate, and every message has to have an object there"},
		"an event without one in the middle": {"{}", func(all []kit.Object) []kit.Object {
			return append(all[:2:2], append([]kit.Object{{"time": value}}, all[2:]...)...)
		}, "message 3 of the stream has nothing at /crate, and every message has to have an object there"},
		"no value of one":               {strings.Replace(times, `, depots/north/crates/c-4: "2026-01-12T08:00:00Z"`, "", 1), nil, "expect: *.time under fields has no value for depots/north/crates/c-4, and that object has the field beside it: only one that does not have it is left out"},
		"a key that is written wrong":   {strings.Replace(times, "depots/north/crates/c-4", "depots/north/crates/c-5", 1), nil, "expect: *.time under fields has a value for depots/north/crates/c-5, which is no object of the answer. " + formOfAKey},
		"a key without its parent's":    {strings.Replace(times, "depots/north/crates/c-4", "c-4", 1), nil, "expect: *.time under fields has a value for c-4, which is no object of the answer. " + formOfAKey},
		"one of another object":         {strings.Replace(times, " } }", ", depots/south/crates/x: y } }", 1), nil, "expect: *.time under fields has a value for depots/south/crates/x, which is no object of the answer. " + formOfAKey},
		"a list":                        {`{ "*.time": [x] }`, nil, "expect: *.time under fields has to have a value for each object, by its key"},
		"a field that is in no message": {`{ time: x }`, nil, "/time is not as expect has it"},
	} {
		const plain = "    params: { parent: depots/north }\n    expect: { resource: crate, parent: depots/north"
		s := ofDepot(strings.Replace(depotCases, plain, plain+", fields: "+tc.fields, 1))
		s.Register = func(k *kit.Server) {
			for op, h := range handlers.All() {
				if op == "depot.v1.Depot/WatchCrates" && tc.change != nil {
					h = func(r *kit.Request) (*kit.Response, error) {
						if r.Body["parent"] != "depots/north" {
							return nil, kit.NotFound()
						}
						var all []kit.Object
						for _, crate := range r.Store.List("crate", "depots/north") {
							all = append(all, kit.Object{"crate": crate, "time": crate["createTime"]})
						}
						return kit.Stream(tc.change(all)...), nil
					}
				}
				k.Handle(op, h)
			}
		}
		if got, _ := fails(t, s); got[id] != tc.want {
			t.Errorf("%s: got %q, want %q", name, got[id], tc.want)
		}
	}
}

// A stream with nothing in it is the right answer where nothing is stored, as an empty list is.
func TestAStreamWithoutAMessage(t *testing.T) {
	s := ofDepot(depotCases)
	const south = `apiVersion: harness.ccf.dev/v1alpha1
kind: ConformanceCases
operations:
  depot.v1.Depot/WatchCrates:
    params: { parent: depots/south }
    expect: { resource: crate, parent: depots/south, empty: true }
`
	s.Cases.(fstest.MapFS)["cases/south.yaml"] = &fstest.MapFile{Data: []byte(south)}
	if got, reasons := fails(t, s); len(got)+len(reasons) > 0 {
		t.Errorf("got %v, %q", got, reasons)
	}
	s.Cases.(fstest.MapFS)["cases/south.yaml"].Data = []byte(strings.Replace(south, "{ parent: depots/south }", "{ parent: depots/north }", 1))
	if got, _ := fails(t, s); got["depot.v1.Depot/WatchCrates/valid/bearer/south"] != "the answer has 5 objects, and expect says that it is empty" {
		t.Errorf("got %v", got)
	}
}

func TestTheFindingThatACaseIsAbout(t *testing.T) {
	r := &contract.Record{Op: "a.B/C", Case: "a.B/C/invalid/name"}
	for at, want := range map[string]bool{"/name": true, "/name/0": true, "path/name": false, "/names": false, "/parent": false, "body": false} {
		if isInvalid(r, contract.Finding{Kind: contract.ReqBodyInvalid, At: at}) != want {
			t.Errorf("%s: %v", at, !want)
		}
	}
	if isInvalid(r, contract.Finding{Kind: contract.ReqAuthShape, At: "/name"}) || isInvalid(&contract.Record{Op: "a.B/C", Case: "a.B/C/valid/bearer"}, contract.Finding{Kind: contract.ReqBodyInvalid, At: "/name"}) {
		t.Error("another finding, or another case, counts")
	}
}

// The name of a file is a part of the id, and metadata is ASCII.
func TestIDsInAHeader(t *testing.T) {
	for id, want := range map[string]string{"a.B/C/valid/bearer#2": "a.B/C/valid/bearer#2", "ö": "%C3%B6", "%C3%B6": "%25C3%25B6", "a b\n": "a%20b%0A"} {
		if got := inHeader(id); got != want {
			t.Errorf("%q is %q, want %q", id, got, want)
		}
	}
}

// Of the members of a oneof a request has one, so a value for another one takes its place.
func TestAParameterOfAOneof(t *testing.T) {
	const list = "depot.v1.Depot/ListCrates"
	s := ofDepot(strings.Replace(depotCases, "readMask: The plugin sends none", "readMask: The plugin sends none, onlySealed: The plugin sends none", 1))
	s.Cases.(fstest.MapFS)["cases/state.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  depot.v1.Depot/ListCrates:\n" +
		"    params: { parent: depots/north, state: STORED }\n    expect: { resource: crate, parent: depots/north, where: { state: STORED } }\n    notFound: { parent: depots/none, onlySealed: true }\n")}
	s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "  Crate.State state = 4;", "  oneof which {\n    Crate.State state = 4;\n    bool only_sealed = 6;\n  }"})
	asked := map[string]bool{}
	s.Register = func(k *kit.Server) {
		for op, h := range handlers.All() {
			if op == list {
				right := h
				h = func(r *kit.Request) (*kit.Response, error) {
					if r.Body["onlySealed"] == true {
						_, both := r.Body["state"]
						asked[fmt.Sprint(both)] = true
					}
					return right(r)
				}
			}
			k.Handle(op, h)
		}
	}
	if got, reasons := fails(t, s); len(got)+len(reasons) > 0 || !asked["false"] || asked["true"] {
		t.Errorf("got %v, %q, and beside the other one: %v", got, reasons, asked)
	}
}

// Some streams tell of more than one kind of thing, each a member of one oneof. A message of another kind is no object that
// is wrong, and the case says how many there were. One that has no member is a finding.
func TestAStreamOfMoreThanOneKind(t *testing.T) {
	const op, note = "depot.v1.Depot/WatchCrates", "messages of the stream that are of another kind than /crate, and were not compared: /closed (2), /note (1)"
	cases := strings.Replace(depotCases, "    params: { parent: depots/north }\n    expect: { resource: crate, parent: depots/north",
		"    params: { parent: depots/north }\n    expect: { resource: crate, parent: depots/north, fields: "+timesOfNorth, 1)
	cases = strings.Replace(cases, "parent: depots/north, fields: "+timesOfNorth+" }\n    notFound: { parent: depots/none }\n", "parent: depots/north, fields: "+timesOfNorth+" }\n", 1) // or else that shows the effect
	others := []kit.Object{{"closed": false, "time": "2026-01-10T08:00:00Z"}, {"note": kit.Object{"height": 1}}, {"closed": true}}
	mixed := func(all []kit.Object) []kit.Object { return slices.Concat(others[:1], all, others[1:]) }
	for name, tc := range map[string]struct {
		change      func([]kit.Object) []kit.Object
		north, none string // the reasons of the cases with crates and with none
		effect      string
	}{
		"others between them": {change: mixed},
		"one without a member": {func(all []kit.Object) []kit.Object {
			return append(mixed(all), kit.Object{"time": "2026-01-10T08:00:00Z"})
		}, "message 9 of the stream has nothing at /crate, and every message has to have an object there", "message 4 of the stream has nothing at /crate, and every message has to have an object there", "message 9 of the stream has nothing at /crate, and every message has to have an object there"},
		"others alone": {func([]kit.Object) []kit.Object { return others }, "the answer has 0 objects, and the emulator holds 5", "", "the answer has the same objects with another parent, so nothing shows that it has an effect. One that changes only what stands beside them is listed under unchecked, with the reason"},
	} {
		s := ofDepot(cases)
		s.Cases.(fstest.MapFS)["cases/south.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  " + op + ":\n    params: { parent: depots/south }\n    expect: { resource: crate, parent: depots/south, empty: true }\n")}
		s.Contract = depotWith(t, [3]string{"spec/depot.proto.txt", "  Crate crate = 1;\n\n  // When", "  oneof what {\n    Crate crate = 1;\n    bool closed = 3;\n    Crate.Size note = 4;\n  }\n\n  // When"})
		s.Register = func(k *kit.Server) {
			for id, h := range handlers.All() {
				if id == op {
					h = func(r *kit.Request) (*kit.Response, error) {
						parent, _ := r.Body["parent"].(string)
						if parent == "depots/none" {
							return nil, kit.NotFound()
						}
						var all []kit.Object
						for _, crate := range r.Store.List("crate", parent) {
							all = append(all, kit.Object{"crate": crate, "time": crate["createTime"]})
						}
						return kit.Stream(tc.change(all)...), nil
					}
				}
				k.Handle(id, h)
			}
		}
		result, _, err := Execute(t.Context(), s, t.TempDir()+"/out")
		if err != nil {
			t.Fatal(err)
		}
		want, seen := map[string]string{op + "/valid/bearer": tc.north, op + "/valid/bearer/south": tc.none, op + "/effect/parent": tc.effect}, 0
		for _, c := range result.Cases {
			reason, named := want[c.ID]
			if !named {
				continue
			}
			seen++
			if (c.Result == passed) != (reason == "") || reason != "" && c.Reason != reason {
				t.Errorf("%s: %s: %s, %q", name, c.ID, c.Result, c.Reason)
			}
			if told := slices.DeleteFunc(slices.Clone(c.Notes), func(n string) bool { return n != note }); reason == "" && strings.Contains(c.ID, "/valid/") && len(told) != 1 {
				t.Errorf("%s: %s has the notes %q", name, c.ID, c.Notes)
			}
		}
		if seen != len(want) {
			t.Errorf("%s: %d of the cases ran", name, seen)
		}
	}
}

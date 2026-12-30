package conformance_test

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// holding is the reference emulator whose baseline has so many objects made from one entry. field and name are the first of
// that entry, such as slug and team.
func holding(t *testing.T, field, name string, repeat int) fs.FS {
	t.Helper()
	entry := "\n      object:\n        " + field + `: "` + name + `-{{n}}"`
	return changedBaseline(t, "repeat: 3"+entry, fmt.Sprintf("repeat: %d", repeat)+entry)
}

// A baseline can hold more than a page has, and a list can need more pages than the case has objects to seed.
func TestARightEmulatorWithLongLists(t *testing.T) {
	t.Parallel()
	manyAllowed := "\n      object:\n        id: { $id: \"example-org/192.0.2.{{n}}\" }"
	for name, tc := range map[string]struct {
		contract func() fs.FS
		change   func(*conformance.Suite[client])
		only     []string // the cases that have to pass; empty: all
	}{
		"many pages": {func() fs.FS { return holding(t, "slug", "team", 20) }, changedCases("paginate: { pageSize: 2, repeat: 5, resource: team }", "paginate: { pageSize: 1, repeat: 5, resource: team }"),
			[]string{"teams/list/paginated", "teams/list/valid/pat"}},
		"more than a page of teams":         {func() fs.FS { return holding(t, "slug", "team", 31) }, nil, nil},
		"more than a page of a connection":  {func() fs.FS { return holding(t, "slug", "team", 101) }, nil, nil},
		"more than a page that a role fits": {func() fs.FS { return holding(t, "login", "owner", 31) }, nil, nil},
		"more than a page beside another connection": {func() fs.FS { return changedBaseline(t, "repeat: 3"+manyAllowed, "repeat: 101"+manyAllowed) }, changedCases(),
			[]string{"Query.organization/valid/pat", "Query.organization/paginated"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			s.Contract = tc.contract()
			if tc.change != nil {
				tc.change(&s)
			}
			_, fails, reasons := execute(t, s)
			delete(fails, "Query.organization/valid/pat/graphql-filter") // its TEAM-2 fits team-20 too
			if tc.only == nil && len(fails)+len(reasons) > 0 {
				t.Errorf("got %v and %q", fails, reasons)
			}
			for _, id := range tc.only {
				if fails[id] != "" {
					t.Errorf("%s: %s", id, fails[id])
				}
			}
		})
	}
}

// The first page of more has a part of the objects. That part has to be right, and the answer has to say that there is more.
func TestAFirstPageThatIsWrong(t *testing.T) {
	t.Parallel()
	first := func(change func(teams []kit.Object, resp *kit.Response)) func(kit.Handler) kit.Handler {
		return onBody(func(r *kit.Request, resp *kit.Response) {
			if teams := resp.Body.([]kit.Object); r.Path["org"] == "example-org" && len(teams) == 30 {
				change(teams, resp)
			}
		})
	}
	for name, tc := range map[string]struct {
		op     string
		change func(kit.Handler) kit.Handler
		id     string // a case that fails
		want   string
	}{
		"nothing leads on": {"teams/list", first(func(_ []kit.Object, resp *kit.Response) { resp.Header.Del("Link") }),
			"teams/list/valid/pat", "the answer has 30 objects, and the emulator holds 31, and nothing in the answer leads to a next page"},
		"a field is missing": {"teams/list", first(func(teams []kit.Object, _ *kit.Response) { delete(teams[7], "privacy") }),
			"teams/list/valid/pat", "what is stored is not what is read back: /privacy"},
		"one is there twice": {"teams/list", first(func(teams []kit.Object, _ *kit.Response) { teams[7] = teams[8] }),
			"teams/list/valid/pat", "what is stored is not what is read back: "},
		"one belongs to nobody": {"teams/list", first(func(teams []kit.Object, _ *kit.Response) { teams[7]["slug"] = "stranger" }),
			"teams/list/valid/pat", "what is stored is not what is read back: /slug"},
		"a filter that is ignored": {"orgs/list-members", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) { r.Query.Del("role"); return h(r) }
		}, "orgs/list-members/effect/role", "the answer has the same objects without role"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			s.Contract = holding(t, "slug", "team", 31)
			if tc.op == "orgs/list-members" {
				s.Contract = holding(t, "login", "owner", 31)
			}
			s.Register = with(tc.op, tc.change)
			if _, fails, _ := execute(t, s); !strings.Contains(fails[tc.id], tc.want) {
				t.Errorf("%s: got %q, want %q\n%v", tc.id, fails[tc.id], tc.want, fails)
			}
		})
	}
}

// manyPeople is a vendor with 40 admins and 5 members, whose pages have 30 when nobody asks for another size. Each kind of auth
// has the valid cases of its own, and a file has one with a filter and without a paginate.
func manyPeople(t *testing.T, params string, answer func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object]) conformance.Suite[caller] {
	t.Helper()
	v := madeup.Vendor{
		Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /users: { get: { operationId: listUsers, parameters: [{ name: cursor, in: query, schema: { type: string } }, { name: size, in: query, schema: { type: integer, default: 30, maximum: 100 } }, { name: role, in: query, schema: { type: string } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { type: object, properties: { users: { type: array, items: { $ref: "#/components/schemas/User" } }, next_cursor: { type: string } } } } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, properties: { name: { type: string }, role: { type: string } } } } }
`,
		Auth:       []string{contract.AuthPAT, contract.AuthBearer},
		Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: contract.PaginationCursor}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
		Baseline:   `{ user: [{ repeat: 40, object: { name: "u{{n}}", role: admin } }, { repeat: 5, object: { name: "m{{n}}", role: member } }] }`,
	}
	s := ofVendor(t, v, "\n  listUsers:\n    params: "+params+"\n    expect: { resource: user }\n    paginate: { pageSize: 5, repeat: 6, resource: user }\n", func(s *kit.Server) {
		s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
			slice := answer(r, r.Store.List("user", ""))
			return kit.JSON(http.StatusOK, map[string]any{"users": append([]kit.Object{}, slice.Items...), "next_cursor": slice.Next}), nil
		})
	}, nil)
	s.Cases.(fstest.MapFS)["cases/role.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  listUsers: { params: { role: admin }, expect: { resource: user, where: { role: admin } } }\n")}
	return s
}

// A list that goes on is read to its end with every kind of credential, and in a case without a paginate too. A page of REST
// or of GraphQL that leads on is full.
func TestAListThatIsReadToItsEnd(t *testing.T) {
	t.Parallel()
	cut := func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
		slice, err := kit.Cut(r, all)
		if err != nil {
			panic(err)
		}
		return slice
	}
	ofRole := func(r *kit.Request, all []kit.Object) []kit.Object {
		return slices.DeleteFunc(all, func(o kit.Object) bool { return r.Query.Get("role") != "" && o["role"] != r.Query.Get("role") })
	}
	pat := "" // which comes first
	for name, tc := range map[string]struct {
		params string
		answer func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object]
		wants  map[string]string // the valid cases that fail
	}{
		"right": {"{}", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] { return cut(r, ofRole(r, all)) }, nil},
		"too few by default": {"{}", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
			if !r.Query.Has("size") && !r.Query.Has("role") {
				r.Query.Set("size", "20")
			}
			return cut(r, ofRole(r, all))
		}, map[string]string{"pat": "page 1 has 20 objects and leads on, and it has to have 30: 30 fit on a page, and the emulator holds 45 for the list", "bearer": "page 1 has 20 objects"}},
		"too few of those asked for": {"{ size: 100 }", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
			if r.Query.Get("size") == "100" {
				r.Query.Set("size", "44")
			}
			return cut(r, ofRole(r, all))
		}, map[string]string{"pat": "page 1 has 44 objects and leads on, and it has to have 45: 100 fit on a page, and the emulator holds 45 for the list. When the vendor gives fewer than 100, the case has to ask for a size that it gives, with size in params, or the specification has to have its maximum", "bearer": "page 1 has 44 objects"}},
		"a filter after the cut": {"{}", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
			slices.Reverse(all)
			slice := cut(r, all)
			slice.Items = ofRole(r, slices.Clone(slice.Items))
			return slice
		}, map[string]string{"pat/role": "page 1 has 25 objects and leads on, and it has to have 30: 30 fit on a page, and the emulator holds 40 for the list", "bearer/role": "page 1 has 25 objects"}},
		"a filter of page one only": {"{}", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
			if !r.Query.Has("cursor") {
				all = ofRole(r, all)
			}
			return cut(r, all)
		}, map[string]string{"pat/role": "the 2 pages that the client followed have 45 objects together, and the emulator holds 40", "bearer/role": "have 45 objects together"}},
		"nothing on page two for one kind": {"{}", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
			slice, token := cut(r, ofRole(r, all)), r.Header.Get("Authorization")
			if pat = cmp.Or(pat, token); r.Query.Has("cursor") && token != pat {
				slice.Items = nil
			}
			return slice
		}, map[string]string{"bearer": "the 2 pages that the client followed have 30 objects together, and the emulator holds 45", "bearer/role": "have 30 objects together, and the emulator holds 40"}},
		"page one again and again": {"{}", func(r *kit.Request, all []kit.Object) kit.Slice[kit.Object] {
			if !r.Query.Has("size") {
				r.Query.Del("cursor")
			}
			return cut(r, ofRole(r, all))
		}, map[string]string{"pat": "the driver stopped after 12 pages, and the last one still leads on: they have 360 objects together, and the emulator holds 45, for which 2 pages are enough",
			"bearer": "stopped after 12 pages", "pat/role": "stopped after 12 pages", "bearer/role": "stopped after 12 pages"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fails, _, result := failing(t, manyPeople(t, tc.params, tc.answer))
			for _, id := range []string{"pat", "bearer", "pat/role", "bearer/role"} {
				if got := fails["listUsers/valid/"+id]; (got == "") != (tc.wants[id] == "") || !strings.Contains(got, tc.wants[id]) {
					t.Errorf("%s: got %q, want %q", id, got, tc.wants[id])
				}
			}
			if len(tc.wants) == 0 && len(fails) > 0 {
				t.Errorf("got %v of %d", fails, result.Summary.Cases)
			}
		})
	}
}

// What leads on can be in a field that the binding alone knows. What stands beside the list can be another on each page, and
// the first page answers the request that cases.yaml has.
func TestWhatStandsBesideTheFirstPage(t *testing.T) {
	t.Parallel()
	const wary = "/%s: fields of expect is held against page 1, and a later page has another value"
	is := func(name string, first, later any) func(bool, kit.Slice[kit.Object]) map[string]any {
		return func(isFirst bool, slice kit.Slice[kit.Object]) map[string]any {
			return map[string]any{"next_cursor": slice.Next, name: map[bool]any{true: first, false: later}[isFirst]}
		}
	}
	behind := func(_ bool, slice kit.Slice[kit.Object]) map[string]any {
		return map[string]any{"paging": map[string]any{"behind": slice.Next}}
	}
	for name, tc := range map[string]struct {
		declared, size, params, fields string
		beside                         func(isFirst bool, slice kit.Slice[kit.Object]) map[string]any
		reads                          string // the field with the cursor, for a binding of its own
		wary, want                     string // of the valid case
	}{
		"a cursor that the binding knows": {"paging: { type: object }", "default: 3", "{}", "", behind, "behind", "", ""},
		"a cursor that nobody knows":      {"paging: { type: object }", "default: 3", "{}", "", behind, "", "", "the answer has 3 objects, and the emulator holds 6, and nothing in the answer leads to a next page"},
		"the last page, whatever the binding has": {"has_more: { type: boolean }, paging: { type: object }", "default: 3", "{}", "", func(_ bool, slice kit.Slice[kit.Object]) map[string]any {
			return map[string]any{"has_more": false, "paging": map[string]any{"behind": slice.Next}}
		}, "behind", "", "the answer has 3 objects, and the emulator holds 6, and nothing in the answer leads to a next page"},
		"the number of the page": {"next_cursor: { type: string }, page: { type: integer }", "default: 3", "{}", "page: 1", is("page", 1, 2), "", fmt.Sprintf(wary, "page"), ""},
		"wrong on page one":      {"next_cursor: { type: string }, owner: { type: string }", "default: 3", "{}", "owner: acme", is("owner", "stranger", "acme"), "", "", "/owner is not as expect has it"},
		"wrong behind page one":  {"next_cursor: { type: string }, owner: { type: string }", "default: 3", "{}", "owner: acme", is("owner", "acme", "stranger"), "", fmt.Sprintf(wary, "owner"), ""},
		"right on each":          {"next_cursor: { type: string }, owner: { type: string }", "default: 3", "{}", "owner: acme", is("owner", "acme", "acme"), "", "", ""},
		"a total that changes":   {"next_cursor: { type: string }, total: { type: integer }", "default: 3", "{}", "total: 6", is("total", 6, 5), "", "", "/total changes from page to page"},
		"a total of the page":    {"next_cursor: { type: string }, total: { type: integer }", "default: 4", "{}", "total: 4", is("total", 4, 2), "", fmt.Sprintf(wary, "total"), ""},
		"fewer than were asked for": {"next_cursor: { type: string }", "default: 3", "{ size: 100 }", "", nil, "", "", "page 1 has 4 objects and leads on, and it has to have 6: 100 fit on a page, " +
			"and the emulator holds 6 for the list. When the vendor gives fewer than 100, the case has to ask for a size that it gives, with size in params, or the specification has to have its maximum"},
		"the size that the vendor gives": {"next_cursor: { type: string }", "default: 3", "{ size: 4 }", "", nil, "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := madeup.Vendor{
				Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /users: { get: { operationId: listUsers, parameters: [{ name: cursor, in: query, schema: { type: string } }, { name: size, in: query, schema: { type: integer, ` + tc.size + ` } }, { name: role, in: query, schema: { type: string } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { type: object, properties: { users: { type: array, items: { $ref: "#/components/schemas/User" } }, ` + tc.declared + ` } } } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, properties: { name: { type: string }, role: { type: string } } } } }
`,
				Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: contract.PaginationCursor}},
				Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
				Baseline:   `{ user: [{ repeat: 4, object: { name: "a{{n}}", role: admin } }, { repeat: 2, object: { name: "m{{n}}", role: member } }] }`,
			}
			bindings := map[string]conformance.Call[caller]{}
			if tc.reads != "" {
				bindings["listUsers"] = func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
					query := url.Values{}
					for _, name := range []string{"cursor", "size", "role"} {
						if in.Has(name) {
							query.Set(name, in.Query(name))
						}
					}
					var answer map[string]any
					body, err := c.get(ctx, "/users?"+query.Encode())
					if err == nil {
						err = json.Unmarshal(body, &answer)
					}
					paging, _ := answer["paging"].(map[string]any)
					next, _ := paging[tc.reads].(string)
					return conformance.Out(answer, next), err
				}
			}
			s := ofVendor(t, v, "  listUsers:\n    params: "+tc.params+"\n    expect: { resource: user, fields: { "+tc.fields+" } }\n    paginate: { pageSize: 2, repeat: 5, resource: user }\n", func(s *kit.Server) {
				s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
					if size, _ := strconv.Atoi(r.Query.Get("size")); size > 4 {
						r.Query.Set("size", "4") // the most that the vendor gives
					}
					slice, err := kit.Cut(r, slices.DeleteFunc(r.Store.List("user", ""), func(o kit.Object) bool { return r.Query.Get("role") != "" && o["role"] != r.Query.Get("role") }))
					if err != nil {
						return nil, err
					}
					body := map[string]any{"next_cursor": slice.Next}
					if tc.beside != nil {
						body = tc.beside(!r.Query.Has("cursor"), slice)
					}
					body["users"] = slice.Items
					return kit.JSON(http.StatusOK, body), nil
				})
			}, bindings)
			s.Cases.(fstest.MapFS)["cases/role.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  listUsers: { params: { role: admin }, expect: { resource: user, where: { role: admin } } }\n")}
			fails, _, result := failing(t, s)
			if got := fails["listUsers/valid/bearer"]; got != tc.want || tc.want+tc.wary == "" && len(fails) > 0 {
				t.Errorf("got %q of %v", got, fails)
			}
			for _, c := range result.Cases {
				if got := strings.Join(slices.DeleteFunc(c.Wary, func(note string) bool { return strings.Contains(note, "beside the list") }), " "); c.ID == "listUsers/valid/bearer" && got != tc.wary {
					t.Errorf("the note is %q, want %q", got, tc.wary)
				}
			}
		})
	}
}

// A binding that cannot ask for the page after the first reads a part, and nothing is compared by halves.
func TestABindingThatDoesNotGoOn(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	s.Contract = holding(t, "slug", "team", 31)
	s.Bindings["teams/list"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Teams.ListTeams(ctx, in.Path("org"), nil)
		return conformance.Out(o, conformance.NextPage(r)), err
	}
	const want = "the answer leads to a next page, and the binding does not send page, so the client reads the first page only"
	if _, fails, _ := execute(t, s); fails["teams/list/valid/pat"] != want {
		t.Errorf("got %v", fails)
	}
}

// A connection of GraphQL has as many as were asked for.
func TestAConnectionThatHasTooFew(t *testing.T) {
	t.Parallel()
	few := func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
		if args["first"] == 100 {
			args["first"] = 2
		}
		return teamsOf(r, org, args)
	}
	cases := strings.Replace(orgCases, "Org.teams.kind: OPEN }", "Org.teams.kind: OPEN, Org.teams.first: 100 }", 1)
	fails, _, _ := failing(t, graphSuite(t, cases, conformance.Query[caller](orgQuery), graphHandlers(map[string]kit.Resolver{"Org.teams": few})))
	const want = "page 1 has 2 objects and leads on, and it has to have 3: 100 fit on a page, and the emulator holds 3 for the list. When the vendor gives fewer than 100, the case has to ask for a size that it gives, with Org.teams.first in params"
	if fails["Query.org/valid/bearer"] != want || len(fails) != 1 {
		t.Errorf("got %v", fails)
	}
}

// A list can have each object inside of an item of its own.
func TestPagesOfWrappedObjects(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(items []any)
		want   string
	}{
		"right":         {func([]any) {}, ""},
		"another value": {func(items []any) { items[1].(map[string]any)["user"] = map[string]any{"name": "other"} }, "what is stored is not what is read back: /name"},
	} {
		v := madeup.Vendor{
			Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /users: { get: { operationId: listUsers, parameters: [{ name: page, in: query, schema: { type: integer } }, { name: per_page, in: query, schema: { type: integer, default: 3, maximum: 100 } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object, properties: { since: { type: string }, user: { $ref: "#/components/schemas/User" } } } } } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, properties: { name: { type: string } } } } }
`,
			Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: contract.PaginationPage}},
			Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
			Baseline:   `{ user: [{ repeat: 5, object: { name: "u{{n}}" } }] }`,
		}
		s := ofVendor(t, v, "\n  listUsers:\n    params: {}\n    expect: { resource: user, at: /user }\n    paginate: { pageSize: 2, repeat: 7, resource: user }\n", func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				slice, err := kit.Cut(r, r.Store.List("user", ""))
				if err != nil {
					return nil, err
				}
				items := []any{}
				for _, user := range slice.Items {
					items = append(items, map[string]any{"since": "2026", "user": user})
				}
				if len(items) > 1 {
					tc.change(items)
				}
				return kit.JSON(http.StatusOK, items), nil
			})
		}, nil)
		if tc.want == "" {
			isGreen(t, name, s)
		} else if fails, _, _ := failing(t, s); fails["listUsers/valid/bearer"] != tc.want || fails["listUsers/paginated"] != tc.want {
			t.Errorf("%s: got %v", name, fails)
		}
	}
}

// Where no usual name says whether there is more, an address of the next page does, or a client counts: a page that is full
// leads on. How many objects that are, the request says or the specification.
func TestAFirstPageWithoutAWord(t *testing.T) {
	t.Parallel()
	const list = `{ type: array, items: { $ref: "#/components/schemas/User" } }`
	alone := func(_ *kit.Request, slice kit.Slice[kit.Object]) any { return slice.Items }
	for name, tc := range map[string]struct {
		size, params string
		lose         int // so many of the first page
		answer       func(*kit.Request, kit.Slice[kit.Object]) any
		want         string
	}{
		"as the specification says": {"default: 3, maximum: 100", "{}", 0, alone, ""},
		"as the request says":       {"maximum: 100", "{ limit: 2 }", 0, alone, ""},
		"one is lost":               {"default: 3, maximum: 100", "{}", 1, alone, "the answer has 2 objects, and the emulator holds 5, and nothing in the answer leads to a next page"},
		"an address, and a size that nobody says": {"maximum: 100", "{}", 0, func(r *kit.Request, slice kit.Slice[kit.Object]) any {
			body := linked("", "")(r, slice)
			body["users"] = slice.Items
			return body
		}, ""},
		"a total, and a size that nobody says": {"maximum: 100", "{}", 0, func(_ *kit.Request, slice kit.Slice[kit.Object]) any {
			return map[string]any{"users": slice.Items, "total": slice.Total}
		}, ""},
		"a word, and no cursor": {"maximum: 100", "{}", 0, func(_ *kit.Request, slice kit.Slice[kit.Object]) any {
			return map[string]any{"users": slice.Items, "has_more": slice.Next != "", "meta": map[string]any{"behind": slice.Next}}
		}, "the answer leads to a next page, and neither the answer nor the binding says how to ask for it: next under pages in harness.yaml says where the answer has it"},
		"neither": {"maximum: 100", "{}", 0, alone, "the answer has 3 objects, and the emulator holds 5, and nothing in the answer leads to a next page"},
	} {
		schema, param, pagination := list, "{ name: offset, in: query, schema: { type: integer } }", contract.PaginationPage
		if strings.HasPrefix(name, "a") && strings.Contains(name, ", and") {
			schema = "{ type: object, properties: { users: " + list + ", meta: { type: object }, total: { type: integer } } }"
		}
		if strings.HasSuffix(name, "no cursor") {
			schema = strings.Replace(schema, "total: { type: integer }", "has_more: { type: boolean }", 1)
			param, pagination = "{ name: cursor, in: query, schema: { type: string } }", contract.PaginationCursor
		}
		v := madeup.Vendor{
			Spec: "openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\npaths: { /users: { get: { operationId: listUsers, parameters: [" + param + ", { name: limit, in: query, schema: { type: integer, " + tc.size + ` } }],
  responses: { "200": { description: ok, content: { application/json: { schema: ` + schema + ` } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, properties: { name: { type: string } } } } }
`,
			Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: pagination}},
			Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
			Baseline:   `{ user: [{ repeat: 5, object: { name: "u{{n}}" } }] }`,
		}
		s := ofVendor(t, v, "\n  listUsers:\n    params: "+tc.params+"\n    expect: { resource: user }\n    paginate: { pageSize: 2, repeat: 6, resource: user }\n", func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				asked := r.Query.Has("limit")
				if !asked {
					r.Query.Set("limit", "3") // the vendor's own, which the specification can lack
				}
				slice, err := kit.Cut(r, r.Store.List("user", ""))
				if err != nil {
					return nil, err
				}
				if !asked {
					slice.Items = slice.Items[tc.lose:]
				}
				return kit.JSON(http.StatusOK, tc.answer(r, slice)), nil
			})
		}, nil)
		if tc.want != "" {
			if fails, _, _ := failing(t, s); fails["listUsers/valid/bearer"] != tc.want {
				t.Errorf("%s: got %v", name, fails)
			}
			continue
		}
		const note = "page 1 has 3 of the 5 objects, and neither the request nor the specification says how many fit on a page"
		for _, c := range isGreen(t, name, s).Cases {
			if slices.Contains(c.Notes, note) != (strings.HasSuffix(name, "nobody says") && c.ID == "listUsers/valid/bearer") {
				t.Errorf("%s: the notes of %s are %q", name, c.ID, c.Notes)
			}
		}
	}
}

// An emulator that gives fewer objects on a page than were asked for comes to its end too, or is stopped. Either way the
// reason counts.
func TestPagesThatAreTooShort(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		paginate, size string // what was asked for, and what a page has
		want           string
	}{
		"one too few": {"{ pageSize: 2, repeat: 6, resource: user }", "1", "the client follows 20 pages, and there are 10"},
		"one, whoever asks": {"{ pageSize: 10, repeat: 11, resource: user }", "1",
			"the driver stopped after 14 pages, and the last one still leads on: they have 14 objects together, and the emulator holds 20, for which 2 pages are enough"},
	} {
		v := madeup.Vendor{
			Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /users: { get: { operationId: listUsers, parameters: [{ name: cursor, in: query, schema: { type: string } }, { name: size, in: query, schema: { type: integer, maximum: 100 } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { type: object, properties: { users: { type: array, items: { $ref: "#/components/schemas/User" } }, next_cursor: { type: string } } } } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, properties: { name: { type: string } } } } }
`,
			Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: contract.PaginationCursor}},
			Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
			Baseline:   `{ user: [{ repeat: 20, object: { name: "u{{n}}" } }] }`,
		}
		s := ofVendor(t, v, "\n  listUsers:\n    params: {}\n    expect: { resource: user }\n    paginate: "+tc.paginate+"\n", func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				r.Query.Set("size", tc.size)
				slice, err := kit.Cut(r, r.Store.List("user", ""))
				if err != nil {
					return nil, err
				}
				return kit.JSON(http.StatusOK, map[string]any{"users": slice.Items, "next_cursor": slice.Next}), nil
			})
		}, nil)
		if fails, _, _ := failing(t, s); fails["listUsers/paginated"] != tc.want || len(fails) != 1 {
			t.Errorf("%s: got %v", name, fails)
		}
	}
}

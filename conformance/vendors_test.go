package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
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

// caller is a client that only signs in.
type caller struct{ conformance.Endpoint }

func (c caller) get(ctx context.Context, address string) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.URL, "/")+address, nil)
	if err != nil {
		return nil, err
	}
	if c.Auth.User != "" {
		r.SetBasicAuth(c.Auth.User, c.Auth.Password)
	}
	if c.Auth.Token != "" {
		r.Header.Set("Authorization", "Bearer "+c.Auth.Token)
	}
	for name, key := range c.Auth.Keys {
		r.Header.Set(name, key)
	}
	query := r.URL.Query()
	for name, key := range c.Auth.Params {
		query.Set(name, key)
	}
	r.URL.RawQuery = query.Encode()
	resp, err := c.Transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusBadRequest {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// ofVendor is a suite for a made-up vendor. An operation without a binding gets the one without a library.
func ofVendor(t *testing.T, v madeup.Vendor, cases string, register func(*kit.Server), bindings map[string]conformance.Call[caller]) conformance.Suite[caller] {
	t.Helper()
	all := map[string]conformance.Call[caller]{}
	for _, op := range v.Operations {
		if op.Use != contract.UseAuth {
			all[op.ID] = conformance.HTTP[caller]
		}
		if bindings[op.ID] != nil {
			all[op.ID] = bindings[op.ID]
		}
	}
	return conformance.Suite[caller]{Contract: os.DirFS(madeup.Folder(t, v)), Register: register, Bindings: all,
		NewClient: func(e conformance.Endpoint) (caller, error) { return caller{e}, nil },
		Cases:     fstest.MapFS{"cases.yaml": {Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n" + cases)}}}
}

// failing runs a suite of a vendor, and gives what fails in it.
func failing(t *testing.T, s conformance.Suite[caller]) (fails map[string]string, reasons []string, result *contract.ConformanceResult) {
	t.Helper()
	result, reasons, err := conformance.Execute(t.Context(), s, t.TempDir()+"/out")
	if err != nil {
		t.Fatal(err)
	}
	fails = map[string]string{}
	for _, c := range result.Cases {
		if c.Result != "pass" {
			fails[c.ID] = c.Reason
		}
	}
	return fails, reasons, result
}

func isGreen(t *testing.T, name string, s conformance.Suite[caller]) *contract.ConformanceResult {
	t.Helper()
	fails, reasons, result := failing(t, s)
	for id, reason := range fails {
		t.Errorf("%s: %s: %s", name, id, reason)
	}
	if len(reasons) > 0 {
		t.Errorf("%s: %q", name, reasons)
	}
	return result
}

// thing is a vendor with one operation, and with a way to sign in that is given.
func thing(schemes, security string) madeup.Vendor {
	return madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
` + security + `
paths:
  /things/{id}:
    get:
      operationId: getThing
      parameters: [{ name: id, in: path, required: true, schema: { type: string } }]
      responses:
        "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Thing" } } } }
        "401": { description: no }
        "404": { description: no }
components:
  securitySchemes: ` + schemes + `
  schemas: { Thing: { type: object, required: [id], properties: { id: { type: string } } } }
`,
		Operations: []contract.ScopeOperation{{ID: "getThing"}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: thing, schema: \"#/components/schemas/Thing\", key: [id] }]\n",
		Baseline:   `{ thing: [{ object: { id: a } }] }`,
	}
}

const thingCases = `
  getThing:
    params: { id: a }
    expect: { resource: thing, key: a }
    notFound: { id: none }
`

func things(s *kit.Server) {
	s.Handle("getThing", func(r *kit.Request) (*kit.Response, error) {
		o, ok := r.Store.Get("thing", r.Path["id"])
		if !ok {
			return nil, kit.NotFound()
		}
		return kit.JSON(http.StatusOK, o), nil
	})
}

// The ways to sign in that are no token in Authorization, each with the client of a plugin and without a library.
func TestTheKindsOfAuth(t *testing.T) {
	t.Parallel()
	own := map[string]conformance.Call[caller]{"getThing": func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		_, err := c.get(ctx, "/things/"+in.Path("id"))
		return conformance.Output{}, err
	}}
	const keys = `{ api: { type: apiKey, in: header, name: DD-API-KEY }, app: { type: apiKey, in: header, name: DD-APPLICATION-KEY }, token: { type: http, scheme: bearer }, user: { type: http, scheme: basic } }`
	declared := thing(`{}`, "") // where the specification has the key among the other parameters
	declared.Spec = strings.Replace(declared.Spec, "parameters: [", "parameters: [{ name: key, in: query, required: true, schema: { type: string, maxLength: 5 } }, ", 1)
	for name, tc := range map[string]struct {
		vendor madeup.Vendor
		auth   []string
		config string
	}{
		"basic":                          {thing(`{ basic: { type: http, scheme: basic } }`, "security: [{ basic: [] }]"), []string{contract.AuthBasic}, ""},
		"a key in the user's place":      {thing(`{}`, ""), []string{contract.AuthBasic}, "basicAuth: { keyAs: user, password: X }\n"},
		"signed requests":                {thing(`{}`, ""), []string{contract.AuthBasic}, "basicAuth: { user: key, password: signed }\n"},
		"two keys":                       {thing(keys, "security: [{ api: [], app: [] }]"), []string{contract.AuthAPIKey}, ""},
		"a key of harness.yaml":          {thing(`{}`, ""), []string{contract.AuthAPIKey}, "apiKeyHeaders: { X-Api-Key: \"\" }\n"},
		"a key in the query":             {thing(`{ key: { type: apiKey, in: query, name: api_key } }`, "security: [{ key: [] }]"), []string{contract.AuthAPIKey}, ""},
		"two there, by harness.yaml":     {thing(`{}`, ""), []string{contract.AuthAPIKey}, "apiKeyParams: [key, token]\n"},
		"one there, and one in a header": {thing(`{ key: { type: apiKey, in: query, name: key }, app: { type: apiKey, in: header, name: X-App } }`, "security: [{ key: [], app: [] }]"), []string{contract.AuthAPIKey}, ""},
		"one there, and a token":         {thing(`{ key: { type: apiKey, in: query, name: key }, token: { type: http, scheme: bearer } }`, "security: [{ key: [], token: [] }]"), []string{contract.AuthAPIKey, contract.AuthBearer}, ""},
		"a parameter of the operation":   {declared, []string{contract.AuthAPIKey}, "apiKeyParams: [key]\n"},
		"basic, or a key":                {thing(keys, "security: [{ api: [], app: [] }]"), []string{contract.AuthBasic, contract.AuthAPIKey, contract.AuthBearer}, ""},
		"a key with a token":             {thing(keys, "security: [{ api: [], token: [] }]"), []string{contract.AuthAPIKey, contract.AuthBearer}, ""},
		"a key with a user":              {thing(keys, "security: [{ api: [], user: [] }]"), []string{contract.AuthAPIKey, contract.AuthBasic}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := tc.vendor
			v.Auth, v.Config = tc.auth, v.Config+tc.config
			isGreen(t, name, ofVendor(t, v, thingCases, things, own))
			result := isGreen(t, name+", without a library", ofVendor(t, v, thingCases, things, nil))
			if valid := len(tc.auth); result.Summary.Cases != valid+2 {
				t.Errorf("%s: %d cases", name, result.Summary.Cases)
			}
			if told := strings.Contains(result.Cases[0].Reason, "nothing checked the signature"); told != (name == "signed requests") {
				t.Errorf("%s: the note is %q", name, result.Cases[0].Reason)
			}
		})
	}
	// A client that sends one of two things that belong together.
	half := thing(keys, "security: [{ api: [], token: [] }]")
	half.Auth = []string{contract.AuthAPIKey, contract.AuthBearer}
	if fails, _, _ := failing(t, ofVendor(t, half, thingCases, things, map[string]conformance.Call[caller]{"getThing": func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		c.Auth.Token = ""
		return own["getThing"](ctx, c, in)
	}})); !strings.Contains(fails["getThing/valid/api-key"], "header/authorization: is missing") || !strings.Contains(fails["getThing/valid/bearer"], "header/authorization: is missing") {
		t.Errorf("a key alone: got %v", fails)
	}
	// A plan that names one kind, and a client that signs in with another.
	v := thing(`{}`, "")
	v.Auth = []string{contract.AuthBasic}
	s := ofVendor(t, v, thingCases, things, map[string]conformance.Call[caller]{"getThing": func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		c.Auth = conformance.Auth{Token: c.Auth.Password}
		_, err := c.get(ctx, "/things/"+in.Path("id"))
		return conformance.Output{}, err
	}})
	if fails, _, _ := failing(t, s); !strings.Contains(fails["getThing/valid/basic"], "has a scheme that none of the plan's kinds of auth has") {
		t.Errorf("got %v", fails)
	}
}

// A vendor that has a version in the address of its servers, that answers 400 to a wrong parameter, whose errors are
// a list of texts, and that gives a list of names the default "".
func users() madeup.Vendor {
	return madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
servers: [{ url: "https://api.vendor.invalid/v2" }]
paths:
  /users:
    get:
      operationId: listUsers
      parameters:
        - { name: names, in: query, schema: { type: array, items: { type: string, default: "" } } }
        - { name: limit, in: query, schema: { type: integer, minimum: 1, maximum: 50 } }
      responses:
        "200": { description: ok, content: { application/json: { schema: { type: array, items: { $ref: "#/components/schemas/User" } } } } }
        "400": { description: no, content: { application/json: { schema: { $ref: "#/components/schemas/Errors" } } } }
        "403": { description: no, content: { application/json: { schema: { $ref: "#/components/schemas/Errors" } } } }
components:
  schemas:
    User: { type: object, required: [name], properties: { name: { type: string } } }
    Errors: { type: object, required: [errors], properties: { errors: { type: array, items: { type: string } } } }
`,
		Operations: []contract.ScopeOperation{{ID: "listUsers", Errors: []int{401}}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: /v2 }]\nerrorEnvelope: { schema: \"#/components/schemas/Errors\", template: { errors: [\"{{.Message}}\"] } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
		Baseline:   `{ user: [{ object: { name: a } }, { object: { name: b } }] }`,
	}
}

const userCases = `
  listUsers:
    params: { names: [a] }
    expect: { resource: user, where: { name: a } }
    unchecked: { limit: The baseline has two users }
`

func listUsers(s *kit.Server) { s.Handle("listUsers", usersOf) }

func usersOf(r *kit.Request) (*kit.Response, error) {
	var out []kit.Object
	for _, o := range r.Store.List("user", "") {
		if name, _ := o["name"].(string); len(r.Query["names"]) == 0 || slices.Contains(r.Query["names"], name) {
			out = append(out, o)
		}
	}
	return kit.JSON(http.StatusOK, out), nil
}

func TestAVendorWithAVersionInItsAddress(t *testing.T) {
	t.Parallel()
	result := isGreen(t, "without a library", ofVendor(t, users(), userCases, listUsers, nil))
	var ids []string
	for _, c := range result.Cases {
		ids = append(ids, c.ID)
	}
	if want := "listUsers/valid/bearer listUsers/optional/names listUsers/optional/limit listUsers/invalid/limit listUsers/error/401 listUsers/error/400 listUsers/error/403 listUsers/effect/names"; strings.Join(ids, " ") != want {
		t.Errorf("the cases are %q", ids)
	}

	// The cause stands in the reason, when a call ends up somewhere else.
	s := ofVendor(t, users(), userCases, listUsers, map[string]conformance.Call[caller]{"listUsers": func(ctx context.Context, c caller, _ conformance.Input) (conformance.Output, error) {
		_, err := c.get(ctx, "/users")
		return conformance.Output{}, err
	}})
	if fails, _, _ := failing(t, s); !strings.Contains(fails["listUsers/valid/bearer"], "of GET /users: unknown-operation") {
		t.Errorf("got %v", fails)
	}
}

// linked puts the address of the next page into the body, with a mistake.
func linked(old, by string) func(*kit.Request, kit.Slice[kit.Object]) map[string]any {
	return func(r *kit.Request, s kit.Slice[kit.Object]) map[string]any {
		query := maps.Clone(r.Query)
		query.Set("offset", s.Next)
		address := r.Address() + "?" + query.Encode()
		if s.Next == "" {
			return map[string]any{"meta": map[string]any{"next": nil}}
		}
		return map[string]any{"meta": map[string]any{"next": strings.Replace(address, old, by, 1)}}
	}
}

// counted puts a number beside the list. The last page has one object, so that no size of a page is taken for a count.
func counted(name string, all bool) func(*kit.Request, kit.Slice[kit.Object]) map[string]any {
	return func(_ *kit.Request, s kit.Slice[kit.Object]) map[string]any {
		return map[string]any{"meta": map[string]any{name: map[bool]int{true: s.Total, false: len(s.Items)}[all]}}
	}
}

// Lists whose pages a client finds in the body, and one whose pages count from 0, all without a library.
func TestPagesInTheBody(t *testing.T) {
	t.Parallel()
	const names = "properties: { name: { type: string } }"
	for name, tc := range map[string]struct {
		params, pages string // of the specification and of harness.yaml
		pagination    string
		answer        func(r *kit.Request, s kit.Slice[kit.Object]) map[string]any
		fails         string
	}{
		"a cursor deep in the body": {"[{ name: \"page[after]\", in: query, schema: { type: string } }, { name: \"page[size]\", in: query, schema: { type: integer, maximum: 100 } }]",
			"{ cursor: \"page[after]\", size: \"page[size]\", next: /meta/page/after }", contract.PaginationCursor,
			func(_ *kit.Request, s kit.Slice[kit.Object]) map[string]any {
				return map[string]any{"meta": map[string]any{"page": map[string]any{"after": s.Next}}}
			}, ""},
		"an offset with a total": {"[{ name: startAt, in: query, schema: { type: integer } }, { name: maxResults, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage,
			func(_ *kit.Request, s kit.Slice[kit.Object]) map[string]any { return map[string]any{"total": s.Total} }, ""},
		"an offset and nothing else": {"[{ name: startAt, in: query, schema: { type: integer } }, { name: maxResults, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage,
			func(*kit.Request, kit.Slice[kit.Object]) map[string]any { return map[string]any{} }, ""},
		"pages from 0": {"[{ name: page, in: query, schema: { type: integer, default: 0 } }, { name: size, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage,
			func(*kit.Request, kit.Slice[kit.Object]) map[string]any { return map[string]any{} }, ""},
		"a cursor that nobody names": {"[{ name: cursor, in: query, schema: { type: string } }, { name: size, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationCursor,
			func(_ *kit.Request, s kit.Slice[kit.Object]) map[string]any { return map[string]any{"more": s.Next} }, "say with next under pages in harness.yaml where the answer has it"},
		"an object that is lost on page 2": {"[{ name: startAt, in: query, schema: { type: integer } }, { name: maxResults, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage,
			func(r *kit.Request, s kit.Slice[kit.Object]) map[string]any {
				if r.Query.Get("startAt") == "2" {
					return map[string]any{"users": s.Items[:1]}
				}
				return map[string]any{}
			}, "the 2 pages that the client followed have 3 objects together, and the emulator holds 6"},
		// A client that follows links reads one page of it, and nothing in an exchange shows that.
		"links that are not there": {"[{ name: page, in: query, schema: { type: integer } }, { name: size, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationLink,
			func(*kit.Request, kit.Slice[kit.Object]) map[string]any { return map[string]any{} }, "the client follows 1 pages, and there are 3. The scope says that the next page is in the Link header"},
		"a link in the body":                         {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, linked(``, ``), ""},
		"a link with a slash too many":               {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, linked(`/users?`, `/users/?`), "the link to the next page at /meta/next does not lead there, when it is called as it stands: the answer has the status 422"},
		"a link to the first page":                   {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, linked(`offset=2`, `offset=0`), "the link to the next page at /meta/next leads to other objects than the next page has, when it is called as it stands"},
		"a link without the size of a page":          {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, linked(`limit=2`, ``), "leads to other objects than the next page has"},
		"a link to the vendor":                       {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, linked(`http://127.0.0.1`, `https://api.vendor.invalid`), "the link to the next page at /meta/next leads to another host than the one that the client called"},
		"a link to nowhere":                          {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, linked(`/users?`, `/people?`), "the link to the next page at /meta/next has a path that no operation has"},
		"a count of the page":                        {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, counted("count", false), "/meta.count is the number of objects on each page, and the emulator holds 6. When the vendor counts the page there, ofPage: [meta.count] under paginate says so"},
		"a count of all":                             {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, counted("count", true), ""},
		"a total of the page, by another usual name": {"[{ name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }]", "", contract.PaginationPage, counted("totalItems", false), "/meta.totalItems is the number of objects on each page"},
		"a next page that is empty": {"[{ name: page, in: query, schema: { type: integer } }, { name: size, in: query, schema: { type: integer, maximum: 100 } }]", "{ page: page, size: size, next: /more }", contract.PaginationPage,
			func(r *kit.Request, s kit.Slice[kit.Object]) map[string]any {
				if page, _ := strconv.Atoi(r.Query.Get("page")); len(s.Items) > 0 {
					return map[string]any{"more": strconv.Itoa(max(page, 1) + 1)}
				}
				return map[string]any{}
			}, "the client follows 4 pages, and there are 3"},
	} {
		v := madeup.Vendor{
			Spec: "openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\npaths: { /users: { get: { operationId: listUsers, parameters: " + tc.params + `,
  responses: { "200": { description: ok, content: { application/json: { schema: { type: object, properties: { users: { type: array, items: { $ref: "#/components/schemas/User" } }, total: { type: integer }, more: { type: string }, meta: { type: object } } } } } }, "401": { description: no } } } } }
components: { schemas: { User: { type: object, ` + names + " } } }\n",
			Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: tc.pagination}},
			Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
			Baseline:   `{ user: [{ repeat: 2, object: { name: "u{{n}}" } }] }`,
		}
		if tc.pages != "" {
			v.Config += "pages: { listUsers: " + tc.pages + " }\n"
		}
		s := ofVendor(t, v, "\n  listUsers:\n    params: {}\n    expect: { resource: user }\n    paginate: { pageSize: 2, repeat: 6, resource: user }\n", func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				slice, err := kit.Cut(r, r.Store.List("user", ""))
				if err != nil {
					return nil, err
				}
				body := tc.answer(r, slice)
				if body["users"] == nil {
					body["users"] = slice.Items
				}
				if slice.Items == nil {
					body["users"] = []any{}
				}
				return kit.JSON(http.StatusOK, body), nil
			})
		}, nil)
		if tc.fails == "" {
			isGreen(t, name, s)
			continue
		}
		if fails, _, _ := failing(t, s); !strings.Contains(fails["listUsers/paginated"], tc.fails) || strings.Contains(fails["listUsers/paginated"], "say with next") != strings.Contains(tc.fails, "say with next") {
			t.Errorf("%s: got %v", name, fails)
		}
	}
}

// A client that follows a link sends what it sends with every call: its headers, and its key in the query.
func TestALinkIsCalledAsTheFirstPageWas(t *testing.T) {
	t.Parallel()
	v := madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
security: [{ key: [] }]
paths: { /users: { get: { operationId: listUsers, parameters: [{ name: Account-Id, in: header, required: true, schema: { type: string } }, { name: offset, in: query, schema: { type: integer } }, { name: limit, in: query, schema: { type: integer, maximum: 100 } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { type: object, properties: { users: { type: array, items: { $ref: "#/components/schemas/User" } }, meta: { type: object } } } } } }, "401": { description: no } } } } }
components: { securitySchemes: { key: { type: apiKey, in: query, name: api_key } }, schemas: { User: { type: object, properties: { name: { type: string } } } } }
`,
		Auth:       []string{contract.AuthAPIKey},
		Operations: []contract.ScopeOperation{{ID: "listUsers", Pagination: contract.PaginationPage}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [name] }]\n",
		Baseline:   `{ user: [{ repeat: 2, object: { name: "u{{n}}" } }] }`,
	}
	const cases = "\n  listUsers:\n    params: { Account-Id: \"7\" }\n    expect: { resource: user }\n    paginate: { pageSize: 2, repeat: 5, resource: user }\n"
	isGreen(t, "a header and a key", ofVendor(t, v, cases, func(s *kit.Server) {
		s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
			slice, err := kit.Cut(r, r.Store.List("user", ""))
			if err != nil {
				return nil, err
			}
			delete(r.Query, "api_key") // no vendor writes it into an answer
			body := linked("", "")(r, slice)
			body["users"] = slice.Items
			return kit.JSON(http.StatusOK, body), nil
		})
	}, nil))
}

// A vendor that puts everything into data, as JSON:API does, whose objects have their fields one level down, and that
// wants one of two optional parameters.
func members() madeup.Vendor {
	return madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /members:
    get:
      operationId: listMembers
      parameters: [{ name: group, in: query, schema: { type: string } }, { name: groupId, in: query, schema: { type: string } }, { name: status, in: query, schema: { type: string } }]
      responses: { "200": { description: ok, content: { application/json: { schema: { type: object, properties: { data: { type: array, items: { $ref: "#/components/schemas/Member" } }, meta: { type: object, properties: { page: { type: object, properties: { total: { type: integer } } } } } } } } } }, "400": { description: no }, "401": { description: no }, "404": { description: no } }
  /members/{id}:
    get:
      operationId: getMember
      parameters: [{ name: id, in: path, required: true, schema: { type: string } }]
      responses: { "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Answer" } } } }, "401": { description: no }, "404": { description: no } }
components:
  schemas:
    Answer: { type: object, properties: { data: { $ref: "#/components/schemas/Member" }, included: { type: array, items: { type: object } } } }
    Member: { type: object, properties: { id: { type: string }, attributes: { type: object, properties: { status: { type: string }, mfa: { type: boolean } } } } }
`,
		Operations: []contract.ScopeOperation{{ID: "listMembers"}, {ID: "getMember"}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: group, schema: \"#/components/schemas/Member\", key: [id] }, { name: member, schema: \"#/components/schemas/Member\", key: [id], parent: group }]\n",
		Baseline:   `{ group: [{ object: { id: g } }], member: [{ parent: g, object: { id: a, attributes: { status: active, mfa: true } } }, { parent: g, object: { id: b, attributes: { status: gone, mfa: false } } }] }`,
	}
}

func memberHandlers(change func(kit.Object) kit.Object) func(s *kit.Server) {
	return func(s *kit.Server) {
		s.Handle("listMembers", func(r *kit.Request) (*kit.Response, error) {
			id := r.Query.Get("groupId") + r.Query.Get("group")
			if id == "" {
				return nil, kit.Status(http.StatusBadRequest, "groupId or group is needed")
			}
			if _, ok := r.Store.Get("group", id); !ok {
				return nil, kit.NotFound()
			}
			out := []any{}
			for _, o := range r.Store.List("member", id) {
				if status := o["attributes"].(map[string]any)["status"]; r.Query.Get("status") == "" || status == r.Query.Get("status") {
					out = append(out, o)
				}
			}
			return kit.JSON(http.StatusOK, map[string]any{"data": out, "meta": map[string]any{"page": map[string]any{"total": len(out)}}}), nil
		})
		s.Handle("getMember", func(r *kit.Request) (*kit.Response, error) {
			for _, o := range r.Store.List("member", "g") {
				if o["id"] == r.Path["id"] {
					return kit.JSON(http.StatusOK, map[string]any{"data": change(o)}), nil
				}
			}
			return nil, kit.NotFound()
		})
	}
}

func TestObjectsInsideOthers(t *testing.T) {
	t.Parallel()
	const good = `
  listMembers:
    params: { groupId: g, status: active }
    expect: { resource: member, parent: g, where: { attributes.status: active }, fields: { meta.page.total: 1 } }
    notFound: { groupId: none }
    unchecked: { group: The same as groupId }
  getMember:
    params: { id: a }
    expect: { resource: member, key: g/a }
    notFound: { id: none }
`
	as := func(o kit.Object) kit.Object { return o }
	isGreen(t, "right", ofVendor(t, members(), good, memberHandlers(as), nil))
	isGreen(t, "with the place in cases.yaml", ofVendor(t, members(), strings.NewReplacer("resource: member, key: g/a", "resource: member, key: g/a, at: /data", "parent: g, where", "parent: g, at: /data, where").Replace(good), memberHandlers(as), nil))

	forgets := func(o kit.Object) kit.Object {
		return kit.Object{"id": o["id"], "attributes": map[string]any{"status": o["attributes"].(map[string]any)["status"]}}
	}
	for name, tc := range map[string]struct {
		from, to string
		change   func(kit.Object) kit.Object
		id, want string
	}{
		"a field that is forgotten": {"", "", forgets, "getMember/valid/bearer", "what is stored is not what is read back: /attributes/mfa"},
		"a field that nobody has":   {"attributes.status: active", "attributes.stat: active", as, "listMembers/valid/bearer", "no member that the emulator holds has the field attributes.stat"},
		"a value that nobody has":   {"attributes.status: active", "attributes.status: none", as, "listMembers/valid/bearer", "the emulator holds no such member"},
		"another value beside it":   {"meta.page.total: 1", "meta.page.total: 2", as, "listMembers/valid/bearer", "/meta.page.total is not as expect has it"},
		"a place that is not there": {"key: g/a", "key: g/a, at: /user", as, "getMember/valid/bearer", "the answer has no object at /user"},
		"a place without a list":    {"parent: g, where", "parent: g, at: /meta, where", as, "listMembers/valid/bearer", "the answer has no list at /meta"},
	} {
		if !strings.Contains(good, tc.from) {
			t.Fatalf("%s: %q is not in the cases", name, tc.from)
		}
		if fails, _, _ := failing(t, ofVendor(t, members(), strings.Replace(good, tc.from, tc.to, 1), memberHandlers(tc.change), nil)); !strings.Contains(fails[tc.id], tc.want) {
			t.Errorf("%s: got %q, want %q", name, fails[tc.id], tc.want)
		}
	}
}

// envelope is a vendor whose list stands two levels down, beside other things. One parameter is wanted.
func envelope() madeup.Vendor {
	return madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /users:
    get:
      operationId: listUsers
      parameters: [{ name: role, in: query, schema: { type: string } }]
      responses:
        "200": { description: ok, content: { application/json: { schema: { type: object, properties: { filters: { type: object, additionalProperties: true }, data: { type: object, properties: { total_count: { type: integer }, is_last: { type: string }, items: { type: array, items: { $ref: "#/components/schemas/User" } } } } } } } } }
        "400": { description: no }
        "401": { description: no }
        "404": { description: no }
components:
  schemas: { User: { type: object, properties: { id: { type: string }, role: { type: string } } } }
`,
		Operations: []contract.ScopeOperation{{ID: "listUsers"}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: user, schema: \"#/components/schemas/User\", key: [id] }]\n",
		Baseline:   `{ user: [{ object: { id: a, role: admin } }, { object: { id: b, role: admin } }, { object: { id: c, role: member } }] }`,
	}
}

const envelopeCases = `
  listUsers:
    params: { role: admin }
    expect: { resource: user, where: { role: admin }, at: /data/items }
`

func TestAListTwoLevelsDown(t *testing.T) {
	t.Parallel()
	users := func(role func(r *kit.Request) string, total func(n int) int) func(s *kit.Server) {
		return func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				asked, filters := r.Query.Get("role"), map[string]any{}
				if asked == "" {
					return nil, kit.Status(http.StatusBadRequest, "role is needed")
				}
				if asked == "nobody" {
					return nil, kit.NotFound()
				}
				filters["role"] = asked
				items := []any{}
				for _, o := range r.Store.List("user", "") {
					if want := role(r); want == "" || o["role"] == want {
						items = append(items, o)
					}
				}
				return kit.JSON(http.StatusOK, map[string]any{"filters": filters, "data": map[string]any{"items": items, "total_count": total(len(items)), "is_last": "never"}}), nil
			})
		}
	}
	asked, same := func(r *kit.Request) string { return r.Query.Get("role") }, func(n int) int { return n }
	const other = "apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations: { listUsers: { params: { role: member }, expect: { resource: user, where: { role: member }, at: /data/items } } }\n"
	with := func(cases string, register func(*kit.Server)) conformance.Suite[caller] {
		s := ofVendor(t, envelope(), envelopeCases, register, nil)
		if cases != "" {
			s.Cases.(fstest.MapFS)["cases/other.yaml"] = &fstest.MapFile{Data: []byte(cases)}
		}
		return s
	}
	result := isGreen(t, "with another value", with(other, users(asked, same)))
	for _, c := range result.Cases {
		if c.ID == "listUsers/valid/bearer" && !strings.Contains(c.Reason, "/data.is_last: beside the list, and not compared") {
			t.Errorf("nothing tells of the field beside the list: %q", c.Reason)
		}
	}
	isGreen(t, "with a value that names nothing", ofVendor(t, envelope(), envelopeCases+"    notFound: { role: nobody }\n", users(asked, same), nil))

	fails, _, _ := failing(t, with("", users(asked, same)))
	if got := fails["listUsers/effect/role"]; !strings.Contains(got, "it has to be there and not that its value has an effect") || !strings.Contains(got, `notFound: [{"role":"no-such-role"}]`) {
		t.Errorf("an error without the parameter: got %q", got)
	}
	swallows := with("", users(asked, same))
	swallows.Bindings["listUsers"] = func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		if !in.Has("role") {
			_, _ = c.get(ctx, "/users")
			return conformance.Output{}, nil
		}
		_, err := c.get(ctx, "/users?role="+in.Query("role"))
		return conformance.Output{}, err
	}
	if fails, _, _ := failing(t, swallows); !strings.Contains(fails["listUsers/effect/role"], "the client takes the status 400 for an answer") {
		t.Errorf("a client that takes the error: got %q", fails)
	}
	everybody := func(*kit.Request) string { return "" }
	if fails, _, _ := failing(t, with(strings.Replace(other, ", where: { role: member }", "", 1), users(everybody, same))); !strings.Contains(fails["listUsers/effect/role"], "the same objects") {
		t.Errorf("everybody for any value: got %q", fails)
	}
	if fails, _, _ := failing(t, with(other, users(asked, func(n int) int { return n + 99 }))); !strings.Contains(fails["listUsers/valid/bearer"], "/data.total_count is not the number of objects") {
		t.Errorf("a wrong total: got %q", fails)
	}
}

// A name that is wrong in the client's type reads nothing, and nothing in an exchange shows it.
func TestAFieldThatTheClientReadsByAWrongName(t *testing.T) {
	t.Parallel()
	list := func(value func(data []byte) (any, error)) map[string]conformance.Call[caller] {
		return map[string]conformance.Call[caller]{"listUsers": func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
			address := "/users"
			if in.Has("role") {
				address += "?role=" + in.Query("role")
			}
			data, err := c.get(ctx, address)
			if err != nil {
				return conformance.Output{}, err
			}
			v, err := value(data)
			return conformance.Output{Value: v}, err
		}}
	}
	type answer[U any] struct {
		Data struct {
			Items []U    `json:"items"`
			Total int    `json:"total_count"`
			Last  string `json:"is_last"` // which the specification has, and the answer not
		} `json:"data"`
	}
	type wrong struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	type right struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	}
	const note = "the client's type has /data/items/kind, which the specification does not declare, and it lacks /data/items/role: when that is one field, the client reads it by a wrong name"
	for name, tc := range map[string]struct {
		value func([]byte) (any, error)
		want  string
	}{
		"a wrong name":    {func(data []byte) (any, error) { var v answer[wrong]; return &v, json.Unmarshal(data, &v) }, note},
		"the right names": {func(data []byte) (any, error) { var v answer[right]; return &v, json.Unmarshal(data, &v) }, ""},
	} {
		result := isGreen(t, name, ofVendor(t, envelope(), envelopeCases+"    notFound: { role: nobody }\n", func(s *kit.Server) {
			s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
				if r.Query.Get("role") == "nobody" {
					return nil, kit.NotFound()
				}
				items := []any{}
				for _, o := range r.Store.List("user", "") {
					if o["role"] == "admin" {
						items = append(items, o)
					}
				}
				return kit.JSON(http.StatusOK, map[string]any{"data": map[string]any{"items": items, "total_count": len(items)}}), nil
			})
		}, list(tc.value)))
		for _, c := range result.Cases {
			if c.ID == "listUsers/valid/bearer" && strings.Contains(c.Reason, "the client's type has") != (tc.want != "") || !strings.Contains(c.Reason, tc.want) && c.ID == "listUsers/valid/bearer" {
				t.Errorf("%s: got %q", name, c.Reason)
			}
		}
		if got, want := strings.Join(result.Undeclared["listUsers"], " "), map[bool]string{true: "/data/items/kind"}[tc.want != ""]; got != want {
			t.Errorf("%s: undeclared: %q", name, got)
		}
	}
}

// The suite makes a wrong credential, and the plan has not thought of the answer.
func TestAStatusThatThePlanDoesNotHave(t *testing.T) {
	t.Parallel()
	v := users()
	v.Operations[0].Errors = nil
	if fails, _, _ := failing(t, ofVendor(t, v, userCases, listUsers, nil)); !strings.Contains(fails["listUsers/error/401"], "Neither the specification nor the plan has 401 for listUsers: when the vendor answers so, add it to the errors of the operation in the plan, with errorDocs") {
		t.Errorf("got %v", fails)
	}
}

// A value that cannot be is one line, and not a failure of every case.
func TestParametersThatTheSpecificationForbids(t *testing.T) {
	t.Parallel()
	v := thing(`{}`, "")
	v.Spec = strings.Replace(v.Spec, "schema: { type: string } }]", "schema: { type: string, minLength: 32 } }]", 1)
	fails, _, _ := failing(t, ofVendor(t, v, thingCases, things, nil))
	if got := fails["getThing/params/cases"]; len(fails) != 1 || !strings.Contains(got, "nothing else was tried: id needs at least 32 characters") {
		t.Errorf("got %v", fails)
	}
}

// The answer has the object inside another, and nothing in the specification tells where.
func TestTheWayToAnObjectInside(t *testing.T) {
	t.Parallel()
	v := thing(`{}`, "")
	v.Spec = strings.Replace(v.Spec, `schema: { $ref: "#/components/schemas/Thing" }`, `schema: { type: object, properties: { success: { type: boolean }, result: { oneOf: [{ $ref: "#/components/schemas/Thing" }] } } }`, 1)
	fails, _, _ := failing(t, ofVendor(t, v, thingCases, func(s *kit.Server) {
		s.Handle("getThing", func(r *kit.Request) (*kit.Response, error) {
			o, ok := r.Store.Get("thing", r.Path["id"])
			if !ok {
				return nil, kit.NotFound()
			}
			return kit.JSON(http.StatusOK, map[string]any{"success": true, "result": o}), nil
		})
	}, nil))
	if got := fails["getThing/valid/bearer"]; !strings.Contains(got, "at: /result in expect says that this is the one") {
		t.Errorf("got %v", fails)
	}
}

// The same vendor, whose specification does not say that its addresses begin with /v2.
func TestAVendorWhoseSpecificationLacksTheBasePath(t *testing.T) {
	t.Parallel()
	v := users()
	v.Spec = strings.Replace(v.Spec, `servers: [{ url: "https://api.vendor.invalid/v2" }]`, "", 1)
	v.Config = strings.Replace(v.Config, "prefix: /v2", "prefix: /, basePath: /v2", 1)
	isGreen(t, "without a library", ofVendor(t, v, userCases, listUsers, nil))
	address := ""
	own := map[string]conformance.Call[caller]{"listUsers": func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		q := "?"
		for _, name := range []string{"names", "limit"} {
			if list, ok := in.Value(name).([]any); ok {
				q += fmt.Sprintf("%s=%v&", name, list[0])
			} else if in.Has(name) {
				q += name + "=" + in.Query(name) + "&"
			}
		}
		_, err := c.get(ctx, "/v2/users"+strings.TrimRight(q, "?&"))
		return conformance.Output{}, err
	}}
	isGreen(t, "with the plugin's client", ofVendor(t, v, userCases, func(s *kit.Server) {
		s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) { address = r.Address(); return usersOf(r) })
	}, own))
	if !strings.HasSuffix(address, "/v2/users") {
		t.Errorf("a handler that writes a link begins it with %s", address)
	}
}

// An operation that needs nothing can be written without params, and one that needs something cannot.
func TestCasesWithoutParams(t *testing.T) {
	t.Parallel()
	v := thing(`{}`, "")
	v.Spec = strings.Replace(v.Spec, "paths:\n", `paths:
  /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { $ref: "#/components/schemas/Thing" } } } } }, "401": { description: no } } } }
`, 1)
	v.Operations = append(v.Operations, contract.ScopeOperation{ID: "listThings"})
	register := func(s *kit.Server) {
		things(s)
		s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(200, []kit.Object{{"id": "a"}}), nil })
	}
	const list = "\n  listThings: { expect: { resource: thing } }\n"
	isGreen(t, "without params", ofVendor(t, v, thingCases+list, register, nil))

	s := ofVendor(t, v, "  getThing: { notFound: { id: none } }"+list, register, nil)
	_, _, err := conformance.Execute(t.Context(), s, t.TempDir()+"/out")
	if invalid, ok := errors.AsType[*contract.InvalidError](err); !ok || invalid.Error() != "cases.yaml: operations.getThing.params: is missing" {
		t.Errorf("one that needs them: %v", err)
	}
}

package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/shurcooL/githubv4"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// people is a vendor whose list has fewer fields than the item.
func people() madeup.Vendor {
	return madeup.Vendor{
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /people:
    get:
      operationId: listPeople
      responses:
        "200": { description: ok, content: { application/json: { schema: { type: object, properties: { users: { type: array, items: { $ref: "#/components/schemas/Brief" } } } } } } }
        "401": { description: no }
  /people/{id}:
    get:
      operationId: getPerson
      parameters: [{ name: id, in: path, required: true, schema: { type: string } }]
      responses:
        "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Person" } } } }
        "401": { description: no }
        "404": { description: no }
  /people/{id}/safety:
    get:
      operationId: getSafety
      parameters: [{ name: id, in: path, required: true, schema: { type: string } }]
      responses:
        "200": { description: ok, content: { application/json: { schema: { type: object, properties: { locked: { type: string } } } } } }
        "401": { description: no }
        "404": { description: no }
  /teams/{name}:
    get:
      operationId: getTeam
      parameters: [{ name: name, in: path, required: true, schema: { type: string } }]
      responses:
        "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Team" } } } }
        "401": { description: no }
        "404": { description: no }
components:
  schemas:
    Team: { type: object, required: [name], properties: { id: { type: string }, name: { type: string }, motto: { type: string } } }
    Brief: { type: object, required: [id], properties: { id: { type: string }, team: { type: string }, buddy: { type: string }, mfa: { type: object, properties: { method: { type: string } } },
      badges: { type: array, items: { type: object, properties: { label: { type: string } } } } } }
    Person: { type: object, required: [id], properties: { id: { type: string }, team: { type: string }, buddy: { type: string }, mfa: { type: object, properties: { method: { type: string }, enforced: { type: string } } },
      badges: { type: array, items: { type: object, properties: { label: { type: string }, year: { type: integer } } } }, role: { type: string }, mfa_enabled: { type: boolean }, home: { type: object, properties: { city: { type: string } } }, locked: { type: string } } }
`,
		Operations: []contract.ScopeOperation{{ID: "listPeople"}, {ID: "getPerson"}, {ID: "getSafety"}, {ID: "getTeam"}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: person, schema: \"#/components/schemas/Person\", key: [id] }, { name: team, schema: \"#/components/schemas/Team\", key: [name] }]\n",
		Baseline: `{ person: [{ object: { id: a, team: red, buddy: b, mfa: { method: totp, enforced: always }, badges: [{ label: swim, year: 2001 }, { label: run, year: 2002 }], role: admin, mfa_enabled: true, home: { city: Ghent }, locked: "no" } },
  { object: { id: b, team: red, buddy: a, mfa: { method: totp, enforced: never }, badges: [{ label: swim, year: 2003 }], role: guest, mfa_enabled: false, home: { city: Bruges }, locked: "yes" } }],
  team: [{ object: { id: a, name: red, motto: go on } }] }`,
	}
}

const peopleCases = `
  listPeople:
    expect: { resource: person }
  getPerson:
    params: { id: a }
    expect: { resource: person, key: a }
    notFound: { id: none }
  getSafety:
    params: { id: a }
    notFound: { id: none }
    expect: { resource: person, key: a }
  getTeam:
    params: { name: red }
    notFound: { name: none }
    expect: { resource: team, key: red }
`

func answerPeople(s *kit.Server) {
	only := func(o kit.Object, names ...string) kit.Object {
		o = maps.Clone(o)
		maps.DeleteFunc(o, func(name string, _ any) bool { return !slices.Contains(names, name) })
		return o
	}
	s.Handle("listPeople", func(r *kit.Request) (*kit.Response, error) {
		out := []kit.Object{}
		for _, o := range r.Store.List("person", "") {
			brief := only(o, "id", "team", "buddy")
			brief["mfa"] = only(o["mfa"].(map[string]any), "method")
			badges := []any{}
			for _, badge := range o["badges"].([]any) {
				badges = append(badges, only(badge.(map[string]any), "label"))
			}
			brief["badges"] = badges
			out = append(out, brief)
		}
		return kit.JSON(http.StatusOK, kit.Object{"users": out}), nil
	})
	one := func(kind, by string, names ...string) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			o, ok := r.Store.Get(kind, r.Path[by])
			if !ok {
				return nil, kit.NotFound()
			}
			return kit.JSON(http.StatusOK, only(o, names...)), nil
		}
	}
	s.Handle("getPerson", one("person", "id", "id", "team", "buddy", "mfa", "badges", "role", "mfa_enabled", "home", "locked"))
	s.Handle("getSafety", one("person", "id", "locked"))
	s.Handle("getTeam", one("team", "name", "id", "name", "motto"))
}

// A list often has fewer fields than the item, so a client reads each item by itself and gives what it has of both.
func TestDetailsThatTheListDoesNotHave(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(users []map[string]any)
		detail string // what is asked of each
		want   string
		note   string
	}{
		"as they are":          {func([]map[string]any) {}, "", "", ""},
		"an answer without id": {func([]map[string]any) {}, "/safety", "", ""},
		"those of another": {func(users []map[string]any) {
			users[0]["role"], users[1]["role"] = users[1]["role"], users[0]["role"]
		}, "", "/users/role. The answer has no such field there, and no other answer of the case has it with that value for the same object", ""},
		"an object in it of another": {func(users []map[string]any) { users[0]["mfa"], users[1]["mfa"] = users[1]["mfa"], users[0]["mfa"] }, "", "/users/mfa/enforced. The answer has no such field there", ""},
		"an item in it of another item": {func(users []map[string]any) {
			badges := users[0]["badges"].([]any)
			badges[0].(map[string]any)["year"] = badges[1].(map[string]any)["year"]
		}, "", "/users/badges/year. The answer has no such field there", ""},
		"those of another, and none of its own": {func(users []map[string]any) { users[0]["locked"] = users[1]["locked"] }, "/safety of b", "/users/locked. The answer has no such field there", ""},
		"what its team has":                     {func([]map[string]any) {}, "team", "", "/users/motto: the answer has no such field. The client's value stands in an answer of getTeam, and nothing says that this one is about the same object"},
		"those of another, without id": {func(users []map[string]any) {
			users[0]["locked"], users[1]["locked"] = users[1]["locked"], users[0]["locked"]
		}, "/safety", "/users/locked. The answer has no such field there", ""},
		"a field that is nowhere": {func(users []map[string]any) { users[1]["shoe"] = "large" }, "", "/users/shoe. The answer has no such field there", ""},
		"another value":           {func(users []map[string]any) { users[0]["home"] = map[string]any{"city": "Paris"} }, "", "/users/home. The answer has no such field there", ""},
		"not that of the list":    {func(users []map[string]any) { users[0]["team"] = "blue" }, "", "/users/team", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofVendor(t, people(), peopleCases, answerPeople, map[string]conformance.Call[caller]{"listPeople": func(ctx context.Context, c caller, _ conformance.Input) (conformance.Output, error) {
				var page struct {
					Users []map[string]any `json:"users"`
				}
				body, err := c.get(ctx, "/people")
				if err != nil {
					return conformance.Output{}, err
				}
				if err := json.Unmarshal(body, &page); err != nil {
					return conformance.Output{}, err
				}
				for _, user := range page.Users {
					address := "/people/" + user["id"].(string) + tc.detail
					switch {
					case tc.detail == "team":
						address = "/teams/" + user["team"].(string)
					case strings.HasSuffix(tc.detail, " of b"):
						if user["id"] == "a" {
							continue
						}
						address = strings.TrimSuffix(address, " of b")
					}
					body, err := c.get(ctx, address)
					var more map[string]any
					if err == nil {
						err = json.Unmarshal(body, &more)
					}
					if tc.detail == "team" {
						user["motto"] = more["motto"]
					} else {
						maps.Copy(user, more)
					}
					if err != nil {
						return conformance.Output{}, err
					}
				}
				tc.change(page.Users)
				return conformance.Out(page, ""), nil
			}})
			fails, reasons, result := failing(t, s)
			got := fails["listPeople/valid/bearer"]
			for _, c := range result.Cases {
				if c.ID == "listPeople/valid/bearer" && strings.Join(c.Wary, " ") != tc.note {
					t.Errorf("the note is %q", c.Wary)
				}
			}
			if tc.want == "" && len(fails)+len(reasons) > 0 || tc.want != "" && !strings.Contains(got, "the client reads something else than the answer has: "+tc.want) {
				t.Errorf("got %q, %q", fails, reasons)
			}
			if name == "not that of the list" && strings.Contains(got, "no such field") {
				t.Errorf("the list has it: %q", got)
			}
		})
	}
}

// The same over GraphQL, where the types of a library have names of their own.
func TestDetailsThatAGraphQLListDoesNotHave(t *testing.T) {
	t.Parallel()
	type entry struct {
		ID             githubv4.ID
		AllowListValue githubv4.String
		Name           *githubv4.String
	}
	type info struct {
		HasNextPage githubv4.Boolean
		EndCursor   githubv4.String
	}
	type teams struct {
		Nodes    []struct{ Slug githubv4.String }
		PageInfo info
	}
	text := func(in conformance.Input, name string) *githubv4.String {
		if value, ok := in.Value(name).(string); ok {
			return githubv4.NewString(githubv4.String(value))
		}
		return nil
	}
	for name, wrong := range map[string]bool{"as they are": false, "with another name": true} {
		s := ofRefemu()
		s.Bindings["Query.organization"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
			const entries, ofTeams = "Organization.ipAllowListEntries.", "Organization.teams."
			var q struct {
				Organization *struct {
					Login              githubv4.String
					IPAllowListEntries struct {
						Nodes []struct {
							ID             githubv4.ID
							AllowListValue githubv4.String
						}
						PageInfo info
					} `graphql:"ipAllowListEntries(first: $entries, after: $entriesAfter)"`
					Teams teams `graphql:"teams(first: $teams, after: $teamsAfter, query: $query)"`
				} `graphql:"organization(login: $login)"`
			}
			login, _ := in.Value("login").(string)
			if err := c.Graph.Query(ctx, &q, map[string]any{"login": githubv4.String(login), "entries": githubv4.Int(in.Int(entries + "first")), "entriesAfter": text(in, entries+"after"),
				"teams": githubv4.Int(in.Int(ofTeams + "first")), "teamsAfter": text(in, ofTeams+"after"), "query": text(in, ofTeams+"query")}); err != nil || q.Organization == nil {
				return conformance.Output{}, err
			}
			var out struct {
				Organization struct {
					Login              githubv4.String
					IPAllowListEntries struct {
						Nodes    []entry
						PageInfo info
					}
					Teams teams
				}
			}
			out.Organization.Login, out.Organization.Teams = q.Organization.Login, q.Organization.Teams
			out.Organization.IPAllowListEntries.PageInfo = q.Organization.IPAllowListEntries.PageInfo
			for _, one := range q.Organization.IPAllowListEntries.Nodes {
				var detail struct {
					Node *struct {
						ID    githubv4.ID
						Entry struct{ Name *githubv4.String } `graphql:"... on IpAllowListEntry"`
					} `graphql:"node(id: $id)"`
				}
				if err := c.Graph.Query(ctx, &detail, map[string]any{"id": one.ID}); err != nil {
					return conformance.Output{}, err
				}
				if wrong {
					detail.Node.Entry.Name = githubv4.NewString("of nobody")
				}
				out.Organization.IPAllowListEntries.Nodes = append(out.Organization.IPAllowListEntries.Nodes, entry{one.ID, one.AllowListValue, detail.Node.Entry.Name})
			}
			next := conformance.NextPage(q.Organization.IPAllowListEntries.PageInfo)
			if next == "" {
				next = conformance.NextPage(q.Organization.Teams.PageInfo)
			}
			return conformance.Out(out, next), nil
		}
		_, fails, reasons := execute(t, s)
		if got := fails["Query.organization/valid/pat"]; !wrong && len(fails)+len(reasons) > 0 || wrong && !strings.Contains(got, "/organization/ipAllowListEntries/nodes/name. The answer has no such field there") {
			t.Errorf("%s: got %v, %q", name, fails, reasons)
		}
	}
}

// A client that gets its token when it is made has the error for a wrong secret there, where no call was made yet.
func TestAClientThatSignsInAtOnce(t *testing.T) {
	t.Parallel()
	fails := func(v madeup.Vendor, made func(*session) error, hides bool) (out, notes map[string]string) {
		plain := ofVendor(t, v, thingCases, things, nil)
		result, _, err := conformance.Execute(t.Context(), conformance.Suite[*session]{Contract: plain.Contract, Register: plain.Register, Cases: plain.Cases,
			NewClient: func(e conformance.Endpoint) (*session, error) {
				s := &session{caller: caller{e}}
				if err := made(s); err != nil {
					return nil, err
				}
				return s, nil
			},
			Bindings: map[string]conformance.Call[*session]{"getThing": func(ctx context.Context, s *session, in conformance.Input) (conformance.Output, error) {
				if s.token != "" {
					s.Auth.Token = s.token
				}
				_, err := s.get(ctx, "/things/"+in.Path("id"))
				if hides && err != nil && strings.Contains(err.Error(), "401") {
					err = nil
				}
				return conformance.Output{}, err
			}}}, t.TempDir()+"/out")
		if err != nil {
			t.Fatal(err)
		}
		out, notes = map[string]string{}, map[string]string{}
		for _, c := range result.Cases {
			if notes[c.ID] = strings.Join(c.Notes, " "); c.Result != "pass" {
				out[c.ID] = c.Reason
			}
		}
		return out, notes
	}
	for name, tc := range map[string]struct {
		made func(*session) error
		want map[string]string
	}{
		"right": {func(s *session) error { return s.signIn(url.Values{}) },
			map[string]string{"oauth2/token/renewed": "goes on with a token that has run out"}}, // which is so
		"no call": {func(*session) error { return errors.New("no") },
			map[string]string{"oauth2/token/error/401": "NewClient with oauth2-client-credentials: ", "oauth2/token/error/400": "NewClient with oauth2-client-credentials: ", "oauth2/token/valid/oauth2-client-credentials": "NewClient with"}},
	} {
		got, notes := fails(clientVendor(""), tc.made, false)
		if note := notes["oauth2/token/error/401"]; note != "" {
			t.Errorf("%s: no binding is about a token: %q", name, note)
		}
		for id, want := range tc.want {
			if !strings.Contains(got[id], want) {
				t.Errorf("%s: %s: %q", name, id, got[id])
			}
		}
		if name == "right" && len(got) != len(tc.want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	// One with a fixed token that asks who it is, with the operation itself.
	asks := func(s *session) error { _, err := s.get(context.Background(), "/things/a"); return err }
	const note = "NewClient has the error already, so the binding was not asked, and nothing shows what it makes of such an answer"
	for _, hides := range []bool{false, true} {
		if got, notes := fails(thing(`{}`, ""), asks, hides); len(got) > 0 || !strings.Contains(notes["getThing/error/401"], note) || strings.Contains(notes["getThing/error/404"], note) {
			t.Errorf("one that asks who it is: %q, with the notes %q", got, notes)
		}
	}
	if got, _ := fails(thing(`{}`, ""), func(*session) error { return nil }, true); got["getThing/error/401"] != "the client takes the status 401 for an answer" {
		t.Errorf("one that hides a 401: %q", got)
	}
}

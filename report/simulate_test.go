package report

import (
	"encoding/json"
	"fmt"
	"iter"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/graphql"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// clients is how many right clients, and how many wrong ones, of each kind there are.
const clients = 120

// TestSimulatedClients plays made-up clients with up to four lists at once: right ones, which read each list to its end, and
// wrong ones, which leave one of them after a page that has a next one. No right one fails, and no wrong one passes.
//
// What nobody can tell from the calls is not among them, and has its reason where it is left out: see gaveUp and reread.
func TestSimulatedClients(t *testing.T) {
	const link, cursor, number = contract.PaginationLink, contract.PaginationCursor, contract.PaginationPage
	for _, kind := range []struct {
		name       string
		pagination string
		names      contract.PageParams
		pages      func(l *simulated) paged
		gaveUp     bool // clients that do not repeat a refused call are left out
	}{
		{"an address", link, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.says("page", n) }, func(n int) string { return "link BASE/orgs/" + l.org + "/teams?" + l.says("page", n+1) }}
		}, false},
		{"an address with defaults", link, contract.PageParams{}, func(l *simulated) paged {
			address := func(n int) string { return "filter=all&" + l.says("page", n) + "&snapshot=s" + l.id }
			return paged{func(n int) string {
				if n == 1 {
					return l.says("page", 1)
				}
				return address(n)
			}, func(n int) string { return "link BASE/orgs/" + l.org + "/teams?" + address(n+1) }}
		}, false},
		{"an address that the client builds", link, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.says("page", n) }, func(n int) string {
				return "link BASE/orgs/" + l.org + "/teams?filter=all&" + l.says("page", n+1)
			}}
		}, false},
		{"a cursor with its filter", cursor, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.says("cursor", n, l.id) }, func(n int) string { return nextCursor(fmt.Sprint(l.id, n+1)) }}
		}, false},
		{"a cursor alone", cursor, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.alone("cursor", n, l.id) }, func(n int) string { return nextCursor(fmt.Sprint(l.id, n+1)) }}
		}, false},
		{"the same cursors with a filter", cursor, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.says("cursor", n) }, func(n int) string { return nextCursor(fmt.Sprint(n + 1)) }}
		}, false},
		// Two lists have one cursor, and the client does not say of which it is. When it gives up after a refused call and goes on
		// with the other list, the calls are those of a client that repeats the call and leaves the other list.
		{"the same cursors alone", cursor, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.alone("cursor", n, "") }, func(n int) string { return nextCursor(fmt.Sprint(n + 1)) }}
		}, true},
		{"the id of the last item", cursor, contract.PageParams{LastID: "starting_after"}, func(l *simulated) paged {
			return paged{func(n int) string { return l.alone("starting_after", n, l.id) }, func(n int) string {
				return fmt.Sprintf(`{"items": [{"id": %q}], "has_more": true}`, fmt.Sprint(l.id, n+1))
			}}
		}, false},
		{"numbers of pages", number, contract.PageParams{Page: "page"}, func(l *simulated) paged {
			return paged{func(n int) string { return l.says("page", n) }, func(int) string { return l.total("") }}
		}, false},
		{"numbers and a snapshot", number, contract.PageParams{Page: "page"}, func(l *simulated) paged {
			anew := l.IntN(2) == 0 // some vendors give another one with each page
			snapshot := func(n int) string {
				if !anew {
					n = 1
				}
				return fmt.Sprintf("snap %s/%d", l.id, n)
			}
			return paged{func(n int) string {
				if n == 1 {
					return l.says("page", 1)
				}
				return l.says("page", n) + "&snapshot=" + strings.ReplaceAll(snapshot(n-1), " ", "%20")
			}, func(n int) string { return l.total(`, "meta": {"snapshot": "` + snapshot(n) + `"}`) }}
		}, false},
		{"offsets", number, contract.PageParams{Offset: "offset"}, func(l *simulated) paged {
			return paged{func(n int) string { return l.says("offset", n-1) }, func(int) string { return l.total("") }}
		}, false},
		{"an address and a time counted anew", link, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.since() + "&" + l.says("page", n) }, func(n int) string {
				return "link BASE/orgs/" + l.org + "/teams?" + l.since() + "&" + l.says("page", n+1)
			}}
		}, false},
		{"numbers and a time counted anew", number, contract.PageParams{Page: "page"}, func(l *simulated) paged {
			return paged{func(n int) string { return l.since() + "&" + l.says("page", n) }, func(int) string { return l.total("") }}
		}, false},
		{"the same cursors and a time counted anew", cursor, contract.PageParams{}, func(l *simulated) paged {
			return paged{func(n int) string { return l.since() + "&" + l.says("cursor", n) }, func(n int) string { return nextCursor(fmt.Sprint(n + 1)) }}
		}, false},
	} {
		t.Run(kind.name, func(t *testing.T) {
			c := restCodec(t, kind.pagination, kind.names)
			simulate(t, func(s *simulation) string {
				s.givesUp = s.givesUp && !kind.gaveUp
				ends := map[string]string{link: `[{"id": 1}]`, cursor: `{"items": [{"id": 1}], "next_cursor": null, "has_more": false}`}
				all := s.lists()
				for i, l := range all {
					l.org, l.filter, l.id = "ab"[s.IntN(2):][:1], fmt.Sprintf("role=r%d", i), string(rune('p'+i))
					if i == 0 && s.IntN(2) == 0 {
						l.filter = ""
					}
					one := kind.pages(l)
					s.start(func(ask func(*played) bool) {
						for n := range l.pages {
							n++
							call := &played{path: "/orgs/" + l.org + "/teams", query: one.asks(n), answer: ends[kind.pagination]}
							if n < l.pages || kind.pagination == number {
								call.answer = one.more(n)
							}
							if !ask(call) || l.isLeft(n) {
								return
							}
						}
					})
				}
				s.run(func(call *played) {
					req := &codec.Request{Method: "GET", Base: base, Path: call.path, RawQuery: call.query, Header: http.Header{}}
					resp := &codec.Response{Status: 200, Header: http.Header{}, Body: []byte(strings.ReplaceAll(call.answer, "BASE", base))}
					if link, is := strings.CutPrefix(string(resp.Body), "link "); is {
						resp.Header.Set("Link", "<"+link+`>; rel="next"`)
						resp.Body = []byte(`[{"id": 1}]`)
					}
					m, more, next := c.Identify(req), false, []string(nil)
					if !call.refused {
						if more, _ = c.More("teams/list", req, resp); more {
							next = c.Next("teams/list", req, resp)
						}
					}
					s.followed.turn("teams/list", m.Pages[0], m.Leads, !call.refused, more, next)
				})
				return "teams/list"
			})
		})
	}
}

// paged is the query of a request for each page of a list, and the answer to each that has a next one.
type paged struct{ asks, more func(n int) string }

func nextCursor(c string) string { return fmt.Sprintf(`{"items": [{"id": 1}], "next_cursor": %q}`, c) }

// simulated is a list, and leaves the page after which a wrong client does not go on with it.
type simulated struct {
	*simulation
	org, filter, id string
	pages, leaves   int
}

// isLeft tells whether the client does not go on after a page of which it has the answer.
func (l *simulated) isLeft(n int) bool {
	if n == 0 || n != l.leaves {
		return false
	}
	l.left = true
	return true
}

func (l *simulated) says(name string, n int, before ...string) string {
	out := "per_page=1"
	if l.filter != "" {
		out = l.filter + "&" + out
	}
	if first := map[string]int{"offset": 0}[name]; n > first && (name == "offset" || n > 1) {
		out += fmt.Sprintf("&%s=%s%d", name, strings.Join(before, ""), n)
	}
	return out
}

func (l *simulated) alone(name string, n int, before string) string {
	if n == 1 {
		return l.says(name, 1)
	}
	return fmt.Sprintf("%s=%s%d", name, before, n)
}

func (l *simulated) total(more string) string {
	return fmt.Sprintf(`{"items": [{"id": 1}], "total": %d%s}`, l.pages, more)
}

// since is a time that the client counts anew for each call.
func (l *simulated) since() string {
	return fmt.Sprintf("since=2026-12-28T10:%02d:%02dZ", l.clock/60, l.clock%60)
}

// simulation is one client.
type simulation struct {
	*rand.Rand
	followed *lists
	wrong    bool // it means to leave a list
	left     bool // it did, and had not given up before
	givesUp  bool // it does not repeat a refused call, and leaves the list
	parallel bool // it reads its lists at the same time
	refuses  bool // some calls are refused
	clock    int  // seconds
	threads  []func() (*played, bool)
	log      []string
}

// played is a call with its answer.
type played struct {
	path, query, answer string
	mayNotFail, refused bool
}

func simulate(t *testing.T, play func(*simulation) string) {
	t.Helper()
	failed, left := 0, 0
	for seed := range uint64(2 * clients) {
		r := rand.New(rand.NewPCG(seed, 1))
		s := &simulation{Rand: r, followed: newLists(), wrong: seed%2 == 1, givesUp: r.IntN(3) == 0, parallel: r.IntN(3) > 0, refuses: r.IntN(2) == 0}
		op := play(s)
		if s.left {
			left++
		}
		if passes := len(s.followed.unasked(op)) == 0; passes == s.left {
			if failed++; failed < 4 {
				t.Errorf("seed %d: a client that is wrong: %v, and it passes: %v; its calls:\n%s", seed, s.left, passes, strings.Join(s.log, "\n"))
			}
		}
	}
	if left < clients/2 {
		t.Errorf("only %d clients leave a list", left)
	}
	if failed > 0 {
		t.Errorf("%d of %d clients are judged wrongly", failed, 2*clients)
	}
}

// lists makes up to four lists, and one of them has two pages or more.
func (s *simulation) lists() []*simulated {
	out := make([]*simulated, 1+s.IntN(4))
	for i := range out {
		out[i] = &simulated{simulation: s, pages: 1 + s.IntN(4)}
	}
	out[s.IntN(len(out))].pages = 2 + s.IntN(3)
	s.leave(out)
	return out
}

// leave has a wrong client leave one of the lists.
func (s *simulation) leave(all []*simulated) {
	long := slices.DeleteFunc(slices.Clone(all), func(l *simulated) bool { return l.pages < 2 })
	if s.wrong {
		one := long[s.IntN(len(long))]
		one.leaves = 1 + s.IntN(one.pages-1)
	}
}

// start begins to read something. ask tells whether an answer came in the end.
func (s *simulation) start(read func(ask func(*played) bool)) {
	next, _ := iter.Pull(func(yield func(*played) bool) {
		read(func(call *played) bool {
			for {
				call.refused = s.refuses && !call.mayNotFail && s.IntN(4) == 0
				if yield(call); !call.refused {
					return true
				}
				if s.givesUp {
					return false
				}
			}
		})
	})
	s.threads = append(s.threads, next)
}

func (s *simulation) run(send func(*played)) {
	for len(s.threads) > 0 {
		i := 0
		if s.parallel {
			i = s.IntN(len(s.threads))
		}
		call, goesOn := s.threads[i]()
		if !goesOn {
			s.threads = slices.Delete(s.threads, i, i+1)
			continue
		}
		s.clock += 1 + s.IntN(5)
		s.log = append(s.log, fmt.Sprintf("%s?%s refused: %v, %s", call.path, call.query, call.refused, call.answer))
		send(call)
	}
}

const teamsAndMembers = `type Query { org(login: String!): Org }
type Org { teams(first: Int, after: String): TC!, team(slug: String!): Team }
type Team { slug: String!, members(first: Int, after: String, role: String): MC! }
type TC { nodes: [Team!]!, pageInfo: PageInfo! }
type MC { nodes: [User!]!, pageInfo: PageInfo! }
type User { login: String! }
type PageInfo { endCursor: String, hasNextPage: Boolean! }
`

// Of GraphQL the lists are the members of each team, and the teams.
func TestSimulatedClientsOfGraphQL(t *testing.T) {
	ops := []contract.ScopeOperation{{ID: "Query.org", Spec: "graphql", Use: contract.UseRead, Pagination: contract.PaginationConnection, Fields: []string{"Org.teams", "Org.team", "Team.members"}, Errors: []int{401}}}
	d, err := specs.Derive([]byte(teamsAndMembers), ops, "")
	if err != nil {
		t.Fatal(err)
	}
	index, err := contract.ParseIndex("index.json", d.Index)
	if err != nil {
		t.Fatal(err)
	}
	c, err := graphql.New(&contract.Folder{Scope: &contract.Scope{Operations: ops}, Config: &contract.Config{},
		Specs: map[string]*contract.Spec{"graphql": {LockedSpec: contract.LockedSpec{ID: "graphql", Format: contract.FormatGraphQL}, Index: index, SubsetData: d.Subset}}}, "graphql")
	if err != nil {
		t.Fatal(err)
	}
	for name, play := range map[string]func(*organization){
		"nested, and a query for the rest of each":  (*organization).rest,
		"nested, and each read again":               (*organization).reread,
		"a query for each team":                     (*organization).each,
		"nested in a loop":                          (*organization).loop,
		"nested, and the rest of all in each query": (*organization).together,
	} {
		t.Run(name, func(t *testing.T) {
			simulate(t, func(s *simulation) string {
				inline, same, role, size := s.IntN(2) == 0, s.IntN(2) == 0, []string{"", "admin"}[s.IntN(2)], 1+s.IntN(2)
				var all []*simulated
				var orgs []*organization
				for range 1 + s.IntN(2) {
					o := &organization{simulation: s, login: fmt.Sprint("o", len(orgs)), inline: inline, same: same, role: role, size: size}
					if name == "nested in a loop" {
						o.size = 1
					}
					for range 1 + s.IntN(4) {
						o.teams = append(o.teams, &simulated{simulation: s, id: fmt.Sprint(o.login, "t", len(o.teams)), pages: 1 + s.IntN(3)})
					}
					o.outer = &simulated{simulation: s, id: o.login, pages: (len(o.teams) + o.size - 1) / o.size}
					if name != "a query for each team" {
						all = append(all, o.outer)
					}
					all, orgs = append(all, o.teams...), append(orgs, o)
				}
				orgs[0].teams[0].pages = 2 + s.IntN(2)
				s.leave(all)
				for _, o := range orgs {
					play(o)
				}
				s.run(func(call *played) {
					req := &codec.Request{Method: "POST", Path: "/graphql", Body: []byte(call.query), Header: http.Header{}}
					m := c.Identify(req)
					if m.Status != codec.Scoped {
						t.Fatalf("not in the scope: %s", call.query)
					}
					var answered []codec.ShownPage
					if !call.refused {
						shown := c.Shown(req, m, &codec.Response{Status: 200, Header: http.Header{}, Body: []byte(call.answer)})
						if answered = shown.Pages; len(answered) == 0 {
							t.Fatalf("an answer that shows nothing: %s: %s", call.query, call.answer)
						}
					}
					s.followed.shown(m.Pages, answered)
				})
				return "Query.org"
			})
		})
	}
}

// organization has teams, and these have members.
type organization struct {
	*simulation
	login, role  string
	teams        []*simulated
	outer        *simulated
	size         int  // teams on a page
	inline, same bool // the values are in the text of the query; the cursors are the same in each list
}

// asked is a query with its values.
type asked struct {
	inline    bool
	variables map[string]any
	names     []string
}

// says writes arguments. One without a value is left out of a text, and is null in a variable.
func (a *asked) says(suffix string, arguments ...any) string {
	var out []string
	for i := 0; i < len(arguments); i += 2 {
		name, value := arguments[i].(string), arguments[i+1]
		if a.inline {
			if value != "" {
				text, _ := json.Marshal(value)
				out = append(out, name+": "+string(text))
			}
			continue
		}
		if value == "" {
			value = nil
		}
		variable := name + suffix
		a.variables[variable], a.names = value, append(a.names, "$"+variable+": "+map[string]string{"first": "Int", "login": "String!", "slug": "String!"}[name])
		if strings.HasSuffix(a.names[len(a.names)-1], ": ") {
			a.names[len(a.names)-1] += "String"
		}
		out = append(out, name+": $"+variable)
	}
	return "(" + strings.Join(out, ", ") + ")"
}

func (a *asked) call(selection, data string) *played {
	head := "query "
	if len(a.names) > 0 {
		head += "(" + strings.Join(a.names, ", ") + ") "
	}
	body, _ := json.Marshal(map[string]any{"query": head + "{ " + selection + " }", "variables": a.variables})
	return &played{path: "/graphql", query: string(body), answer: `{"data": {"org": {` + data + `}}}`}
}

func (o *organization) asked() *asked { return &asked{inline: o.inline, variables: map[string]any{}} }

// cursor leads to the page n of a list.
func (o *organization) cursor(l *simulated, n int) string {
	switch {
	case n == 1:
		return ""
	case o.same:
		return fmt.Sprint(n)
	}
	return fmt.Sprint(l.id, "-", n)
}

const info = "pageInfo { hasNextPage endCursor }"

func (o *organization) info(l *simulated, n int) string {
	if n >= l.pages {
		return `"pageInfo": {"hasNextPage": false, "endCursor": "last"}`
	}
	return fmt.Sprintf(`"pageInfo": {"hasNextPage": true, "endCursor": %q}`, o.cursor(l, n+1))
}

func (o *organization) members(a *asked, suffix, after string) string {
	return "members" + a.says("Of"+suffix, "first", 1, "after", after, "role", o.role) + " { nodes { login } " + info + " }"
}

func (o *organization) hasMembers(team *simulated, n int) string {
	return `"members": {"nodes": [{"login": "x"}], ` + o.info(team, n) + `}`
}

// nested asks for a page of the teams with a page of the members of each.
func (o *organization) nested(outer, inner int, team *simulated) *played {
	a := o.asked()
	after := ""
	if team != nil {
		after = o.cursor(team, inner)
	}
	selection := "org" + a.says("", "login", o.login) + " { teams" + a.says("", "first", o.size, "after", o.cursor(o.outer, outer)) + " { nodes { slug " + o.members(a, "", after) + " } " + info + " } }"
	var nodes []string
	for _, one := range o.on(outer) {
		nodes = append(nodes, fmt.Sprintf(`{"slug": %q, %s}`, one.id, o.hasMembers(one, inner)))
	}
	return a.call(selection, `"teams": {"nodes": [`+strings.Join(nodes, ", ")+`], `+o.info(o.outer, outer)+`}`)
}

func (o *organization) on(outer int) []*simulated {
	return o.teams[(outer-1)*o.size : min(outer*o.size, len(o.teams))]
}

func (o *organization) one(team *simulated, n int) *played {
	a := o.asked()
	return a.call("org"+a.says("", "login", o.login)+" { team"+a.says("", "slug", team.id)+" { "+o.members(a, "", o.cursor(team, n))+" } }", `"team": {`+o.hasMembers(team, n)+`}`)
}

// read asks for the pages of a team from one on, unless the client leaves it before.
func (o *organization) read(team *simulated, from int) {
	if team.isLeft(from - 1) {
		return
	}
	o.start(func(ask func(*played) bool) {
		for n := from; n <= team.pages; n++ {
			call := o.one(team, n)
			// Whoever gives up before the first page of a team was read has asked for nothing that is after one.
			if call.mayNotFail = n == 1 && o.givesUp; !ask(call) || team.isLeft(n) {
				return
			}
		}
	})
}

func (o *organization) outerPages(then func(team *simulated)) {
	o.start(func(ask func(*played) bool) {
		for n := 1; n <= o.outer.pages; n++ {
			if !ask(o.nested(n, 1, nil)) {
				return
			}
			for _, team := range o.on(n) {
				then(team)
			}
			if o.outer.isLeft(n) {
				return
			}
		}
	})
}

func (o *organization) rest() { o.outerPages(func(team *simulated) { o.read(team, 2) }) }

// reread asks for each team from its first page on. A client that leaves a team out as a whole is not among the wrong ones: it
// goes on with no cursor of the first query, and nothing tells which team a later query is of.
func (o *organization) reread() { o.outerPages(func(team *simulated) { o.read(team, 1) }) }

func (o *organization) each() {
	for _, team := range o.teams {
		o.read(team, 1)
	}
}

// loop has one query with both cursors, and one team on a page.
func (o *organization) loop() {
	o.start(func(ask func(*played) bool) {
		for n := 1; n <= o.outer.pages; n++ {
			team := o.teams[n-1]
			for i := 1; i <= team.pages; i++ {
				if !ask(o.nested(n, i, team)) {
					if i == 1 {
						return
					}
					break
				}
				if team.isLeft(i) {
					break
				}
			}
			if o.outer.isLeft(n) {
				return
			}
		}
	})
}

// together asks for the next page of each team that has one in one query.
func (o *organization) together() {
	o.start(func(ask func(*played) bool) {
		var open []*simulated
		for n := 1; n <= o.outer.pages; n++ {
			if !ask(o.nested(n, 1, nil)) {
				break
			}
			open = append(open, o.on(n)...)
			if o.outer.isLeft(n) {
				break
			}
		}
		for n := 2; ; n++ {
			open = slices.DeleteFunc(open, func(team *simulated) bool { return team.pages < n || team.isLeft(n-1) })
			if len(open) == 0 {
				return
			}
			a := o.asked()
			var selections, data []string
			org := "org" + a.says("", "login", o.login)
			for i, team := range open {
				suffix := fmt.Sprint(i)
				selections = append(selections, "t"+suffix+": team"+a.says(suffix, "slug", team.id)+" { "+o.members(a, suffix, o.cursor(team, n))+" }")
				data = append(data, `"t`+suffix+`": {`+o.hasMembers(team, n)+`}`)
			}
			if !ask(a.call(org+" { "+strings.Join(selections, " ")+" }", strings.Join(data, ", "))) {
				return
			}
		}
	})
}

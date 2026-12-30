package conformance_test

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/shurcooL/githubv4"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	suite "github.com/compliance-framework/ccf-plugin-harness/internal/refemu/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

type (
	client  = suite.Client
	binding = conformance.Call[client]
)

// ofRefemu is the suite of the reference emulator, with the cases that it has on disk.
func ofRefemu() conformance.Suite[client] {
	s := suite.Suite()
	s.Cases = os.DirFS("../internal/refemu/conformance")
	return s
}

// execute runs a suite, and gives the ids of the cases that fail with their reasons.
func execute(t *testing.T, s conformance.Suite[client]) (result *contract.ConformanceResult, fails map[string]string, reasons []string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	result, reasons, err := conformance.Execute(t.Context(), s, dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, contract.ConformanceFile))
	if err != nil {
		t.Fatal(err)
	}
	written, err := contract.ParseConformanceResult(contract.ConformanceFile, data)
	if err != nil || written.Summary != result.Summary {
		t.Errorf("the file has %+v, %v", written, err)
	}
	fails = map[string]string{}
	for _, c := range result.Cases {
		if c.Result != "pass" {
			fails[c.ID] = c.Reason
		}
	}
	if len(fails) != result.Summary.Failed || len(result.Cases) != result.Summary.Cases {
		t.Errorf("%d cases fail, and the summary is %+v", len(fails), result.Summary)
	}
	return result, fails, reasons
}

func TestTheReferenceEmulatorConforms(t *testing.T) {
	t.Parallel()
	result, fails, reasons := execute(t, ofRefemu())
	if len(fails)+len(reasons) != 0 {
		t.Errorf("got %v and %q", fails, reasons)
	}
	if want := (contract.ConformanceCoverage{Scoped: 8, Exercised: 8}); result.Coverage != want {
		t.Errorf("the coverage is %+v", result.Coverage)
	}
	var ids []string
	for _, c := range result.Cases {
		ids = append(ids, c.ID)
		if len(c.Seqs) == 0 || len(c.Seqs) != len(c.Verdicts) {
			t.Errorf("%s has the records %v with %v", c.ID, c.Seqs, c.Verdicts)
		}
	}
	for _, want := range []string{
		"orgs/get/valid/pat", "orgs/get/valid/github-app", "orgs/get/error/404", "orgs/get/error/401", "orgs/get/error/403", "orgs/get/fault/rate-limit",
		"orgs/get/fault/secondary-rate-limit", "orgs/get/fault/server-error", "orgs/list-members/optional/role", "orgs/list-members/optional/filter",
		"orgs/list-members/invalid/role", "orgs/list-members/invalid/per_page", "orgs/list-members/paginated", "orgs/list-members/error/422",
		"teams/list/invalid/per_page", "teams/list/paginated", "teams/list/effect/org", "repos/get-content/error/404#2", "repos/get-content/error/404/other-org", "repos/get-content/error/404/other-repo", "repos/get-content/valid/pat", "repos/get-content/optional/ref",
		"Query.organization/valid/pat/graphql-teams", "Query.organization/paginated/graphql-teams", "Query.organization/effect/Organization.teams.query", "Query.node/error/not-found",
		"apps/create-installation-access-token/valid/github-app", "apps/create-installation-access-token/error/404", "apps/create-installation-access-token/error/503",
	} {
		if !slices.Contains(ids, want) {
			t.Errorf("there is no case %s in %q", want, ids)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
		t.Errorf("an id is there twice: %q", ids)
	}
	if want := []contract.UncheckedParam{{Op: "repos/get-content", Param: "ref", Reason: "The emulator holds one branch"}}; !slices.Equal(result.Unchecked, want) {
		t.Errorf("unchecked: %+v", result.Unchecked)
	}
	if want := []string{"team_type"}; len(result.Unused) != 2 || !slices.Equal(result.Unused["teams/list"], want) {
		t.Errorf("unused: %v", result.Unused)
	}
	notes := map[string]string{}
	for _, c := range result.Cases {
		if c.Reason != "" {
			notes[c.ID] = c.Reason
		}
	}
	if len(notes) != result.Summary.Noted || !strings.Contains(notes["teams/list/error/404"], "the 404 was played") || !strings.Contains(notes["apps/create-installation-access-token/valid/github-app"], "were not tried") || notes["orgs/get/valid/pat"] != "" {
		t.Errorf("%d notes: %v", result.Summary.Noted, notes)
	}
	// The library does not have all that the vendor answers with. That is told, and nothing fails for it.
	if got := result.Unmapped["repos/get-content"]; !slices.Equal(got, []string{"/_links"}) {
		t.Errorf("unmapped: %v", result.Unmapped)
	}
}

func TestPlantedFaultsFailACase(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{ // a case that has to fail
		"field-missing": "orgs/get/valid/pat", "wrong-type": "orgs/get/valid/pat", "wrong-enum": "teams/list/valid/pat", "field-undeclared": "orgs/get/valid/pat",
		"status-undeclared": "orgs/get/valid/pat", "fault-header-forged": "orgs/get/valid/pat", "error-envelope": "orgs/get/error/404",
		"next-on-last-page": "teams/list/paginated", "next-other-host": "teams/list/paginated", "page-too-long": "teams/list/paginated",
		"handler-missing": "orgs/list-members/valid/pat", "filter-ignored": "orgs/list-members/effect/role", "id-as-offset": "orgs/list/paginated", "required-ignored": "teams/list/valid/pat/other-org",
		"graphql-null": "Query.organization/valid/pat", "graphql-extra-key": "Query.organization/valid/pat", "graphql-resolver-missing": "Query.organization/valid/pat",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			var err error
			if s.Register, err = handlers.With(name); err != nil {
				t.Fatal(err)
			}
			if _, fails, reasons := execute(t, s); fails[want] == "" || (len(reasons) == 0) != slices.Contains([]string{"filter-ignored", "id-as-offset", "required-ignored"}, name) { // which the proxy cannot see
				t.Errorf("%s does not fail; %v and %q", want, fails, reasons)
			}
		})
	}
	if got := len(handlers.Faults()); got != 18 {
		t.Errorf("%d faults, and 17 are tried here", got-1)
	}
}

// with changes the handler of one operation.
func with(op string, h func(kit.Handler) kit.Handler) func(*kit.Server) {
	return func(s *kit.Server) {
		for id, right := range handlers.All() {
			if id == op {
				right = h(right)
			}
			s.Handle(id, right)
		}
		handlers.RegisterFields(s, nil)
	}
}

// graphs are the documents of a client without a library.
var graphs = map[string]string{
	"Query.organization": `query($login: String!, $first: Int, $after: String, $teams: Int, $next: String, $query: String) {
		organization(login: $login) {
			login
			ipAllowListEntries(first: $first, after: $after) { nodes { id allowListValue } pageInfo { hasNextPage endCursor } }
			teams(first: $teams, after: $next, query: $query) { nodes { id slug } pageInfo { hasNextPage endCursor } }
		}
	}`,
	"Query.node": `query($id: ID!) { node(id: $id) { id ... on IpAllowListEntry { name } } }`,
}

func onBody(change func(r *kit.Request, resp *kit.Response)) func(kit.Handler) kit.Handler {
	return func(h kit.Handler) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			resp, err := h(r)
			if err == nil {
				change(r, resp)
			}
			return resp, err
		}
	}
}

// What the proxy cannot see in one exchange, because every answer is right by the specification.
func TestWhatOnlyTheDriverSees(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		op     string
		change func(kit.Handler) kit.Handler
		want   string // a case that fails
		reason string
	}{
		"a seeded field is not read back": {"teams/list", onBody(func(_ *kit.Request, resp *kit.Response) {
			for _, team := range resp.Body.([]kit.Object) {
				delete(team, "privacy")
			}
		}), "teams/list/valid/pat", "what is stored is not what is read back: /privacy"},
		"a filter that is refused": {"orgs/list-members", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) {
				if r.Query.Get("role") == "member" {
					return nil, kit.Unprocessable("role", "invalid")
				}
				return h(r)
			}
		}, "orgs/list-members/optional/role", "the value member is refused with the status 422"},
		"a filter that is ignored": {"orgs/list-members", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) { r.Query.Del("filter"); return h(r) }
		}, "orgs/list-members/effect/filter", "the answer has the same objects without filter"},
		"another value": {"orgs/get", onBody(func(_ *kit.Request, resp *kit.Response) { resp.Body.(kit.Object)["name"] = "other" }),
			"orgs/get/valid/pat", "what is stored is not what is read back: /name"},
		"an object that is not stored": {"teams/list", onBody(func(_ *kit.Request, resp *kit.Response) {
			if list := resp.Body.([]kit.Object); len(list) > 0 {
				resp.Body = append(list, list[0])
			}
		}), "teams/list/valid/pat", "the answer has 4 objects, and the emulator holds 3"},
		"a filter of its own": {"orgs/list-members", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) { r.Query.Set("role", "member"); return h(r) }
		}, "orgs/list-members/valid/pat", "the answer has 1 objects, and the emulator holds 3"},
		"the objects of every parent": {"orgs/list-members", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) {
				var all []kit.Object
				for _, m := range r.Store.List("member", "") {
					if m["role"] == "admin" {
						all = append(all, r.Store.Public("member", m))
					}
				}
				return kit.Page(r, all)
			}
		}, "orgs/list-members/valid/pat", "the answer has 4 objects, and the emulator holds 3"},
		"a required parameter that is ignored": {"teams/list", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) { r.Path["org"] = "example-org"; return h(r) }
		}, "teams/list/effect/org", "the answer has the same objects with another org"},
		"nothing is not found": {"orgs/get", func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) { r.Path["org"] = "example-org"; return h(r) }
		}, "orgs/get/error/404", "the answer has the status 200"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			s.Register = with(tc.op, tc.change)
			_, fails, _ := execute(t, s)
			if !strings.Contains(fails[tc.want], tc.reason) {
				t.Errorf("%s: got %q, want %q\n%v", tc.want, fails[tc.want], tc.reason, fails)
			}
		})
	}
}

// An operation that only seeds needs no expect, and then the case says what it did not look at.
func TestAnAnswerThatNobodyLooksAt(t *testing.T) {
	t.Parallel()
	files, ok := cut(t, 1).(fstest.MapFS)
	if !ok {
		t.Fatal("no files")
	}
	s := ofRefemu()
	s.Contract = files
	s.Register = func(k *kit.Server) {
		k.Handle("orgs/get", onBody(func(_ *kit.Request, resp *kit.Response) { resp.Body.(kit.Object)["name"] = "wrong" })(handlers.All()["orgs/get"]))
	}
	s.Cases = fstest.MapFS{"cases.yaml": {Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations: { orgs/get: { params: { org: example-org }, unchecked: { org: x } } }\n")}}
	const missing = "cases.yaml has no expect, so nothing shows that the answer is right"
	if _, fails, _ := execute(t, s); fails["orgs/get/valid/pat"] != missing {
		t.Errorf("with use: read: %v", fails)
	}
	scope := string(files["scope.json"].Data)
	files["scope.json"] = &fstest.MapFile{Data: []byte(strings.Replace(scope, `"use": "read"`, `"use": "seed"`, 1))}
	result, fails, reasons := execute(t, s)
	i := slices.IndexFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == "orgs/get/valid/pat" })
	if i < 0 || !strings.Contains(result.Cases[i].Reason, missing) || result.Summary.Noted == 0 || len(fails)+len(reasons) != 0 {
		t.Errorf("with use: seed: %+v, %v, %q", result.Cases, fails, reasons)
	}
}

// An emulator that answers nothing passes no operation that is read, although a case can say that its answer is
// empty.
func TestAnEmulatorThatAnswersNothing(t *testing.T) {
	t.Parallel()
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  teams/list: { params: { org: example-org"
	const empty, whole = head + " }, expect: { resource: team, parent: example-org, empty: true } }\n", head + " }, expect: { resource: team, parent: example-org } }\n"
	s := ofRefemu()
	s.Register = with("teams/list", func(kit.Handler) kit.Handler {
		return func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil }
	})
	s.Cases = fstest.MapFS{"cases.yaml": {Data: []byte(empty)}}
	if _, fails, _ := execute(t, s); fails["teams/list/valid/pat"] != "" || !strings.Contains(fails["teams/list/valid/objects"], "one case has to have objects") {
		t.Errorf("with an empty expect only: %v", fails)
	}
	s.Cases = fstest.MapFS{"cases.yaml": {Data: []byte(empty)}, "cases/whole.yaml": {Data: []byte(whole)}}
	if _, fails, _ := execute(t, s); fails["teams/list/valid/objects"] != "" || !strings.Contains(fails["teams/list/valid/pat/whole"], "the answer has 0 objects") {
		t.Errorf("with both: %v", fails)
	}
}

// What is wrong in the suite itself.
func TestWrongSuites(t *testing.T) {
	t.Parallel()
	cases := changedCases
	call := func(change func(binding) binding, op string) func(*conformance.Suite[client]) {
		return func(s *conformance.Suite[client]) { s.Bindings[op] = change(s.Bindings[op]) }
	}
	for name, tc := range map[string]struct {
		change func(*conformance.Suite[client])
		want   string // a case that fails
		reason string
	}{
		"a missing binding":                 {func(s *conformance.Suite[client]) { delete(s.Bindings, "teams/list") }, "teams/list/binding", "the suite has no binding for it"},
		"no cases of an operation":          {cases("  teams/list:", "  teams/other:"), "teams/list/valid", "cases.yaml does not have the operation"},
		"an object that belongs to another": {cases("where: { role: admin } }", "key: owner-1 }"), "orgs/list-members/valid/pat", "the key of a member has that of its organization before it: key: ORGANIZATION-KEY/ITS-OWN"},
		"an object that is not there":       {cases("key: example-org }", "key: other }"), "orgs/get/valid/pat", "the emulator holds no such organization"},
		"no expect":                         {cases("    expect: { resource: team, parent: example-org }\n", ""), "teams/list/valid/pat", "cases.yaml has no expect"},
		"an answer that should be empty":    {cases("expect: { resource: team, parent: example-org }\n    paginate: { pageSize: 2, repeat: 5, resource: team }\n", "expect: { resource: team, parent: example-org, empty: true }\n"), "teams/list/valid/pat", "the answer has 3 objects, and expect says that it is empty"},
		"a resource that is none":           {cases("resource: organization,", "resource: other,"), "orgs/get/valid/pat", "harness.yaml has no resource other"},
		"a parameter that nobody checks":    {cases(", ref: main }", " }", "    unchecked: { ref: The emulator holds one branch }\n", ""), "repos/get-content/effect/ref", "give it a value in the params of a case, or list it under unchecked with the reason"},
		"a value that shows nothing":        {cases("    unchecked: { ref: The emulator holds one branch }\n", ""), "repos/get-content/effect/ref", "the answer has the same objects without ref"},
		"a value that names nothing":        {cases("ref: main", "ref: none"), "repos/get-content/optional/ref", "the value none is refused with the status 404"},
		"a gap that is none":                {cases("unchecked: { ref: The", "unchecked: { reff: x, ref: The"), "repos/get-content/effect/reff", "the operation has no such parameter"},
		"a gap that another case fills":     {cases("expect: { resource: team, parent: example-org }", "expect: { resource: team, parent: example-org }\n    unchecked: { page: x }"), "teams/list/effect/page", "other cases check it"},
		"one value of a required parameter": {cases("    notFound: { org: no-such-org }\n", ""), "orgs/get/effect/org", `notFound: [{"org":"no-such-org"}], or a case in cases/ has another org, everything else as it is, and another expect, or it is listed under unchecked with the reason`},
		"two names that name nothing":       {cases("notFound: [{ path: none }", "notFound: [{ path: none, repo: none }"), "repos/get-content/effect/path", "only one path was tried"},
		"a parameter that is read by chance": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				_ = in.Query("team_type")
				return b(ctx, c, in)
			}
		}, "teams/list"), "teams/list/effect/team_type", "the binding reads it"},
		"a binding that calls nothing": {call(func(binding) binding {
			return func(context.Context, client, conformance.Input) (conformance.Output, error) {
				return conformance.Output{}, nil
			}
		}, "orgs/get"), "orgs/get/valid/pat", "the client made no call of the operation"},
		"a binding that panics": {call(func(binding) binding {
			return func(context.Context, client, conformance.Input) (conformance.Output, error) { panic("no") }
		}, "orgs/get"), "orgs/get/valid/pat", "the binding panics: no"},
		"an error with a credential in it": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, _ := b(ctx, c, in)
				return out, errors.New("refused for emu_abcdef0123456789")
			}
		}, "orgs/get"), "orgs/get/valid/pat", "the client has an error: refused for [redacted]"},
		"a binding with an error of its own, in a token exchange": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, _ := b(ctx, c, in)
				return out, errors.New("refused")
			}
		}, "orgs/get"), "apps/create-installation-access-token/valid/github-app", "the client has an error: refused"},
		"no client for one kind of auth": {func(s *conformance.Suite[client]) {
			right := s.NewClient
			s.NewClient = func(e conformance.Endpoint) (client, error) {
				if e.Auth.Kind == "github-app" {
					return client{}, errors.New("no key")
				}
				return right(e)
			}
		}, "orgs/get/valid/github-app", "NewClient with github-app: no key"},
		"a binding that hides errors": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, _ := b(ctx, c, in)
				return out, nil
			}
		}, "orgs/get"), "orgs/get/error/404", "the client takes the status 404 for an answer"},
		"a library that reads something else": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, err := b(ctx, c, in)
				if org, ok := out.Value.(*github.Organization); ok && org != nil {
					org.Name = new("other")
				}
				return out, err
			}
		}, "orgs/get"), "orgs/get/valid/pat", "the client reads something else than the answer has: /name"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			tc.change(&s)
			_, fails, _ := execute(t, s)
			if !strings.Contains(fails[tc.want], tc.reason) || fails[tc.want] == "" {
				t.Errorf("%s: got %q, want %q\n%v", tc.want, fails[tc.want], tc.reason, fails)
			}
		})
	}
}

// A binding with a client of its own does not reach the vendor.
func TestABindingThatMissesTheEndpoint(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	s.NewClient = func(e conformance.Endpoint) (client, error) {
		c := &http.Client{Transport: e.Transport} // and the vendor's own addresses
		rest, err := github.NewClient(github.WithHTTPClient(c))
		return client{Client: rest, Graph: githubv4.NewClient(c)}, err
	}
	if _, fails, reasons := execute(t, s); len(fails) == 0 || !slices.ContainsFunc(reasons, func(r string) bool { return strings.HasPrefix(r, "run.escape: api.github.com:443") }) {
		t.Errorf("got %q", reasons)
	}
}

// cut is the reference emulator with a scope of its first operations.
func cut(t *testing.T, operations int) fs.FS {
	t.Helper()
	files := fstest.MapFS{}
	err := fs.WalkDir(refemu.Contract, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(refemu.Contract, name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := contract.ParseScope("scope.json", files["scope.json"].Data)
	if err != nil {
		t.Fatal(err)
	}
	scope.Operations, scope.Auth, scope.Requests = scope.Operations[:operations], []string{"pat"}, contract.ScopeRequests{}
	if files["scope.json"].Data, err = contract.JSON(scope); err != nil {
		t.Fatal(err)
	}
	if _, there := scope.Operation("orgs/list"); !there { // or else harness.yaml has pages for it
		config := string(files["harness.yaml"].Data)
		files["harness.yaml"].Data = []byte(strings.Replace(config, "pages: { orgs/list: { lastId: since } }\n", "", 1))
	}
	return files
}

func TestAScopeThatGrows(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	s.Register = func(k *kit.Server) {
		k.Handle("orgs/get", handlers.All()["orgs/get"])
		k.Handle("orgs/list-members", handlers.All()["orgs/list-members"])
	}
	s.Contract = cut(t, 2)
	if result, fails, reasons := execute(t, s); len(fails)+len(reasons) != 0 || result.Coverage.Scoped != 2 {
		t.Errorf("two operations: %v and %q", fails, reasons)
	}
	s.Contract = cut(t, 3) // teams/list, which has no handler yet
	result, fails, reasons := execute(t, s)
	if !strings.Contains(fails["teams/list/valid/pat"], "not-implemented") || len(reasons) == 0 {
		t.Errorf("a third without a handler: %+v with %v and %q", result.Coverage, fails, reasons)
	}
	for id := range fails {
		if !strings.HasPrefix(id, "teams/list/") {
			t.Errorf("%s fails too: %s", id, fails[id])
		}
	}
}

// withCases gives the cases of the reference emulator with one more file.
func withCases(t *testing.T, more string) fs.FS {
	t.Helper()
	out := fstest.MapFS{"cases/more.yaml": {Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n" + more)}}
	have := os.DirFS("../internal/refemu/conformance")
	names, err := fs.Glob(have, "cases/*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatal(names, err)
	}
	for _, name := range append(names, "cases.yaml") {
		data, err := fs.ReadFile(have, name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: data}
	}
	return out
}

// The filter of teams that go-github does not have, for a suite without it.
const teamType = "  teams/list: { params: { org: example-org, team_type: enterprise }, expect: { resource: team, parent: example-org, empty: true } }\n"

// Without a library every parameter counts as read, so an emulator that ignores one cannot pass unseen.
func TestAnIgnoredFilterWithoutAClientLibrary(t *testing.T) {
	t.Parallel()
	ignores := with("teams/list", func(h kit.Handler) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) { r.Query.Del("team_type"); return h(r) }
	})
	for more, want := range map[string]string{"  {}\n": "teams/list/effect/team_type: the binding reads it", teamType: "teams/list/valid/pat/more: the answer has 3 objects, and expect says that it is empty"} {
		t.Run(want, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			s.Register, s.Cases = ignores, withCases(t, more)
			s.Bindings["teams/list"] = conformance.HTTP[client]
			id, reason, _ := strings.Cut(want, ": ")
			if result, fails, _ := execute(t, s); !strings.Contains(fails[id], reason) || len(result.Unused["teams/list"]) != 0 {
				t.Errorf("%q: %v, want %s", more, fails, want)
			}
		})
	}
	// A binding that does not read a parameter leaves it to the reader.
	s := ofRefemu()
	s.Register = ignores
	if result, fails, _ := execute(t, s); len(fails) != 0 || !slices.Equal(result.Unused["teams/list"], []string{"team_type"}) {
		t.Errorf("got %v and %v", fails, result.Unused)
	}
}

// An emulator that has its objects in a map gives them in another order each time. That is no effect of a filter.
func TestAnIgnoredFilterWithObjectsInAnyOrder(t *testing.T) {
	t.Parallel()
	var turns atomic.Int64
	s := ofRefemu()
	s.Register = with("orgs/list-members", func(h kit.Handler) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			r.Query.Del("role")
			resp, err := h(r)
			if err == nil && turns.Add(1)%2 == 0 {
				if list, ok := resp.Body.([]kit.Object); ok {
					slices.Reverse(list)
				}
			}
			return resp, err
		}
	})
	if _, fails, _ := execute(t, s); !strings.Contains(fails["orgs/list-members/effect/role"], "the same request gives them in another order each time") {
		t.Errorf("got %v", fails)
	}
}

// Beside another filter a parameter can change nothing. One case that shows its effect is enough.
func TestAFilterBesideAnother(t *testing.T) {
	t.Parallel()
	const more = "  orgs/list-members: { params: { org: example-org, role: admin, filter: 2fa_disabled }, expect: { resource: member, parent: example-org, empty: true } }\n"
	s := ofRefemu()
	s.Cases = withCases(t, more) // without the role nobody is found either
	if _, fails, reasons := execute(t, s); len(fails)+len(reasons) != 0 {
		t.Errorf("got %v and %q", fails, reasons)
	}
	data, err := fs.ReadFile(s.Cases, "cases.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s.Cases.(fstest.MapFS)["cases.yaml"] = &fstest.MapFile{Data: []byte(strings.Replace(string(data), "{ org: example-org, role: admin }", "{ org: example-org }", 1))}
	if _, fails, _ := execute(t, s); !strings.Contains(fails["orgs/list-members/effect/role"], "the answer has the same objects without role") {
		t.Errorf("without the case that shows it: %v", fails)
	}
}

// A text that the specification does not limit is never made up: a right emulator refuses one that names nothing.
func TestNoTextIsMadeUp(t *testing.T) {
	t.Parallel()
	for cases, want := range map[string][]string{"ref: main": {"main"}, "": nil} {
		s := ofRefemu()
		data, err := fs.ReadFile(s.Cases, "cases.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if cases == "" { // a line under unchecked is enough
			data = []byte(strings.Replace(string(data), ", ref: main", "", 1))
		}
		all := withCases(t, "  {}\n").(fstest.MapFS)
		all["cases.yaml"] = &fstest.MapFile{Data: data}
		s.Cases = all
		dir := filepath.Join(t.TempDir(), "out")
		result, reasons, err := conformance.Execute(t.Context(), s, dir)
		if err != nil || result.Summary.Failed != 0 || len(reasons) != 0 {
			t.Fatalf("%q: %+v, %q, %v", cases, result, reasons, err)
		}
		records, err := report.Records(dir)
		if err != nil {
			t.Fatal(err)
		}
		var refs []string
		for _, r := range records {
			refs = append(refs, r.Request.Values.Query["ref"]...)
		}
		slices.Sort(refs)
		if refs = slices.Compact(refs); !slices.Equal(refs, want) {
			t.Errorf("%q: the emulator saw %q, want %q", cases, refs, want)
		}
		i := slices.IndexFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == "repos/get-content/valid/pat" })
		if i < 0 || strings.Contains(result.Cases[i].Reason, "ref") || len(result.Unchecked) != 1 {
			t.Errorf("%q: %+v, unchecked %v", cases, result.Cases, result.Unchecked)
		}
	}
}

func TestWithoutAClientLibrary(t *testing.T) {
	t.Parallel()
	s := conformance.Suite[struct{}]{Contract: refemu.Contract, Register: handlers.Register, Cases: withCases(t, teamType),
		NewClient: func(conformance.Endpoint) (struct{}, error) { return struct{}{}, nil }, Bindings: map[string]conformance.Call[struct{}]{}}
	for op := range handlers.All() {
		s.Bindings[op] = conformance.HTTP[struct{}]
	}
	for op, document := range graphs {
		s.Bindings[op] = conformance.Query[struct{}](document)
	}
	dir := filepath.Join(t.TempDir(), "out")
	result, reasons, err := conformance.Execute(t.Context(), s, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range result.Cases {
		if c.Result != "pass" {
			t.Errorf("%s: %s", c.ID, c.Reason)
		}
	}
	if len(reasons) != 0 || len(result.Unmapped) != 0 || len(result.Unused) != 1 || len(result.Unused["Query.organization"]) == 0 { // a document has the arguments that it has
		t.Errorf("got %q and %v", reasons, result.Unmapped)
	}
}

func TestMoreCases(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n"
	all := withCases(t, "  {}\n").(fstest.MapFS)
	all["cases/everybody.yaml"] = &fstest.MapFile{Data: []byte(head + "  orgs/list-members:\n    params: { org: example-org }\n    expect: { resource: member, parent: example-org }\n    paginate: { pageSize: 1, repeat: 4, resource: member }\n")}
	s.Cases = all
	result, fails, reasons := execute(t, s)
	if len(fails)+len(reasons) != 0 {
		t.Errorf("got %v and %q", fails, reasons)
	}
	for _, want := range []string{"orgs/list-members/valid/pat/everybody", "orgs/list-members/paginated/everybody"} {
		if !slices.ContainsFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == want }) {
			t.Errorf("there is no %s", want)
		}
	}
	all["cases/bad.yaml"] = &fstest.MapFile{Data: []byte("x: 1")}
	if _, _, err := conformance.Execute(t.Context(), s, filepath.Join(t.TempDir(), "out")); err == nil || !strings.Contains(err.Error(), "cases/bad.yaml") {
		t.Errorf("a file that is none: %v", err)
	}
}

// Each kind of auth is tried with a credential of that kind, also without a client library.
func TestTheCredentialOfACase(t *testing.T) {
	t.Parallel()
	s := conformance.Suite[struct{}]{Contract: refemu.Contract, Register: handlers.Register, Cases: os.DirFS("../internal/refemu/conformance"),
		NewClient: func(conformance.Endpoint) (struct{}, error) { return struct{}{}, nil }, Bindings: map[string]conformance.Call[struct{}]{"orgs/get": conformance.HTTP[struct{}]}}
	dir := filepath.Join(t.TempDir(), "out")
	if _, _, err := conformance.Execute(t.Context(), s, dir); err != nil {
		t.Fatal(err)
	}
	records, err := report.Records(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range records {
		if kind, ok := strings.CutPrefix(r.Case, "orgs/get/valid/"); ok {
			if seen[kind] = true; r.Request.Auth.Kind != kind {
				t.Errorf("%s, record %d of %s: the credential is of %q", r.Case, r.Seq, r.Op, r.Request.Auth.Kind)
			}
		}
	}
	if !seen["pat"] || !seen["github-app"] {
		t.Errorf("tried %v", seen)
	}
}

// The App's exchange can be another issue's work, and then the scope has no kind of auth yet.
func TestAScopeWithoutAuth(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	files := cut(t, 1).(fstest.MapFS)
	files["scope.json"] = &fstest.MapFile{Data: []byte(strings.Replace(string(files["scope.json"].Data), `"auth": [
    "pat"
  ]`, `"auth": [], "authPending": ["github-app"]`, 1))}
	s.Contract = files
	s.Register = func(k *kit.Server) { k.Handle("orgs/get", handlers.All()["orgs/get"]) }
	result, fails, reasons := execute(t, s)
	if len(fails)+len(reasons) != 0 {
		t.Errorf("got %v and %q", fails, reasons)
	}
	i := slices.IndexFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == "orgs/get/valid/pat" })
	if i < 0 || !strings.Contains(result.Cases[i].Reason, "the emulator's own token was used") || result.Summary.Noted == 0 {
		t.Errorf("got %+v", result)
	}
}

// Every case begins with the baseline, whatever the one before did.
func TestEveryCaseBeginsAgain(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	s.Register = func(k *kit.Server) {
		for id, h := range handlers.All() {
			k.Handle(id, func(r *kit.Request) (*kit.Response, error) {
				resp, err := h(r)
				r.Store.Delete("organization", "example-org")
				return resp, err
			})
		}
	}
	if _, fails, _ := execute(t, s); fails["orgs/get/valid/github-app"] != "" || fails["teams/list/valid/pat"] != "" {
		t.Errorf("a case sees what another did: %v", fails)
	}
}

// A client that hangs fails its case, and the others run.
func TestAClientThatHangs(t *testing.T) {
	for name, hang := range map[string]func(context.Context){
		"for ever": func(context.Context) { select {} }, "until it is told": func(ctx context.Context) { <-ctx.Done() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			right, hung := s.Bindings["orgs/get"], atomic.Bool{}
			s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				if hung.CompareAndSwap(false, true) { // the first case only, which is orgs/get/valid/pat
					hang(ctx)
					return conformance.Output{}, nil
				}
				return right(ctx, c, in)
			}
			data := "apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations: { orgs/get: { params: { org: example-org } }, teams/list: { params: { org: example-org }, expect: { resource: team, parent: example-org } } }\n"
			s.Cases = fstest.MapFS{"cases.yaml": {Data: []byte(data)}}
			result, _, err := conformance.ExecuteWithin(t.Context(), s, filepath.Join(t.TempDir(), "out"), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]contract.CaseResult{}
			for _, c := range result.Cases {
				got[c.ID] = c
			}
			if got["orgs/get/valid/pat"].Reason != "it does not end in time" || got["teams/list/valid/pat"].Result != "pass" {
				t.Errorf("%s: %+v", name, got)
			}
		})
	}
}

// Run is a test itself, so it runs in another process, once for each way to fail.
func TestRun(t *testing.T) {
	t.Parallel()
	for how, want := range map[string]string{
		"right":        "",
		"a wrong case": "--- FAIL: TestTheSuiteItself/orgs/get/valid/pat",
		"an escape":    "run.escape: vendor.invalid", // every case passes, and the gate does not
	} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTheSuiteItself$", "-test.v")
			cmd.Env = append(os.Environ(), "SUITE_CHILD="+how, "NO_PROXY=vendor.invalid")
			out, err := cmd.CombinedOutput()
			if (err != nil) != (want != "") || !strings.Contains(string(out), want) {
				t.Errorf("%s: %v, want %q in\n%s", how, err, want, out)
			}
		})
	}
}

// Whoever starts a suite at debug hears of it, and finds it beside the reports: go test keeps back what a test says.
func TestRunAtDebug(t *testing.T) {
	t.Parallel()
	for level, want := range map[string]bool{"info": false, "debug": true} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTheSuiteItself$", "-test.v")
			cmd.Env = append(os.Environ(), "SUITE_CHILD=right", conformance.ReportDirVar+"="+dir, report.LevelVar+"="+level)
			out, err := cmd.CombinedOutput()
			if err != nil || strings.Contains(string(out), "not for sharing") != want {
				t.Errorf("%s: %v with\n%s", level, err, out)
			}
			if text, _ := os.ReadFile(filepath.Join(dir, "NOT-FOR-SHARING.txt")); strings.Contains(string(text), "bodies") != want {
				t.Errorf("%s: beside the reports stands %q", level, text)
			}
		})
	}
}

func TestTheSuiteItself(t *testing.T) {
	how := os.Getenv("SUITE_CHILD")
	s := ofRefemu()
	right := s.Bindings["orgs/get"]
	switch how {
	case "":
		t.Skip("TestRun starts it")
	case "a wrong case":
		s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
			out, _ := right(ctx, c, in)
			return out, errors.New("no")
		}
	case "an escape":
		s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
			if resp, err := http.Get("http://vendor.invalid/"); err == nil { // a client of its own, by the environment
				_ = resp.Body.Close()
			}
			return right(ctx, c, in)
		}
	}
	conformance.Run(t, s)
}

// A client that takes a failure for an answer makes evidence out of nothing.
func TestAFailureThatIsTakenForAnAnswer(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	right := s.Bindings["orgs/get"]
	s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		out, _ := right(ctx, c, in)
		return out, nil
	}
	_, fails, _ := execute(t, s)
	for _, kind := range []string{"rate-limit", "secondary-rate-limit", "server-error"} {
		if !strings.Contains(fails["orgs/get/fault/"+kind], "the client takes the status ") {
			t.Errorf("%s: %q", kind, fails["orgs/get/fault/"+kind])
		}
	}
	// One that tries again gets over it.
	s = ofRefemu()
	s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		if out, err := conformance.HTTP(ctx, c, in); err == nil {
			return out, nil
		}
		return conformance.HTTP(ctx, c, in)
	}
	if _, fails, _ = execute(t, s); fails["orgs/get/fault/server-error"] != "" {
		t.Errorf("a client that tries again fails: %v", fails)
	}
}

// What a binding reads and does not send is sent without it, so that the emulator is tried with every value.
func TestAValueThatIsNotSent(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	s.Bindings["orgs/list-members"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		_ = in.Query("filter")
		o, r, err := c.Organizations.ListMembers(ctx, in.Path("org"), &github.ListMembersOptions{Role: in.Query("role"), ListOptions: github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")}})
		return conformance.Out(o, conformance.NextPage(r)), err
	}
	dir := filepath.Join(t.TempDir(), "out")
	result, _, err := conformance.Execute(t.Context(), s, dir)
	if err != nil {
		t.Fatal(err)
	}
	records, err := report.Records(dir)
	if err != nil {
		t.Fatal(err)
	}
	sent := map[string]bool{}
	for _, r := range records {
		if r.Case == "orgs/list-members/optional/filter" {
			sent[strings.Join(r.Request.Values.Query["filter"], ",")] = true
		}
	}
	if !sent["2fa_disabled"] || !sent["all"] {
		t.Errorf("the emulator saw %v", sent)
	}
	i := slices.IndexFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == "orgs/list-members/effect/filter" })
	if i < 0 || result.Cases[i].Result == "pass" {
		t.Error("a filter that the client never sends has an effect")
	}
}

// A cursor means nothing to a client, and only the pages give one. So a right emulator passes without a value
// of it in any case, and one that ignores it does not. The default that a vendor may document is none either.
func TestAListWithACursor(t *testing.T) {
	t.Parallel()
	files := respec(t, func(list []any) []any {
		return append(slices.DeleteFunc(list, without("page")), map[string]any{"name": "after", "in": "query", "schema": map[string]any{"type": "string", "default": "start"}})
	})
	for name, tc := range map[string]struct {
		handler func(kit.Handler) kit.Handler
		more    string
		want    string // the case that fails
	}{
		"right": {func(h kit.Handler) kit.Handler { return h }, teamType, ""},
		"ignored": {func(h kit.Handler) kit.Handler {
			return func(r *kit.Request) (*kit.Response, error) { r.Query.Del("after"); return h(r) }
		}, teamType, "teams/list/paginated"},
		"listed as unchecked": {func(h kit.Handler) kit.Handler { return h }, strings.Replace(teamType, "expect:", "unchecked: { after: x }, expect:", 1), "teams/list/effect/after"},
	} {
		s := ofRefemu()
		s.Contract, s.Cases = files, withCases(t, tc.more)
		s.Bindings["teams/list"] = conformance.HTTP[client]
		right := with("teams/list", tc.handler)
		s.Register = func(k *kit.Server) { right(k) }
		_, fails, _ := execute(t, s)
		if len(fails) != min(len(tc.want), 1) || tc.want != "" && fails[tc.want] == "" {
			t.Errorf("%s: %v, want %q", name, fails, tc.want)
		}
	}
}

// The same over REST: what a client calls beside an operation has a record of its own.
func TestCallsSideBySideOverREST(t *testing.T) {
	t.Parallel()
	s := ofRefemu()
	var now conformance.Endpoint
	makes, right := s.NewClient, s.Bindings["orgs/get"]
	s.NewClient = func(e conformance.Endpoint) (client, error) { now = e; return makes(e) }
	s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		var others sync.WaitGroup
		for range 12 {
			others.Go(func() {
				r, _ := http.NewRequestWithContext(ctx, http.MethodGet, now.URL+"orgs/example-org/teams?per_page=1", nil)
				r.Header.Set("Authorization", "Bearer "+now.Auth.Token)
				if resp, err := (&http.Client{Transport: now.Transport}).Do(r); err == nil {
					_ = resp.Body.Close()
				}
			})
		}
		defer others.Wait()
		return right(ctx, c, in)
	}
	for range 3 {
		if _, fails, _ := execute(t, s); fails["orgs/get/valid/pat"]+fails["orgs/get/error/404"] != "" {
			t.Errorf("got %v", fails)
		}
	}
}

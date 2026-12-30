package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/page"
)

// changedCases replaces text of cases.yaml, each odd one by the next.
func changedCases(pairs ...string) func(*conformance.Suite[client]) {
	return func(s *conformance.Suite[client]) {
		data, err := fs.ReadFile(s.Cases, "cases.yaml")
		text := string(data)
		for i := 0; i < len(pairs); i += 2 {
			if err != nil || !strings.Contains(text, pairs[i]) {
				panic(pairs[i])
			}
			text = strings.Replace(text, pairs[i], pairs[i+1], 1)
		}
		s.Cases = fstest.MapFS{"cases.yaml": {Data: []byte(text)}}
	}
}

// changedBaseline is the reference emulator with another baseline.
func changedBaseline(t *testing.T, old, text string) fs.FS {
	t.Helper()
	files, ok := cut(t, 7).(fstest.MapFS)
	const name = "scenarios/baseline.yaml"
	if !ok || !strings.Contains(string(files[name].Data), old) {
		t.Fatalf("%s is not in the baseline", old)
	}
	files[name] = &fstest.MapFile{Data: []byte(strings.Replace(string(files[name].Data), old, text, 1))}
	return files
}

// What only somebody sees who follows the pages, because every single one is right by the specification.
func TestListsThatAreFollowed(t *testing.T) {
	t.Parallel()
	turn := 0
	for name, tc := range map[string]struct {
		op     string
		change func(kit.Handler) kit.Handler
		want   string // a case that fails
		reason string
	}{
		"no link to the next page": {"teams/list", onBody(func(_ *kit.Request, resp *kit.Response) { resp.Header.Del("Link") }),
			"teams/list/paginated", "the client follows 1 pages, and there are 3"},
		"a link that leads astray": {"teams/list", onBody(func(_ *kit.Request, resp *kit.Response) {
			resp.Header.Set("Link", strings.Replace(resp.Header.Get("Link"), "/teams?", "/teams/?", 1))
		}), "teams/list/paginated", "the link to the next page in the Link header does not lead there, when it is called as it stands: the answer has the status 422"},
		"an order that changes": {"teams/list", onBody(func(_ *kit.Request, resp *kit.Response) {
			if turn++; turn%2 == 0 {
				slices.Reverse(resp.Body.([]kit.Object))
			}
		}), "teams/list/paginated", "the order of the list changes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			s.Register = with(tc.op, tc.change)
			if _, fails, _ := execute(t, s); !strings.Contains(fails[tc.want], tc.reason) {
				t.Errorf("%s: got %q, want %q\n%v", tc.want, fails[tc.want], tc.reason, fails)
			}
		})
	}
	// An id that is taken for an offset, in the link too, so that whoever follows the links sees all.
	s := ofRefemu()
	var err error
	if s.Register, err = handlers.With("id-as-offset"); err != nil {
		t.Fatal(err)
	}
	if _, fails, reasons := execute(t, s); !strings.Contains(fails["orgs/list/paginated"], "page 2 is asked for with since=2, and the id of the last item before it is ") || len(fails) != 1 || len(reasons) != 0 {
		t.Errorf("got %v and %q", fails, reasons)
	}
}

// What is wrong in the suite itself.
func TestWrongSuitesOfLists(t *testing.T) {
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
		"a list that does not end": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, err := b(ctx, c, in)
				out.Next = "1"
				return out, err
			}
		}, "teams/list"), "teams/list/paginated", "the driver stopped after 16 pages, and the last one still leads on: they have 32 objects together, and the emulator holds 5, for which 3 pages are enough"},
		"an error on a later page": {call(func(b binding) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, err := b(ctx, c, in)
				if in.Int("page") > 1 {
					err = errors.New("lost")
				}
				return out, err
			}
		}, "teams/list"), "teams/list/paginated", "the client has an error: lost"},
		"objects of another kind": {func(s *conformance.Suite[client]) { s.Contract = changedBaseline(t, "role: admin", "role: member") }, "orgs/list-members/paginated",
			"for the resource member that expect would hold, to make more objects from. It needs one with repeat: 1 or more, {{n}} in its key (login), the parent that expect has and the values of where. No entry with repeat has these values"},
		"objects of another parent": {func(s *conformance.Suite[client]) {
			s.Contract = changedBaseline(t, "parent: example-org\n      repeat: 3\n      object:\n        slug", "parent: other-org\n      repeat: 3\n      object:\n        slug")
		}, "teams/list/paginated", "It needs one with repeat: 1 or more, {{n}} in its key (slug) and the parent that expect has. The entry with repeat has another parent"},
		"no pages": {cases("    paginate: { pageSize: 2, repeat: 5, resource: team }\n", ""), "teams/list/paginated", "cases.yaml has no paginate"},
		"a resource without a repeat": {cases("paginate: { pageSize: 2, repeat: 5, resource: team }", "paginate: { pageSize: 2, repeat: 5, resource: content }"),
			"teams/list/paginated", "the baseline has no entry with repeat for the resource content that expect would hold, to make more objects from. It needs one with repeat: 1 or more, {{n}} in its key (repository, path) and the parent that expect has"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofRefemu()
			tc.change(&s)
			if _, fails, _ := execute(t, s); !strings.Contains(fails[tc.want], tc.reason) {
				t.Errorf("%s: got %q, want %q\n%v", tc.want, fails[tc.want], tc.reason, fails)
			}
		})
	}
}

// respec is the reference emulator with other parameters of teams/list. change gets those of the specification.
func respec(t *testing.T, change func([]any) []any) fstest.MapFS {
	t.Helper()
	files, ok := cut(t, 7).(fstest.MapFS)
	if !ok {
		t.Fatal("no files")
	}
	old := files["spec/rest.json"].Data
	var doc map[string]any
	if err := json.Unmarshal(old, &doc); err != nil {
		t.Fatal(err)
	}
	list, _ := doc["paths"].(map[string]any)["/orgs/{org}/teams"].(map[string]any)["get"].(map[string]any)
	list["parameters"] = change(list["parameters"].([]any))
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	files["spec/rest.json"] = &fstest.MapFile{Data: data}
	files["spec.lock"] = &fstest.MapFile{Data: []byte(strings.Replace(string(files["spec.lock"].Data), contract.Sum(old), contract.Sum(data), 1))}
	return files
}

func without(name string) func(any) bool {
	return func(p any) bool { return p.(map[string]any)["$ref"] == "#/components/parameters/"+name }
}

// A vendor whose pages have one size has no parameter for it, and paginate says what the size is.
func TestPagesOfOneSize(t *testing.T) {
	t.Parallel()
	files := respec(t, func(list []any) []any { return slices.DeleteFunc(list, without("per-page")) })
	s := ofRefemu()
	s.Contract = files
	s.Bindings["teams/list"] = conformance.HTTP[client]
	s.Register = with("teams/list", func(kit.Handler) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			teams, number := r.Store.List("team", r.Path["org"]), 1
			if text := r.Query.Get("page"); text != "" {
				number, _ = strconv.Atoi(text)
			}
			if len(teams) == 0 {
				return nil, kit.NotFound()
			}
			from, to, last := page.Window(len(teams), number, 2)
			resp := kit.JSON(http.StatusOK, teams[from:to])
			if link := page.Links(r.Address(), r.Query, "page", number, last, 1); link != "" {
				resp.Header.Set("Link", link)
			}
			return resp, nil
		}
	})
	if _, fails, _ := execute(t, s); fails["teams/list/paginated"] != "" {
		t.Errorf("got %q", fails["teams/list/paginated"])
	}
}

package openapi

import (
	"maps"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// routes are written as "id METHOD /path", with a * before a parameter that can hold a slash.
func routes(t *testing.T, lines ...string) *router {
	t.Helper()
	r, err := newRouter(operations(lines...))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func operations(lines ...string) []contract.IndexOperation {
	var ops []contract.IndexOperation
	for _, line := range lines {
		f := strings.Fields(line)
		op := contract.IndexOperation{ID: f[0], Method: f[1], Path: strings.ReplaceAll(f[2], "*", "")}
		for _, s := range strings.Split(f[2], "/") {
			if name, multi := strings.CutPrefix(s, "*{"); multi {
				op.MultiSegment = append(op.MultiSegment, strings.TrimSuffix(name, "}"))
			}
		}
		ops = append(ops, op)
	}
	return ops
}

func TestFind(t *testing.T) {
	r := routes(t,
		"root GET /",
		"org GET /orgs/{org}",
		"org-delete DELETE /orgs/{org}",
		"org-self GET /orgs/self",
		"compare GET /repos/{owner}/{repo}/compare/{base}...{head}",
		"content GET /repos/{owner}/{repo}/contents/*{path}",
		"content-raw GET /repos/{owner}/{repo}/contents/*{path}/raw",
		"content-meta GET /repos/{owner}/{repo}/contents/meta",
		"version GET /files/v{version}",
		"version-long GET /files/version-{n}",
		"file GET /files/{name}",
		"file-json GET /files/{name}.json",
		"file-put PUT /files/{file}",
	)
	for call, want := range map[string]struct {
		id     string
		params map[string]string
	}{
		"GET /":                             {"root", nil},
		"GET /orgs/a":                       {"org", map[string]string{"org": "a"}},
		"GET /orgs/a/":                      {"org", map[string]string{"org": "a"}},
		"GET /orgs/self":                    {"org-self", nil},
		"DELETE /orgs/self":                 {"org-delete", map[string]string{"org": "self"}},
		"POST /orgs/a":                      {},
		"GET /orgs":                         {},
		"GET /orgs/":                        {},
		"GET /orgs//":                       {},
		"GET /orgs/a/b":                     {},
		"GET /orgs/a%2Fb":                   {"org", map[string]string{"org": "a/b"}},
		"GET /orgs/a%20b":                   {"org", map[string]string{"org": "a b"}},
		"GET /orgs/%zz":                     {},
		"GET /repos/o/r/compare/main...fix": {"compare", map[string]string{"owner": "o", "repo": "r", "base": "main", "head": "fix"}},
		"GET /repos/o/r/compare/main..fix":  {},
		"GET /repos/o/r/compare/...fix":     {},
		"GET /repos/o/r/contents/.github/CODEOWNERS": {"content", map[string]string{"owner": "o", "repo": "r", "path": ".github/CODEOWNERS"}},
		"GET /repos/o/r/contents/a%2Fb":              {"content", map[string]string{"owner": "o", "repo": "r", "path": "a/b"}},
		"GET /repos/o/r/contents/a/b/raw":            {"content-raw", map[string]string{"owner": "o", "repo": "r", "path": "a/b"}},
		"GET /repos/o/r/contents/raw":                {"content", map[string]string{"owner": "o", "repo": "r", "path": "raw"}},
		"GET /repos/o/r/contents/meta":               {"content-meta", map[string]string{"owner": "o", "repo": "r"}},
		"GET /repos/o/r/contents/meta/x":             {"content", map[string]string{"owner": "o", "repo": "r", "path": "meta/x"}},
		"GET /repos/o/r/contents":                    {},
		"GET /files/v1":                              {"version", map[string]string{"version": "1"}},
		"GET /files/version-2":                       {"version-long", map[string]string{"n": "2"}},
		"GET /files/v":                               {"file", map[string]string{"name": "v"}},
		"GET /files/a.json":                          {"file-json", map[string]string{"name": "a"}},
		"PUT /files/v1":                              {"file-put", map[string]string{"file": "v1"}},
	} {
		method, path, _ := strings.Cut(call, " ")
		id, params, ok := r.find(method, path)
		if id != want.id || ok != (want.id != "") || !maps.Equal(params, want.params) {
			t.Errorf("%s: got %q %v, want %q %v", call, id, params, want.id, want.params)
		}
	}
}

func TestRouterRefuses(t *testing.T) {
	for want, lines := range map[string][]string{
		"a and b have the same method and path": {"a GET /x/{y}", "b GET /x/{y}"},
		"is not well formed":                    {"a GET /x/{y"},
		"nothing between them":                  {"a GET /x/{y}{z}"},
	} {
		if _, err := newRouter(operations(lines...)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", lines, err, want)
		}
	}
	op := contract.IndexOperation{ID: "a", Method: "GET", Path: "/x/{y}.json", MultiSegment: []string{"y"}}
	if _, err := newRouter([]contract.IndexOperation{op}); err == nil {
		t.Error("a parameter that can hold a slash is accepted beside a text")
	}
}

// Every template of GitHub's index has to find its own operation.
func TestEveryTemplateFindsItself(t *testing.T) {
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	index := folder.Specs["rest"].Index
	r, err := newRouter(index.Operations)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range index.Operations {
		path := strings.NewReplacer("{", "a-", "}", "-z").Replace(op.Path)
		if id, _, _ := r.find(op.Method, path); id != op.ID {
			t.Errorf("%s %s finds %q, want %s", op.Method, path, id, op.ID)
		}
		for _, name := range op.MultiSegment {
			long := strings.Replace(path, "a-"+name+"-z", "a/b%20c/d", 1)
			if id, params, _ := r.find(op.Method, long); id != op.ID || params[name] != "a/b c/d" {
				t.Errorf("%s %s finds %q with %v, want %s", op.Method, long, id, params, op.ID)
			}
		}
	}
	if id, params, _ := r.find("GET", "/repos/o/r/contents/.github/CODEOWNERS"); id != "repos/get-content" || params["path"] != ".github/CODEOWNERS" {
		t.Errorf("a file in a folder finds %q with %v", id, params)
	}
}

// A slash at the end makes another path. The one that has it is found first, and where only the other one is declared
// the call is that operation, and wrong.
func TestASlashAtTheEnd(t *testing.T) {
	r := routes(t, "with GET /a/", "without GET /a", "self GET /b/self", "any GET /b/{x}/", "put PUT /a/")
	for call, want := range map[string]string{"GET /a/": "with", "GET /a": "without", "GET /b/self": "self", "GET /b/self/": "any", "GET /b/other": "any", "PUT /a": "put", "DELETE /a/": ""} {
		method, path, _ := strings.Cut(call, " ")
		if id, _, _ := r.find(method, path); id != want {
			t.Errorf("%s: got %q, want %q", call, id, want)
		}
	}
	for declared, calls := range map[string]map[string]string{
		"/{id}":        {"/a": "", "/a/": "has a slash at its end, and the declared path is /things/{id}"},
		"/{id}/":       {"/a/": "", "/a": "has no slash at its end, and the declared path is /things/{id}/"},
		"/{id}/files/": {"/a/files/?x=1": "", "/a/files": "has no slash at its end, and the declared path is /things/{id}/files/"},
	} {
		f := folder(t, "/things/{id}:", "/things"+declared+":")
		c := newCodec(t, f)
		f.Config.OptionalSlashes = []contract.OptionalSlash{{Op: "things/get"}}
		either := newCodec(t, f)
		for path, want := range calls {
			path, _, _ = strings.Cut(path, "?")
			req := request("GET /things"+path, "")
			got := ""
			for _, f := range c.CheckRequest(req, c.Identify(req)) {
				if f.At == "path" {
					got = f.Rule
				}
			}
			if got != want {
				t.Errorf("%s for %s: got %q, want %q", path, declared, got, want)
			}
			if found := either.CheckRequest(req, either.Identify(req)); len(found) > 0 {
				t.Errorf("%s for %s, where both are right: got %v", path, declared, found)
			}
		}
	}
	// Another operation is judged as before.
	f := folder(t)
	f.Config.OptionalSlashes = []contract.OptionalSlash{{Op: "things/get"}}
	c, req := newCodec(t, f), request("GET /things/", "")
	if found := text(c.CheckRequest(req, c.Identify(req))); !strings.Contains(found, "has a slash at its end, and the declared path is /things") {
		t.Errorf("the slash of an operation that is not named: %q", found)
	}
	none := &findings{}
	none.checkSlash(&operation{path: "/contents/{path}", multi: []string{"path"}}, "/contents/a/")
	none.checkSlash(&operation{path: "/"}, "")
	if len(none.list) != 0 {
		t.Errorf("got %v", none.list)
	}
}

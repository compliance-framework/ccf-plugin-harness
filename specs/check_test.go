package specs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const orgsURL = "https://example.com/orgs.yaml"

// checkable is the REST part of the test plan, on the made-up specification.
func checkable(t *testing.T) Plan {
	p := restPart(t)
	p.Vendor.Specs = slices.DeleteFunc(p.Vendor.Specs, func(s contract.ManifestSpec) bool { return s.Format == contract.FormatGraphQL })
	p.Vendor.Specs[0].URL, p.Vendor.Specs[0].SHA256 = orgsURL, contract.Sum(testdata(t, "orgs.yaml"))
	fields := &p.Subjects[0].Fields
	*fields = slices.DeleteFunc(*fields, func(f contract.InputField) bool { return contract.IsGraphQL(f.From[0]) })
	return p
}

func isMismatch(t *testing.T, name string, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		return
	}
	if _, ok := errors.AsType[*MismatchError](err); !ok || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: got %v\nwant %q", name, err, want)
	}
}

func TestCheckPlan(t *testing.T) {
	d := &Downloader{Transport: web{orgsURL: string(testdata(t, "orgs.yaml")), "https://git.example.com/g/p/-/raw/main/orgs.yaml": string(testdata(t, "orgs.yaml"))}}
	// field adds a field of the input that comes from one operation.
	field := func(path, from string) func(*Plan) {
		return func(p *Plan) {
			p.Subjects[0].Fields = append(p.Subjects[0].Fields, contract.InputField{Path: path, From: []string{from}})
		}
	}
	const configurations = "code-security/get-default-configurations"
	for name, tc := range map[string]struct {
		change func(*Plan)
		want   string
	}{
		"as it is": {func(*Plan) {}, ""},
		"an operation that does not exist": {func(p *Plan) {
			p.Emulator.Operations = append(p.Emulator.Operations, contract.ManifestOperation{ScopeOperation: contract.ScopeOperation{ID: "orgs/sso", Spec: "rest"}})
		}, "operation orgs/sso: is not in the specification rest"},
		"an error without its documentation": {func(p *Plan) { p.Emulator.Operations[0].ErrorDocs = "" },
			"operation orgs/get: the specification does not list the error 401, so errorDocs"},
		"errors that the specification lists as 4XX": {func(p *Plan) { p.Emulator.Operations[2].ErrorDocs = "" }, ""},
		"an address that moves": {func(p *Plan) {
			p.Vendor.Specs[0].URL = "https://git.example.com/g/p/-/raw/main/orgs.yaml"
		}, "vendor.specs rest: https://git.example.com/g/p/-/raw/main/orgs.yaml: main is no commit"},
		"another hash":                          {func(p *Plan) { p.Vendor.Specs[0].SHA256 = contract.Sum(nil) }, "vendor.specs rest: " + orgsURL + " has the SHA-256"},
		"a field that the answer lacks":         {field("settings.private_repos", "orgs/get"), "subject organization: settings.private_repos: the answer of orgs/get does not have it. When the vendor has it all the same, correct a copy of the specification in the repo of the plan"},
		"a field below an object of no fields":  {field("settings.plan.name", "orgs/get"), ""},
		"a field below a text":                  {field("settings.login.first", "orgs/get"), "settings.login.first: the answer of orgs/get does not have it"},
		"a list that is none":                   {field("settings.login[]", "orgs/get"), "settings.login[]: the answer of orgs/get does not have it"},
		"a field of a list in an object":        {field("teams[].name", "teams/list"), ""},
		"a field that is beside the list":       {field("teams[].total", "teams/list"), ""},
		"a field that the list's items lack":    {field("teams[].secrecy", "teams/list"), "teams[].secrecy: the answer of teams/list does not have it"},
		"a field in one branch":                 {field("c[].configuration.dependabot_alerts", configurations), ""},
		"a field in no branch":                  {field("c[].configuration.other", configurations), "c[].configuration.other: the answer of " + configurations},
		"a wrong name deeper down":              {field("orgs[].settings.logon", "orgs/get"), "orgs[].settings.logon: the answer of orgs/get does not have it"},
		"a state that the plugin makes":         {field("collection_status.anything", "teams/list"), ""},
		"a field of items that are not defined": {field("members[].anything", "orgs/list-members"), ""},
		"a field from two operations": {func(p *Plan) {
			field("settings.private_repos", "orgs/get")(p)
			p.Subjects[0].Fields[len(p.Subjects[0].Fields)-1].From = []string{"orgs/get", "teams/list"}
		}, ""},
	} {
		p := checkable(t)
		tc.change(&p)
		isMismatch(t, name, d.CheckPlan(context.Background(), p, nothing), tc.want)
	}
}

// A plugin can put an answer deeper into its input. The check says so, since a wrong name would look the same.
func TestCheckPlanOfAnswersThatThePluginNests(t *testing.T) {
	d := &Downloader{Transport: web{orgsURL: string(testdata(t, "orgs.yaml"))}}
	for path, want := range map[string]string{
		"settings.login":              "",
		"orgs[].settings.login":       "orgs[].settings.login: the answer of orgs/get has login, and not below settings. That is right when",
		"fleet.orgs[].settings.login": "fleet.orgs[].settings.login: the answer of orgs/get has login, and not below orgs[].settings. That is right when",
	} {
		p := checkable(t)
		p.Subjects[0].Fields = append(p.Subjects[0].Fields, contract.InputField{Path: path, From: []string{"orgs/get"}})
		var notes []string
		if err := d.CheckPlan(context.Background(), p, func(text string) { notes = append(notes, text) }); err != nil {
			t.Errorf("%s: %v", path, err)
		}
		if got := strings.Join(notes, "\n"); (want == "") == strings.Contains(got, path) || !strings.Contains(got, want) {
			t.Errorf("%s: the notes are %q, want %q", path, got, want)
		}
	}
}

// A specification that cannot be downloaded is no specification that lacks something.
func TestCheckPlanOfASpecificationThatIsGone(t *testing.T) {
	var gone *UnreachableError
	if err := (&Downloader{Transport: web{}}).CheckPlan(context.Background(), checkable(t), nothing); !errors.As(err, &gone) {
		t.Errorf("got %v", err)
	}
}

// What GitHub does not say of a name is not guessed.
func TestCheckPlanOfANameThatNobodyCanTell(t *testing.T) {
	const address = "https://raw.githubusercontent.com/example/api/v1/orgs.yaml"
	d := &Downloader{Transport: web{address: string(testdata(t, "orgs.yaml")), "https://api.github.com/repos/example/api/git/ref/heads/v1": "-> http://nowhere.invalid"}}
	p := checkable(t)
	p.Vendor.Specs[0].URL = address
	if err := d.CheckPlan(context.Background(), p, nothing); err == nil || !strings.Contains(err.Error(), "it cannot be told whether v1 is a branch") {
		t.Errorf("got %v", err)
	}
}

func TestCheckPlanReadsASpecificationBesideThePlan(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "plugins", "plugin-github-settings")
	if err := os.MkdirAll(filepath.Join(folder, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, folder, "docs/orgs.yaml", string(testdata(t, "orgs.yaml")))
	p := checkable(t)
	p.Vendor.Specs[0].URL = "plugins/plugin-github-settings/docs/orgs.yaml"
	isMismatch(t, "a path", (&Downloader{Root: RootOf(filepath.Join(folder, "scope.yaml"))}).CheckPlan(context.Background(), p, nothing), "")
	p.Vendor.Specs[0].URL = "plugins/plugin-github-settings/docs/../../../x.yaml"
	if err := (&Downloader{Root: root}).CheckPlan(context.Background(), p, nothing); err == nil || !strings.Contains(err.Error(), "not a path inside the folder") {
		t.Errorf("a path that leaves the checkout gives %v", err)
	}
}

func ignore(string) {}

func TestCheckProjection(t *testing.T) {
	p := checkable(t)
	tool, _, _ := emulator(t, web{orgsURL: string(testdata(t, "orgs.yaml")), "https://example.com/LICENSE": mit})
	saved := func(s *contract.Scope) *contract.Folder {
		t.Helper()
		data, err := contract.JSON(s)
		if err != nil {
			t.Fatal(err)
		}
		write(t, tool.Dir, "scope.json", string(data))
		if err := tool.Pin(context.Background(), s, &Source{Spec: "rest", URL: orgsURL, Version: p.Vendor.Specs[0].Version, Licence: "MIT", LicenceText: "https://example.com/LICENSE"}); err != nil {
			t.Fatal(err)
		}
		f, err := contract.Open(os.DirFS(tool.Dir))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	config := contents(t, tool.Dir)["harness.yaml"]
	limits := `rateLimit: {status: 403, headers: {limit: a, remaining: b, reset: c}}, requiredResponseHeaders`
	write(t, tool.Dir, "harness.yaml", strings.Replace(config, "requiredResponseHeaders", limits, 1))

	named := &[]string{"orgs/get", "teams/list"}
	first := saved(project(t, p, nil, named))
	isMismatch(t, "the first of two issues against the whole plan", CheckProjection(first, p, nil, ignore), "scope.json: orgs/list-members of the plan is missing")
	isMismatch(t, "the first issue against its operations", CheckProjection(first, p, named, ignore), "")
	isMismatch(t, "the first issue against another's", CheckProjection(first, p, &[]string{"orgs/list-members"}, ignore), "orgs/list-members of the plan is missing")

	whole := saved(project(t, p, nil, nil))
	isMismatch(t, "the whole plan", CheckProjection(whole, p, nil, ignore), "")
	other := p
	other.Commit, other.SHA256 = strings.Repeat("9", 40), contract.Sum(nil)
	isMismatch(t, "the whole plan at another commit", CheckProjection(whole, other, nil, ignore), "")

	whole.Scope.Operations[1].Errors = []int{401}
	isMismatch(t, "a list of errors that was cut", CheckProjection(whole, p, nil, ignore), "orgs/list-members is not as the plan has it: errors is 401, 403, 404, 422 in the plan and 401 in scope.json\nwrite scope.json anew: harness scope project --manifest FILE")
	isMismatch(t, "the same, and no issue names it", CheckProjection(whole, p, named, ignore), "")
	whole = saved(project(t, p, nil, nil))
	whole.Scope.Faults = []string{}
	isMismatch(t, "faults that were dropped", CheckProjection(whole, p, named, ignore), "faults is not as the plan gives it: it is ")
	whole = saved(project(t, p, nil, nil))
	slices.Reverse(whole.Scope.Operations)
	isMismatch(t, "another order", CheckProjection(whole, p, nil, ignore), "the operations are not in the plan's order")

	var notes []string
	moved := checkable(t)
	moved.Vendor.Specs[0].Version = "next"
	whole = saved(project(t, p, nil, nil))
	isMismatch(t, "a pin that the plan moved", CheckProjection(whole, moved, nil, ignore), "spec.lock: rest is not pinned as the plan has it")
	isMismatch(t, "a pin that is another issue's work", CheckProjection(whole, moved, named, func(s string) { notes = append(notes, s) }), "")
	if want := "rest is not pinned as the plan has it: the version is " + p.Vendor.Specs[0].Version + ", and the plan has next"; len(notes) != 1 || !strings.Contains(notes[0], want) {
		t.Errorf("got the notes %q, want %q", notes, want)
	}
	isMismatch(t, "the plan's own pin", CheckProjection(whole, p, named, func(s string) { t.Errorf("a note for nothing: %s", s) }), "")

	smaller := checkable(t)
	smaller.Emulator.Operations = smaller.Emulator.Operations[1:]
	isMismatch(t, "an operation that the plan dropped", CheckProjection(whole, smaller, &[]string{}, ignore), "orgs/get is not in the plan")
}

// Everything that a scope and a lock take from the plan is compared with it.
func TestCheckProjectionComparesEveryPart(t *testing.T) {
	p := checkable(t)
	for name, tc := range map[string]struct {
		change func(*contract.Folder)
		want   string
	}{
		"nothing":     {func(*contract.Folder) {}, ""},
		"auth":        {func(f *contract.Folder) { f.Written.Auth = []string{"app"} }, "scope.json: auth is not as the plan gives it"},
		"authPending": {func(f *contract.Folder) { f.Written.AuthPending = []string{"github-app"} }, "scope.json: authPending is not as the plan gives it"},
		"requests": {func(f *contract.Folder) {
			f.Written.Requests = contract.ScopeRequests{TokenExchange: map[string]string{"app": "orgs/get"}}
		}, "scope.json: requests is not as the plan gives it"},
		"faults":       {func(f *contract.Folder) { f.Written.Faults = []string{} }, "scope.json: faults is not as the plan gives it"},
		"an operation": {func(f *contract.Folder) { f.Written.Operations[0].Docs = "https://example.com" }, "scope.json: orgs/get is not as the plan has it: docs is "},
		"a stop": {func(f *contract.Folder) {
			op := &f.Written.Operations[0]
			op.StopsEarly, op.Pagination = "newest first", contract.PaginationCursor
		}, `scope.json: orgs/get is not as the plan has it: pagination is none in the plan and cursor-param in scope.json; stopsEarly is none in the plan and "newest first" in scope.json`},
		"url":     {func(f *contract.Folder) { f.Lock.Specs[0].Source.URL += "x" }, "spec.lock: rest is not pinned as the plan has it: the address is https://example.com/orgs.yamlx, and the plan has https://example.com/orgs.yaml; run harness spec pin"},
		"query":   {func(f *contract.Folder) { f.Lock.Specs[0].Source.URL += "?ref=x" }, "the address is https://example.com/orgs.yaml?..., and the plan has"},
		"sha256":  {func(f *contract.Folder) { f.Lock.Specs[0].Source.SHA256 = contract.Sum(nil) }, "spec.lock: rest is not pinned as the plan has it"},
		"version": {func(f *contract.Folder) { f.Lock.Specs[0].Version = "next" }, "the version is next, and the plan has "},
		"licence": {func(f *contract.Folder) { f.Lock.Specs[0].Licence.SPDX = "ISC" }, "the licence is ISC, and the plan has MIT"},
	} {
		spec := p.Vendor.Specs[0]
		f := &contract.Folder{Written: project(t, p, nil, nil), Lock: &contract.Lock{Specs: []contract.LockedSpec{{ID: spec.ID, Version: spec.Version,
			Source: contract.SpecSource{URL: spec.URL, SHA256: spec.SHA256}, Vendored: true, Licence: contract.Licence{SPDX: spec.Licence}}}}}
		tc.change(f)
		isMismatch(t, name, CheckProjection(f, p, nil, ignore), tc.want)
	}
}

func TestAnswersOfAnOperation(t *testing.T) {
	d, err := document([]byte(`
openapi: 3.1.0
info: { title: t, version: "1" }
paths:
  /a: { get: { operationId: two, responses: { 200: { description: ok, content: { application/vnd.x+json: { schema: { $ref: "#/components/schemas/c" } }, application/json: { schema: { $ref: "#/components/schemas/b" } } } } } } }
  /b: { get: { operationId: charset, responses: { 200: { $ref: "#/components/responses/charset" } } } }
  /c: { get: { operationId: html, responses: { 200: { description: ok, content: { text/html: { schema: { type: string } } } } } } }
  /d: { get: { operationId: loop, responses: { 200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/loop" } } } } } } }
  /e: { get: { operationId: gone, responses: { 200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/gone" } } } } } } }
components:
  responses: { charset: { description: ok, content: { application/json; charset=utf-8: { schema: { $ref: "#/components/schemas/b" } } } } }
  schemas:
    b: { type: object, properties: { b: { type: string }, part: { $ref: "#/components/schemas/c/properties/in" } } }
    c: { type: object, properties: { c: { type: string }, in: { type: object, properties: { login: { type: string } } } } }
    loop: { anyOf: [{ $ref: "#/components/schemas/loop" }, { $ref: "#/components/schemas/b" }] }
    gone: { type: object, properties: { a: { $ref: "https://evil.example.com/x.json#/a" } } }
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ op, path, want string }{
		{"two", "b", ""}, {"two", "c", ""}, {"two", "d", "the answer of two does not have it"},
		{"two", "part.login", ""}, {"two", "part.c", "does not have it"},
		{"charset", "b", ""}, {"html", "b", "html has no JSON answer"},
		{"loop", "b", ""}, {"loop", "c", "does not have it"},
		{"gone", "a.b", "leaves the document"},
	} {
		for range 20 { // the order of a map must not decide
			err := d.answers(d.operations[tc.op], "s", tc.path)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%s of %s: %v, want %q", tc.path, tc.op, err, tc.want)
				break
			}
		}
	}
}

// Many vendors wrap the answer. A plan names a field with the wrapper or without it.
func TestAnswersInAWrapper(t *testing.T) {
	const thing = `{ type: object, properties: { status: { type: string }, attributes: { type: object, properties: { disabled: { type: boolean } } } } }`
	const list = `{ type: array, items: ` + thing + ` }`
	for name, tc := range map[string]struct{ properties, first, yes, no string }{
		"an object":                       {"data: " + thing, "user", "status data.status attributes.disabled data.attributes.disabled", "disabled data.disabled attributes.status other"},
		"beside other things":             {"errors: " + list + ", success: { type: boolean }, result: " + thing, "zone", "status result.status success errors[].status", "other result.other"},
		"under the name of the thing":     {"user: " + thing + ", links: { type: object, properties: { self: { type: string } } }", "user", "status user.status links.self", "self other"},
		"alone, under any name":           {"account: " + thing, "user", "status account.status", "other"},
		"a page":                          {"total: { type: integer }, values: " + list, "project", "status values[].status total", "other values[].other values.status"},
		"a page, as a list":               {"total: { type: integer }, values: " + list, "projects[]", "status total", "other"},
		"a page under the name of many":   {"more: { type: boolean }, access_policies: " + list, "access-policy", "status access_policies[].status", "other"},
		"a list in a wrapper":             {"success: { type: boolean }, result: { type: object, properties: { zones: " + list + " } }", "zones[]", "status result.zones[].status", "other"},
		"one of two forms":                {"data: { oneOf: [" + thing + ", { type: string }] }, meta: { type: object }", "user", "status", "other"},
		"a part of the thing":             {"id: { type: string }, owner: " + thing, "repo", "id owner.status", "status"},
		"a wrapper of which nothing said": {"success: { type: boolean }, result: { type: object }", "zone", "anything result.anything", ""},
		"a map of data beside the thing":  {"kind: { type: string }, data: { type: object, additionalProperties: { type: string } }", "config", "kind data.anything", "anything"},
		"a value that can be anything":    {"key: { type: string }, value: {}", "property", "key value.anything", "anything"},
		"a wrapper that is no object":     {"id: { type: string }, value: { type: string }", "setting", "id value", "other"},
		"a wrapper that cannot be read":   {"id: { type: string }, data: { $ref: \"other.json#/a\" }", "user", "id", ""},
	} {
		d, err := document([]byte("openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\n" + `paths: { /a: { get: { operationId: get, responses: { 200: { description: ok, content: { application/json: { schema: { type: object, properties: { ` + tc.properties + ` } } } } } } } } }`))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, path := range strings.Fields(tc.yes) {
			if err := d.answers(d.operations["get"], tc.first, path); err != nil {
				t.Errorf("%s: %s.%s: %v", name, tc.first, path, err)
			}
		}
		for _, path := range strings.Fields(tc.no) {
			if err := d.answers(d.operations["get"], tc.first, path); !errors.Is(err, errNoField) {
				t.Errorf("%s: %s.%s: got %v", name, tc.first, path, err)
			}
		}
	}
}

// The plan can keep a subset out of the repo, and a licence can. Neither is overruled when the pin is the
// plan's, whichever issue is checked.
func TestCheckProjectionOfVendored(t *testing.T) {
	for name, tc := range map[string]struct {
		plan    bool
		licence string // and " of a file" for one that somebody wrote
		locked  bool
		want    string
	}{
		"as both allow":              {true, "MIT", true, ""},
		"kept out, and it may be in": {true, "MIT", false, "rest has vendored: false, and the plan with its licence gives true"},
		"the plan keeps it out":      {false, "MIT", false, ""},
		"the plan is overruled":      {false, "MIT", true, "rest has vendored: true, and the plan with its licence gives false"},
		"the licence keeps it out":   {true, "proprietary", false, ""},
		"the licence is overruled":   {true, "proprietary", true, "rest has vendored: true, and the plan with its licence gives false"},
		"the AGPL of a file":         {true, "AGPL-3.0-only of a file", true, ""},
		"the AGPL of a vendor":       {true, "AGPL-3.0-only", false, ""},
		"a vendor's AGPL is ignored": {true, "AGPL-3.0-only", true, "rest has vendored: true, and the plan with its licence gives false"},
	} {
		p := checkable(t)
		spec := &p.Vendor.Specs[0]
		spec.Vendored = tc.plan
		var isFile bool
		if spec.Licence, isFile = strings.CutSuffix(tc.licence, " of a file"); isFile {
			spec.URL = "plugins/plugin-example/contract/api.yaml"
		}
		source := contract.SpecSource{SHA256: spec.SHA256}
		source.URL, source.File = contract.SourceOf(spec.URL)
		f := &contract.Folder{Written: project(t, p, nil, nil), Lock: &contract.Lock{Specs: []contract.LockedSpec{{ID: spec.ID, Version: spec.Version, Vendored: tc.locked,
			Source: source, Licence: contract.Licence{SPDX: spec.Licence}}}}}
		for _, operations := range []*[]string{nil, {"orgs/get"}} {
			isMismatch(t, name, CheckProjection(f, p, operations, ignore), tc.want)
		}
		if tc.want == "" {
			continue
		}
		// While the pin is still another one, moving it is another issue's work, and all of it is only noted.
		f.Lock.Specs[0].Version = "older"
		var notes []string
		err := CheckProjection(f, p, &[]string{"orgs/get"}, func(s string) { notes = append(notes, s) })
		if all := strings.Join(notes, " "); err != nil || len(notes) != 1 || !strings.Contains(all, "the version is older") || !strings.Contains(all, "vendored is ") {
			t.Errorf("%s, of another pin: %v, %q", name, err, notes)
		}
		isMismatch(t, name+", of another pin, without operations", CheckProjection(f, p, nil, ignore), "vendored is ")
	}
}

func nothing(string) {}

// The suite brings a 401 about by itself, so a plan without it fails there.
func TestCheckPlanWithoutAWordOn401(t *testing.T) {
	d := &Downloader{Transport: web{orgsURL: string(testdata(t, "orgs.yaml"))}}
	for name, tc := range map[string]struct {
		errors []int
		want   string
		auth   []contract.ManifestAuth
	}{"with it": {[]int{401, 404}, "", checkable(t).Vendor.Auth}, "without it": {[]int{404}, "has the error 401 for orgs/get.", checkable(t).Vendor.Auth}, "without sign-in": {[]int{404}, "", nil}} {
		p := checkable(t)
		p.Vendor.Auth = tc.auth
		p.Emulator.Operations[0].Errors = tc.errors
		var notes []string
		if err := d.CheckPlan(context.Background(), p, func(text string) { notes = append(notes, text) }); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := strings.Join(notes, ""); strings.Contains(got, "orgs/get") != (tc.want != "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// harness.yaml describes a body that the specification leaves out, so the plan can be right about its fields.
func TestCheckPlanOfAnAnswerWithoutABody(t *testing.T) {
	whole := string(testdata(t, "orgs.yaml"))
	text := strings.Replace(whole, `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/org" } } } }, 404`, "200: { description: ok }, 404", 1)
	if text == whole {
		t.Fatal("the specification has another form")
	}
	for name, tc := range map[string]struct {
		text   string
		silent bool
	}{"with a body": {whole, false}, "without one": {text, true}} {
		p := checkable(t)
		p.Vendor.Specs[0].SHA256 = contract.Sum([]byte(tc.text))
		p.Subjects[0].Fields = append(p.Subjects[0].Fields, contract.InputField{Path: "settings.nobody_has_it", From: []string{"orgs/get"}})
		d, notes := &Downloader{Transport: web{orgsURL: tc.text}}, []string{}
		err := d.CheckPlan(context.Background(), p, func(text string) { notes = append(notes, text) })
		want := "settings.nobody_has_it"
		if tc.silent {
			want = ""
		}
		isMismatch(t, name, err, want)
		if got := strings.Contains(strings.Join(notes, "\n"), "orgs/get: the specification does not say what it answers with"); got != tc.silent {
			t.Errorf("%s: %q", name, notes)
		}
	}
}

// A server that has the file can fail once. Nothing else that is looked for is asked for twice.
func TestASpecificationIsAskedForTwice(t *testing.T) {
	for name, tc := range map[string]struct {
		answers []int
		get     func(*Downloader) ([]byte, error)
		calls   int
		ok      bool
	}{
		"one failure":    {[]int{404, 200}, func(d *Downloader) ([]byte, error) { return d.Spec(context.Background(), orgsURL) }, 2, true},
		"two failures":   {[]int{503, 503, 200}, func(d *Downloader) ([]byte, error) { return d.Spec(context.Background(), orgsURL) }, 2, false},
		"no failure":     {[]int{200}, func(d *Downloader) ([]byte, error) { return d.Spec(context.Background(), orgsURL) }, 1, true},
		"another source": {[]int{404, 200}, func(d *Downloader) ([]byte, error) { return d.Get(context.Background(), orgsURL) }, 1, false},
	} {
		calls := 0
		d := &Downloader{Pause: time.Millisecond, Transport: answering(func(r *http.Request) *http.Response {
			calls++
			return &http.Response{StatusCode: tc.answers[calls-1], Request: r, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x"))}
		})}
		if _, err := tc.get(d); (err == nil) != tc.ok || calls != tc.calls {
			t.Errorf("%s: %d calls, %v", name, calls, err)
		}
	}
}

type answering func(*http.Request) *http.Response

func (f answering) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// Of a plan that differs only in what changes neither the emulator nor a gate nothing is told, and of any other what it is.
func TestDiffer(t *testing.T) {
	p := checkable(t)
	reversed := func(list []int) []int { out := slices.Clone(list); slices.Reverse(out); return out }
	for name, tc := range map[string]struct {
		change func(*contract.Folder)
		want   string
	}{
		"nothing":    {func(*contract.Folder) {}, ""},
		"an address": {func(f *contract.Folder) { f.Written.Operations[0].Docs = "https://example.com" }, ""},
		"order": {func(f *contract.Folder) {
			slices.Reverse(f.Written.Operations)
			f.Written.Operations[0].Errors = reversed(f.Written.Operations[0].Errors)
			slices.Reverse(f.Written.Faults)
		}, ""},
		"a licence": {func(f *contract.Folder) {
			f.Lock.Specs[0].Licence.SPDX, f.Lock.Specs[0].Version, f.Lock.Specs[0].Vendored = "ISC", "next", false
		}, ""},
		"errors":      {func(f *contract.Folder) { f.Written.Operations[0].Errors = []int{503} }, "orgs/get: errors is 401, 403, 404 in the plan and 503 in the emulator"},
		"pagination":  {func(f *contract.Folder) { f.Written.Operations[0].Pagination = "page-param" }, "orgs/get: pagination is none in the plan and page-param in the emulator"},
		"use":         {func(f *contract.Folder) { f.Written.Operations[0].Use = contract.UseSeed }, "orgs/get: use is read in the plan and seed in the emulator"},
		"fields":      {func(f *contract.Folder) { f.Written.Operations[0].Fields = []string{"A.b"} }, "orgs/get: fields is none in the plan and A.b in the emulator"},
		"stops early": {func(f *contract.Folder) { f.Written.Operations[0].StopsEarly = "why" }, "orgs/get: stopsEarly is in the emulator and not in the plan"},
		"one less":    {func(f *contract.Folder) { f.Written.Operations = f.Written.Operations[1:] }, "orgs/get is in the plan and not in the emulator"},
		"one more": {func(f *contract.Folder) {
			f.Written.Operations = append(f.Written.Operations, contract.ScopeOperation{ID: "x/y"})
		}, "x/y is in the emulator and not in the plan"},
		"auth":            {func(f *contract.Folder) { f.Written.Auth = []string{"app"} }, "scope.json: auth is "},
		"authPending":     {func(f *contract.Folder) { f.Written.AuthPending = []string{"github-app"} }, "scope.json: authPending is none in the plan and github-app in the emulator"},
		"faults":          {func(f *contract.Folder) { f.Written.Faults = []string{} }, "scope.json: faults is rate-limit"},
		"the exchange":    {func(f *contract.Folder) { f.Written.Requests.TokenExchange = map[string]string{"app": "orgs/get"} }, "scope.json: requests.tokenExchange is github-app by apps/create-installation-access-token in the plan and app by orgs/get in the emulator"},
		"a specification": {func(f *contract.Folder) { f.Lock.Specs[0].Source.SHA256 = contract.Sum(nil) }, "spec.lock: the SHA-256 of rest is "},
	} {
		spec := p.Vendor.Specs[0]
		f := &contract.Folder{Written: project(t, p, nil, nil), Lock: &contract.Lock{Specs: []contract.LockedSpec{{ID: spec.ID, Version: spec.Version,
			Source: contract.SpecSource{URL: spec.URL, SHA256: spec.SHA256}, Vendored: true, Licence: contract.Licence{SPDX: spec.Licence}}}}}
		f.Written.Faults = slices.Clone(f.Written.Faults)
		tc.change(f)
		got, err := Differ(f, p)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && got != nil || tc.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tc.want)) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

package openapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func answer(status int, body string, headers ...string) *codec.Response {
	h := http.Header{"X-Total": {"3"}}
	if body != "" {
		h.Set("Content-Type", "application/json; charset=utf-8")
	}
	for _, line := range headers {
		name, value, _ := strings.Cut(line, ":")
		if value = strings.TrimSpace(value); value == "" {
			h.Del(name)
		} else {
			h.Add(name, value)
		}
	}
	return &codec.Response{Status: status, Header: h, Body: []byte(body)}
}

func responseCodec(t *testing.T) *Codec {
	f := folder(t)
	f.Scope.Faults = []string{contract.FaultRateLimit, contract.FaultServerError}
	f.Config.RateLimit = &contract.RateLimit{Status: 429, Secondary: &contract.SecondaryRateLimit{Status: 403}}
	for i := range f.Scope.Operations {
		op := &f.Scope.Operations[i]
		switch op.ID {
		case "things/list":
			op.Pagination, op.Errors = contract.PaginationLink, []int{401}
		case "things/search":
			op.Pagination = contract.PaginationPage
		}
	}
	return newCodec(t, f)
}

const (
	list   = "GET /things"
	get    = "GET /things/a"
	search = "GET /things/search"
	base   = "http://127.0.0.1:1"
	three  = `[{"name": "a"}, {"name": "b"}, {"name": "c"}]`
	failed = `{"message": "no"}`
)

func next(target string) string { return "Link: <" + target + `>; rel="next"` }

func TestCheckResponse(t *testing.T) {
	c := responseCodec(t)
	seen := map[string]bool{}
	for _, tc := range []struct {
		name string
		req  *codec.Request
		resp *codec.Response
		want string
	}{
		{"an answer", request(get, ""), answer(200, `{"name": "a", "id": 1, "kind": null, "owner": {"email": "a@example.com", "site": "https://example.com/{x}"}}`), ""},
		{"a list of anything", request(get, ""), answer(200, `{"name": "a", "things": [1, "b", {"c": [null]}]}`), ""},
		{"no list", request(get, ""), answer(200, `{"name": "a", "things": {"b": 1}}`), "res.body-invalid /things type: array"},
		{"a field that is missing", request(get, ""), answer(200, `{"id": 1}`), "res.body-invalid /name required"},
		{"a field of the wrong type", request(get, ""), answer(200, `{"name": "a", "id": "`+marker+`"}`), "res.body-invalid /id type: integer"},
		{"a value outside the enum", request(get, ""), answer(200, `{"name": "a", "kind": "`+marker+`"}`), "res.body-invalid /kind enum: one of a, b"},
		{"a value against its format", request(get, ""), answer(200, `{"name": "a", "uuid": "`+marker+`", "owner": {"email": "`+marker+`", "site": "`+marker+`"}}`),
			"res.body-invalid /uuid format: uuid; res.body-invalid /owner/email format: email; res.body-invalid /owner/site format: uri"},
		{"a body that is not JSON", request(get, ""), answer(200, `{"name": `+marker), "res.body-invalid body is not JSON"},
		{"no body", request(get, ""), answer(200, "", "Content-Type: application/json"), "res.body-invalid body is not JSON"},
		{"another media type", request(get, ""), answer(200, "<a/>", "Content-Type:", "Content-Type: text/html"), "res.content-type header/content-type is not declared"},
		{"no media type", request(get, ""), answer(200, "{}", "Content-Type:"), "res.content-type header/content-type is missing"},

		{"a field that is not declared", request(get, ""), answer(200, `{"name": "a", "colour": "`+marker+`"}`), "res.field-undeclared /colour is not declared"},
		{"a nested one", request(get, ""), answer(200, `{"name": "a", "parent": {"name": "b", "parent": {"name": "c", "x": 1}}}`), "res.field-undeclared /parent/parent/x is not declared"},
		{"one in the values of a map", request(get, ""), answer(200, `{"name": "a", "labels": {"any": {"login": "x", "y": 1}}}`), "res.field-undeclared /labels/any/y is not declared"},
		{"any field where none is declared", request(get, ""), answer(200, `{"name": "a", "free": {"x": {"y": 1}}}`), ""},
		{"any field where others are allowed", request(get, ""), answer(200, `{"name": "a", "open": {"z": 1}}`), ""},
		{"the same in every item", request(list, ""), answer(200, `[{"name": "a", "x": 1}, {"name": "b", "x": 1}]`), "res.field-undeclared /0/x is not declared"},
		{"a choice, by the branch that knows the fields", request(search, ""), answer(200, `{"items": [{"login": "a", "size": 3}, {"login": "b", "email": "b@example.com"}]}`), ""},
		{"a choice, and no branch knows the field", request(search, ""), answer(200, `{"items": [{"login": "a", "x": 3}]}`), "res.field-undeclared /items/0/x is not declared"},
		{"a choice that no branch accepts", request(search, ""), answer(200, `{"items": [{"login": 1}]}`), "res.body-invalid /items/0 anyOf"},

		{"a status that is not declared", request(get, ""), answer(409, failed), "res.status-undeclared status is not declared"},
		{"a success that is not declared", request(get, ""), answer(202, `{"name": "a"}`), "res.status-undeclared status is not declared"},
		{"one that the plan lists", request(list, ""), answer(401, failed), ""},
		{"the same with another body", request(list, ""), answer(401, `{"error": "`+marker+`"}`), "res.error-envelope /error is not declared; res.error-envelope /message is missing"},
		{"the same with no JSON", request(list, ""), answer(401, marker), "res.error-envelope body is not JSON"},
		{"a declared error", request(get, ""), answer(404, failed), ""},
		{"a declared error without the envelope's fields", request(get, ""), answer(404, `{}`), "res.error-envelope /message is missing"},
		{"a declared error with a value of the wrong type", request(get, ""), answer(404, `{"message": 1}`), "res.error-envelope /message type: string"},
		{"an error with a schema of its own", request(search, ""), answer(422, `{"title": "no"}`, "Content-Type:", "Content-Type: application/problem+json"), ""},
		{"not modified, as asked", request(list, "", `If-None-Match: "x"`), answer(304, ""), ""},
		{"not modified, not asked", request(list, ""), answer(304, ""), "res.status-undeclared status is not declared"},

		{"a rate limit that is played", request(get, ""), answer(429, failed, "X-Emulator-Fault: rate-limit"), ""},
		{"a secondary one", request(get, ""), answer(403, failed, "X-Emulator-Fault: secondary-rate-limit"), ""},
		{"a server error that is played", request(get, ""), answer(503, failed, "X-Emulator-Fault: server-error"), ""},
		{"the same with another body", request(get, ""), answer(503, `{}`, "X-Emulator-Fault: server-error"), "res.error-envelope /message is missing"},
		{"a server error without the header", request(get, ""), answer(503, failed), "res.status-undeclared status is not declared"},
		{"a listed fault with a status it cannot have", request(get, ""), answer(418, failed, "X-Emulator-Fault: server-error"), "res.status-undeclared status is not declared"},
		{"a rate limit with another status", request(get, ""), answer(403, failed, "X-Emulator-Fault: rate-limit"), "res.status-undeclared status is not declared"},
		{"a fault that no scope can list", request(get, ""), answer(409, failed, "X-Emulator-Fault: status"), "res.status-undeclared status is not declared"},

		{"a header that is missing", request(list, ""), answer(200, "[]", "X-Total:"), "res.header-missing header/X-Total is missing"},
		{"a body where none is declared", request("POST /things", ""), answer(204, "x"), "res.body-invalid body must be empty"},
		{"nothing where nothing is declared", request("POST /things", ""), answer(204, ""), ""},

		{"a page with a next one", request(list, ""), answer(200, three, next(base+"/things?page=2")), ""},
		{"a page that is too long", request(list+"?per_page=2", ""), answer(200, three), "res.pagination body has more items than the page size"},
		{"a page longer than the default", request(list, ""), answer(200, strings.Replace(three, "]", `, {"name": "d"}]`, 1)), "res.pagination body has more items than the page size"},
		{"a list in an object that is too long", request(search+"?limit=1", ""), answer(200, `{"total": 9, "items": [{}, {}]}`), "res.pagination body has more items than the page size"},
		{"the size 0, which asks for none", request(search+"?limit=0", ""), answer(200, `{"total": 9, "items": [{}, {}]}`), ""},
		{"the same with no size asked", request(search, ""), answer(200, `{"total": 9, "items": [{}, {}]}`), ""},
		{"next after a short page", request(list+"?page=2", ""), answer(200, `[{"name": "a"}]`, next(base+"/things?page=3")), "res.pagination header/link next on the last page"},
		{"next after a page that the kit split", request(list+"?page=1", ""), split(answer(200, `[{"name": "a"}]`, next(base+"/things?page=2"))), ""},
		{"next after an empty page that says so", request(list+"?page=2", ""), split(answer(200, `[]`, next(base+"/things?page=3"))), "res.pagination header/link next on the last page"},
		{"next after an empty page", request(list+"?page=2", ""), answer(200, `[]`, next(base+"/things?page=3")), "res.pagination header/link next on the last page"},
		{"next on the page that last names", request(list+"?page=2", ""), answer(200, three, next(base+"/things?page=3")+`, <`+base+`/things?page=2>; rel="last"`), "res.pagination header/link next on the last page"},
		{"next on another host", request(list, ""), answer(200, three, next("https://api.example.com/things?page=2")), "res.pagination header/link next leads to another address"},
		{"next on a host that starts the same", request(list, ""), answer(200, three, next(base+"0/things?page=2")), "res.pagination header/link next leads to another address"},
		{"next to another operation", request(list, ""), answer(200, three, next(base+"/things/a?page=2")), "res.pagination header/link next leads to another operation"},
		{"next to the same page, written otherwise", request(list+"?per_page=3&page=2", ""), answer(200, three, next(base+"/things?page=2&per_page=3")), "res.pagination header/link next leads to the same page"},
		{"next to the same page, which was not named", request(list, ""), answer(200, three, next(base+"/things?page=1")), "res.pagination header/link next leads to the same page"},
		{"next to the same page", request(list+"?page=2", ""), answer(200, three, next(base+"/things?page=2")), "res.pagination header/link next leads to the same page"},
		{"a link that is not well formed", request(list, ""), answer(200, three, "Link: "+base+"/things?page=2; rel=next"), "res.pagination header/link is not well formed"},
		{"a link without a relation", request(list, ""), answer(200, three, "Link: <"+base+"/things?page=2>"), "res.pagination header/link has a link without a rel"},
		{"two link headers", request(list, ""), answer(200, three, next(base+"/things?page=2"), "Link: <"+base+`/things>; rel="first"`), "res.pagination header/link is there more than once"},
	} {
		m := c.Identify(tc.req)
		got := c.CheckResponse(tc.req, m, tc.resp)
		if text(got) != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, text(got), tc.want)
		}
		if strings.Contains(text(got), marker) {
			t.Errorf("%s: a finding holds the value: %s", tc.name, text(got))
		}
		for _, f := range got {
			seen[f.Kind] = true
		}
	}
	for _, kind := range contract.FindingKinds() {
		if strings.HasPrefix(kind, "res.") && !seen[kind] {
			t.Errorf("no case gives %s", kind)
		}
	}
}

func TestFaultsThatTheScopeDoesNotList(t *testing.T) {
	c := newCodec(t, folder(t))
	req := request(get, "")
	for _, resp := range []*codec.Response{
		answer(503, failed, "X-Emulator-Fault: server-error"),
		answer(429, failed, "X-Emulator-Fault: rate-limit"),
		answer(403, failed, "X-Emulator-Fault: secondary-rate-limit"),
	} {
		if got := text(c.CheckResponse(req, c.Identify(req), resp)); got != "res.status-undeclared status is not declared" {
			t.Errorf("%d %s: got %q", resp.Status, resp.Header.Get(contract.FaultHeader), got)
		}
	}
}

func TestRequiredResponseHeaders(t *testing.T) {
	f := folder(t)
	f.Config.RequiredResponseHeaders = []string{"X-Request-Id"}
	c := newCodec(t, f)
	req := request(get, "")
	for _, tc := range []struct {
		resp *codec.Response
		want string
	}{
		{answer(200, `{"name": "a"}`, "X-Request-Id: 1"), ""},
		{answer(200, `{"name": "a"}`), "res.header-missing header/X-Request-Id is missing"},
		{answer(404, failed), "res.header-missing header/X-Request-Id is missing"},
	} {
		if got := text(c.CheckResponse(req, c.Identify(req), tc.resp)); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestNextPage(t *testing.T) {
	c := responseCodec(t)
	for line, want := range map[string]bool{
		list: false, list + "?page=1": false, list + "?page=2": true, list + "?after=x": true, list + "?offset=0": false,
		get + "?page=2": false, search + "?page=3": true,
	} {
		if got := c.Identify(request(line, "")).NextPage; got != want {
			t.Errorf("%s: got %v", line, got)
		}
	}
}

// What the template of an error has, an error has to have, in lists and objects too.
func TestAnErrorLacksWhatTheTemplateHas(t *testing.T) {
	template := map[string]any{"errors": []any{map[string]any{"title": "{{.Message}}"}}, "at": map[string]any{"status": "{{.Status}}"}}
	for body, want := range map[string]string{
		`{"errors": [{"title": "no"}], "at": {"status": "404"}}`: "",
		`{"errors": [{"title": "no"}, {}], "at": {"status": 1}}`: "",
		`{"errors": [], "at": {"status": 1}}`:                    "res.error-envelope body/errors has no item",
		`{"errors": "no", "at": {"status": 1}}`:                  "res.error-envelope body/errors has no item",
		`{"errors": [{}], "at": {"status": 1}}`:                  "res.error-envelope /errors/0/title is missing",
		`{"errors": [{"title": "no"}], "at": {}}`:                "res.error-envelope /at/status is missing",
		`{"errors": [{"title": "no"}], "at": 5}`:                 "res.error-envelope /at/status is missing",
		`[]`:                                                     "res.error-envelope /at is missing; res.error-envelope /errors is missing",
	} {
		value, err := codec.Decode([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		f := &findings{}
		if f.wants(template, value, ""); text(f.list) != want {
			t.Errorf("%s: got %q, want %q", body, text(f.list), want)
		}
	}
}

// Two specifications of one vendor can have errors of two forms, or one of them none.
func TestTheEnvelopeOfASpecification(t *testing.T) {
	own := contract.SpecEnvelope{Schema: "#/components/schemas/team", Template: map[string]any{"login": "{{.Message}}"}}
	req := request("GET /things", "")
	for name, tc := range map[string]struct {
		envelopes map[string]contract.SpecEnvelope
		body      string
		want      string
	}{
		"the default":             {nil, `{"message": "no"}`, ""},
		"the default, and wrong":  {nil, `{"login": "no"}`, "res.error-envelope"},
		"its own":                 {map[string]contract.SpecEnvelope{"rest": own}, `{"login": "no"}`, ""},
		"its own, and wrong":      {map[string]contract.SpecEnvelope{"rest": own}, `{"message": "no"}`, "res.error-envelope"},
		"another specification's": {map[string]contract.SpecEnvelope{"other": own}, `{"login": "no"}`, "res.error-envelope"},
		"none":                    {map[string]contract.SpecEnvelope{"rest": {None: true}}, `{"anything": 1}`, ""},
	} {
		f := folder(t)
		f.Config.ErrorEnvelopes = tc.envelopes
		f.Scope.Operations[0].Errors = []int{401}
		c := newCodec(t, f)
		got := text(c.CheckResponse(req, c.Identify(req), &codec.Response{Status: 401, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(tc.body)}))
		if (got == "") != (tc.want == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	f := folder(t)
	f.Config.ErrorEnvelopes = map[string]contract.SpecEnvelope{"rest": {Schema: "#/components/schemas/gone", Template: own.Template}}
	if _, err := New(f, "rest"); err == nil || !strings.Contains(err.Error(), "does not have the schema of the error envelope, gone") {
		t.Errorf("an envelope that is missing: %v", err)
	}
}

func split(resp *codec.Response) *codec.Response {
	resp.Header.Set(contract.SplitHeader, "true")
	return resp
}

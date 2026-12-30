package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// The forms in which twelve public APIs say that a list goes on, and that it ends. A client that reads both pages is never
// told anything, and one that stops after the first is: that it left out a page, or that the harness did not look.
func TestThePagesOfPublicAPIs(t *testing.T) {
	const (
		cursor, page, link = contract.PaginationCursor, contract.PaginationPage, contract.PaginationLink
		unasked            = "harness: note: a next page that no call asked for: listThings. "
		unlooked           = "harness: note: nobody looked for a next page: listThings. "
		address            = "https://api.vendor.invalid/things?"
	)
	for name, tc := range map[string]struct {
		pagination, param, pages string // the parameter that leads to the second page, and pages of harness.yaml
		first, last              string // the answers beside {"data": [...]}
		header, end              string // their Link
		declares                 string // properties of the answer in the specification
		stops, single            string // the notes for who stops after the first of two pages, and who has the last one alone
	}{
		"GitHub": {pagination: link, param: "page", header: `<` + address + `page=2>; rel="next", <` + address + `page=2>; rel="last"`, end: `<` + address + `page=1>; rel="prev"`, stops: unasked},
		"Stripe": {pagination: cursor, param: "starting_after", pages: "lastId: starting_after", first: `"object": "list", "has_more": true`, last: `"object": "list", "has_more": false`, stops: unasked},
		"Slack": {pagination: cursor, param: "cursor", first: `"ok": true, "response_metadata": {"next_cursor": "c"}`, last: `"ok": true, "response_metadata": {"next_cursor": ""}`,
			stops: unlooked, single: unlooked},
		"Slack, and harness.yaml says it": {pagination: cursor, param: "cursor", pages: "cursor: cursor, next: /response_metadata/next_cursor", first: `"response_metadata": {"next_cursor": "c"}`, last: `"response_metadata": {"next_cursor": ""}`, stops: unasked},
		"Zendesk": {pagination: cursor, param: "page[after]", pages: `cursor: "page[after]"`, first: `"meta": {"has_more": true}, "links": {"next": "` + address + `page[after]=c"}`,
			last: `"meta": {"has_more": false}, "links": {"next": "` + address + `page[after]=d"}`, stops: unasked},
		"PagerDuty": {pagination: page, param: "offset", first: `"offset": 0, "limit": 1, "more": true, "total": null`, last: `"offset": 1, "limit": 1, "more": false, "total": null`, stops: unasked},
		"Microsoft Graph": {pagination: cursor, param: "$skiptoken", pages: "cursor: $skiptoken", first: `"@odata.nextLink": "` + address + `$skiptoken=c"`, last: `"@odata.context": "x"`,
			declares: `"@odata.nextLink": { type: string }`, stops: unasked},
		"Notion":       {pagination: cursor, param: "start_cursor", pages: "cursor: start_cursor", first: `"has_more": true, "next_cursor": "c"`, last: `"has_more": false, "next_cursor": null`, stops: unasked},
		"Asana":        {pagination: cursor, param: "offset", pages: "cursor: offset", first: `"next_page": {"offset": "c", "path": "/things?offset=c", "uri": "` + address + `offset=c"}`, last: `"next_page": null`, stops: unasked},
		"Jira":         {pagination: page, param: "startAt", first: `"startAt": 0, "maxResults": 1, "total": 2, "isLast": false, "nextPage": "` + address + `startAt=1"`, last: `"startAt": 1, "maxResults": 1, "total": 2, "isLast": true`, stops: unasked},
		"Google Drive": {pagination: cursor, param: "pageToken", first: `"nextPageToken": "c"`, last: `"kind": "list"`, declares: `nextPageToken: { type: string }`, stops: unasked},
		"DigitalOcean": {pagination: page, param: "page", first: `"links": {"pages": {"next": "` + address + `page=2"}}, "meta": {"total": 2}`, last: `"links": {"pages": {"prev": "` + address + `page=1"}}, "meta": {"total": 2}`,
			stops: unlooked, single: unlooked},
		"DigitalOcean, and harness.yaml says it": {pagination: page, param: "page", pages: "page: page, next: /links/pages/next", first: `"links": {"pages": {"next": "` + address + `page=2"}}`, last: `"links": {"pages": {"prev": "` + address + `page=1"}}`, stops: unasked},
		"Datadog, and harness.yaml says it":      {pagination: cursor, param: "page[cursor]", pages: `cursor: "page[cursor]", next: /meta/page/after`, first: `"meta": {"page": {"after": "c"}}`, last: `"meta": {"page": {}}`, stops: unasked},
		// What stands beside a list and belongs to something else.
		"another list beside it":  {pagination: cursor, param: "cursor", first: `"next_cursor": "c", "comments": {"has_more": false}`, last: `"next_cursor": null, "comments": {"has_more": true}`, stops: unasked},
		"another total beside it": {pagination: page, param: "page", first: `"total": 2, "usage": {"total": 1}`, last: `"total": 1, "usage": {"total": 100}`, stops: unasked},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kind, param := "string", `"`+tc.param+`"`
			if tc.pagination != cursor {
				kind = "integer"
			}
			v := madeup.Vendor{Auth: []string{contract.AuthBearer}, Operations: []contract.ScopeOperation{{ID: "listThings", Use: contract.UseRead, Pagination: tc.pagination}}, Baseline: `{ thing: [{ object: { id: a } }] }`,
				Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: thing, schema: \"#/components/schemas/Thing\", key: [id] }]\n",
				Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { "/things": { get: { operationId: listThings, parameters: [{ name: ` + param + `, in: query, schema: { type: ` + kind + ` } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { type: object, additionalProperties: true, properties: { data: { type: array, items: { $ref: "#/components/schemas/Thing" } }, ` + tc.declares + ` } } } } }, "401": { description: no } } } } }
components:
  securitySchemes: { token: { type: http, scheme: bearer } }
  schemas: { Thing: { type: object, required: [id], properties: { id: { type: string } } } }
`}
			if tc.pages != "" {
				v.Config += "pages: { listThings: { " + tc.pages + " } }\n"
			}
			dir, creds := madeup.Folder(t, v), filepath.Join(t.TempDir(), "creds.json")
			s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
			if err != nil {
				t.Fatal(err)
			}
			alone := false
			s.Handle("listThings", func(r *kit.Request) (*kit.Response, error) {
				body, links := tc.first, tc.header
				if alone || r.Query.Get(tc.param) != "" {
					body, links = tc.last, tc.end
				}
				var out map[string]any
				if err := json.Unmarshal([]byte(`{"data": [{"id": "a"}]`+strings.TrimSuffix(", "+body, ", ")+`}`), &out); err != nil {
					return nil, err
				}
				answer := kit.JSON(http.StatusOK, out)
				if links != "" {
					answer.Header = http.Header{"Link": {strings.ReplaceAll(links, address, r.Address()+"?")}} // a link has to be one of the emulator
				}
				return answer, nil
			})
			server := httptest.NewServer(s.Handler())
			defer server.Close()
			call := func(query string) string {
				return `curl -gsS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/things` + query + `"; `
			}
			next := "?" + url.QueryEscape(tc.param) + "=2"
			for _, one := range []struct {
				who, script, note string
				alone             bool
			}{
				{"reads both pages", call("") + call(next), "", false},
				{"stops after the first", call(""), tc.stops, false},
				{"has one page", call(""), tc.single, true},
			} {
				alone = one.alone
				got := harnessRun(t, []string{"--contract", dir, "--upstream", server.URL, "--creds", creds}, "sh", "-c", one.script)
				var notes string
				for line := range strings.Lines(got.stderr) {
					if strings.Contains(line, "a next page") {
						notes += line
					}
				}
				if got.code != 0 || (one.note == "") != (notes == "") || !strings.HasPrefix(notes, one.note) || strings.Count(notes, "\n") > 1 {
					t.Errorf("who %s: exit code %d with %s", one.who, got.code, got.stderr)
				}
				var out output
				err := run([]string{"report", "gate", "--out", got.out, "--coverage", "read"}, env{stdout: &out, stderr: &out})
				if want := one.note == unasked; (exitCode(err) == 1) != want {
					t.Errorf("who %s: the gate gives %d with %s", one.who, exitCode(err), out.String())
				}
				if name != "GitHub" {
					continue
				}
				for _, level := range []string{"info", "warn"} { // the run itself says it at once, at every level
					code, gate, hint := 0, "passed", "--coverage read makes this a failure"
					if one.note == unasked {
						code, gate = 1, "failed"
						if !strings.Contains(notes, hint) {
							t.Errorf("who %s: the note does not say what to do: %s", one.who, notes)
						}
					}
					got := harnessRun(t, []string{"--contract", dir, "--upstream", server.URL, "--creds", creds, "--coverage", "read", "--log-level", level}, "sh", "-c", one.script)
					if ran := readRun(t, got); got.code != code || ran.Gate != gate || ran.Coverage != "read" || strings.Contains(got.stderr, hint) ||
						strings.Contains(got.stderr, "coverage: listThings, with use: read: an answer said that there is a next page, and no call of the run asked for it") != (code == 1) {
						t.Errorf("who %s, at %s: exit code %d with %+v and %s", one.who, level, got.code, ran, got.stderr)
					}
				}
			}
		})
	}
}

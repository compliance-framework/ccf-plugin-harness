package conformance_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// alerts is a vendor that says with 204 or 404 whether a repository has its alerts turned on, and with nothing else.
func alerts(good string) madeup.Vendor {
	schema := ""
	if strings.Contains(good, "Repo") { // or else no answer has it
		schema = "schema: \"#/components/schemas/Repo\", "
	}
	return madeup.Vendor{
		Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths: { "/repos/{owner}/{repo}/alerts": { get: { operationId: checkAlerts, parameters: [{ name: owner, in: path, required: true, schema: { type: string } }, { name: repo, in: path, required: true, schema: { type: string } }, { name: kind, in: query, schema: { type: string, enum: [secrets, updates] } }],
  responses: { ` + good + `"401": { description: no }, "404": { description: off } } } } }
components: { schemas: { Repo: { type: object, properties: { owner: { type: string }, name: { type: string }, on: { type: boolean } } } } }
`,
		Auth:       []string{contract.AuthPAT, contract.AuthBearer},
		Operations: []contract.ScopeOperation{{ID: "checkAlerts", Pagination: contract.PaginationNone, Errors: []int{401, 403}}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: repo, " + schema + "key: [owner, name] }]\n",
		Baseline:   `{ repo: [{ object: { owner: acme, name: app, on: true } }, { object: { owner: acme, name: site, on: true } }, { object: { owner: acme, name: quiet, on: false } }] }`,
	}
}

const (
	only204   = `"204": { description: on }, `
	alsoWhole = `"200": { description: on, content: { application/json: { schema: { $ref: "#/components/schemas/Repo" } } } }, "204": { description: also on }, `
	yesOrNo   = "  checkAlerts:\n    params: { owner: acme }\n    answers: { 204: [{ repo: app }, { repo: site }], 404: { repo: quiet } }\n    notFound: { owner: nobody }\n    unchecked: { kind: It changes nothing }\n"
)

func alertsOf(in conformance.Input) string {
	address := "/repos/" + in.Path("owner") + "/" + in.Path("repo") + "/alerts"
	if in.Has("kind") {
		address += "?kind=" + in.Query("kind")
	}
	return address
}

// isOn is a client as many libraries have one: a 404 is no.
func isOn(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
	_, err := c.get(ctx, alertsOf(in))
	if err != nil && strings.Contains(err.Error(), "404") {
		return conformance.Out(false, ""), nil
	}
	return conformance.Out(err == nil, ""), err
}

func rightAlerts(r *kit.Request) (*kit.Response, error) {
	if repo, there := r.Store.Get("repo", r.Path["owner"]+"/"+r.Path["repo"]); !there || repo["on"] != true {
		return nil, kit.NotFound()
	}
	return kit.NoContent(), nil
}

// An operation that answers by its status alone has the parameters that lead to each in the cases.
func TestAnswersWithoutABody(t *testing.T) {
	t.Parallel()
	const yes, no = "checkAlerts/answers/204/pat", "checkAlerts/answers/404/bearer"
	in404 := func(resp *kit.Response) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			if r.Path["repo"] == "quiet" {
				return resp, nil
			}
			return rightAlerts(r)
		}
	}
	always := func(resp *kit.Response, err error) kit.Handler {
		return func(*kit.Request) (*kit.Response, error) { return resp, err }
	}
	for name, tc := range map[string]struct {
		cases   string
		handler kit.Handler
		binding conformance.Call[caller]
		fails   map[string]string // by the case, a part of the reason; a case that is not here can fail with these
	}{
		"right":                     {yesOrNo, rightAlerts, isOn, nil},
		"right, without a library":  {yesOrNo, rightAlerts, conformance.HTTP[caller], nil},
		"right, all in the answers": {"  checkAlerts:\n    answers: { 204: { owner: acme, repo: app }, 404: [{ owner: acme, repo: quiet }, { owner: nobody, repo: app }] }\n    unchecked: { kind: It changes nothing }\n", rightAlerts, isOn, nil},
		"204 for all":               {yesOrNo, always(kit.NoContent(), nil), isOn, map[string]string{no: "the answer has the status 204, and answers in the cases has 404 for these parameters", "checkAlerts/error/404": "the answer has the status 204"}},
		"404 for all":               {yesOrNo, always(nil, kit.NotFound()), isOn, map[string]string{yes: "the answer has the status 404, and answers in the cases has 204 for these parameters", yes + "#2": "has the status 404"}},
		"404 for the second yes": {yesOrNo, func(r *kit.Request) (*kit.Response, error) {
			if r.Path["repo"] == "site" {
				return nil, kit.NotFound()
			}
			return rightAlerts(r)
		}, isOn, map[string]string{yes + "#2": "has the status 404"}},
		"200 in the place of 404":     {yesOrNo, in404(kit.JSON(http.StatusOK, kit.Object{"on": false})), isOn, map[string]string{no: "res.status-undeclared"}},
		"200 in the place of 204":     {yesOrNo, always(kit.JSON(http.StatusOK, kit.Object{}), nil), isOn, map[string]string{yes: "res.status-undeclared"}},
		"a body that nobody declares": {yesOrNo, in404(kit.JSON(http.StatusNotFound, kit.Object{"on": false})), isOn, map[string]string{no: "the answer has no body in the specification"}},
		"a body beside 204":           {yesOrNo, always(kit.JSON(http.StatusNoContent, kit.Object{}), nil), isOn, map[string]string{yes: "emulator-failed"}},
		"a client with an error for a no": {yesOrNo, rightAlerts, func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
			_, err := c.get(ctx, alertsOf(in))
			return conformance.Output{}, err
		}, map[string]string{no: "the client has an error for the status 404, which is an answer: "}},
		"an owner that nobody looks at": {strings.Replace(yesOrNo, "    notFound: { owner: nobody }\n", "", 1), rightAlerts, isOn, map[string]string{"checkAlerts/effect/owner": "only one owner was tried"}},
		"a value that cannot be":        {strings.Replace(yesOrNo, "{ repo: quiet }", "{ repo: quiet, kind: none }", 1), rightAlerts, isOn, map[string]string{"checkAlerts/params/cases": "in answers, kind "}},
		"neither expect nor answers": {"  checkAlerts:\n    params: { owner: acme, repo: app }\n    notFound: [{ repo: none }, { owner: nobody }]\n    unchecked: { kind: It changes nothing }\n", rightAlerts, conformance.HTTP[caller],
			map[string]string{"checkAlerts/valid/pat": "cases.yaml has no expect, so nothing shows that the answer is right. No good answer of the operation has a body: answers says in its place which parameters lead to 204 and which to 404"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofVendor(t, alerts(only204), tc.cases, func(s *kit.Server) { s.Handle("checkAlerts", tc.handler) }, map[string]conformance.Call[caller]{"checkAlerts": tc.binding})
			fails, reasons, result := failing(t, s)
			for id, want := range tc.fails {
				if !strings.Contains(fails[id], want) || fails[id] == "" {
					t.Errorf("%s: got %q, want %q", id, fails[id], want)
				}
			}
			if tc.fails == nil && len(fails)+len(reasons) > 0 {
				t.Errorf("got %v and %q", fails, reasons)
			}
			if tc.fails == nil && !slices.ContainsFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == no }) {
				t.Errorf("there is no case %s in %v", no, result.Cases)
			}
		})
	}
}

// An optional parameter can make a no of a yes. That shows its effect, and its value was tried, whatever the specification says
// of it. Without notFound the listed 404 is not played beside the real one.
func TestAnswersByAnOptionalParameter(t *testing.T) {
	t.Parallel()
	const cases = "  checkAlerts:\n    params: { owner: acme, repo: app }\n    answers: { 204: {}, 404: { kind: updates } }\n    unchecked: { owner: There is one, repo: There is one }\n"
	for name, enum := range map[string]string{"two values": ", enum: [secrets, updates]", "any text": ""} {
		v := alerts(only204)
		v.Spec = strings.Replace(v.Spec, ", enum: [secrets, updates]", enum, 1)
		s := ofVendor(t, v, cases, func(s *kit.Server) {
			s.Handle("checkAlerts", func(r *kit.Request) (*kit.Response, error) {
				if r.Query.Get("kind") == "updates" {
					return nil, kit.NotFound()
				}
				return rightAlerts(r)
			})
		}, map[string]conformance.Call[caller]{"checkAlerts": isOn})
		for _, c := range isGreen(t, name, s).Cases {
			if strings.Contains(c.Reason, "no value was tried for") || c.ID == "checkAlerts/error/404" {
				t.Errorf("%s: %s: %s", name, c.ID, c.Reason)
			}
		}
	}
}

// A listed 404 is the answer to the request that it is listed for, and to no other one. Each of these is a right emulator that
// failed or a wrong one that passed.
func TestWhatAListedStatusStandsFor(t *testing.T) {
	t.Parallel()
	const (
		file    = "apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n"
		whole   = "  checkAlerts:\n    params: { owner: acme, repo: app }\n    expect: { resource: repo, key: acme/app }\n    answers: { 404: { repo: quiet } }\n    notFound: [{ owner: nobody }, { repo: none }]\n    unchecked: { kind: There is one }\n"
		needing = "  checkAlerts:\n    params: { owner: acme, repo: app, kind: all }\n    expect: { resource: repo, key: acme/app }\n    answers: { 404: { repo: quiet } }\n    notFound: [{ owner: nobody }, { repo: none }]\n"
		none    = "nothing was asked for the status 404: no parameter leads to it, and the answer has 204"
	)
	if204 := alerts(only204)
	if200, anyKind := alerts(alsoWhole), alerts(alsoWhole)
	anyKind.Spec = strings.Replace(anyKind.Spec, ", enum: [secrets, updates]", "", 1)
	twoKinds := anyKind
	twoKinds.Spec = strings.Replace(twoKinds.Spec, "{ name: kind,", "{ name: other, in: query, schema: { type: string } }, { name: kind,", 1)
	twoKinds.Spec = strings.Replace(twoKinds.Spec, `"404": { description: off }`, `"404": { description: off, content: { application/json: { schema: { type: object } } } }`, 1)
	faulty, bare, head := if204, if204, alerts(strings.Split(alsoWhole, `"204"`)[0])
	faulty.Faults = []string{contract.FaultServerError}
	bare.Spec = strings.Replace(strings.Replace(bare.Spec, "/repos/{owner}/{repo}/alerts", "/alerts", 1), bare.Spec[strings.Index(bare.Spec, "parameters:"):strings.Index(bare.Spec, "responses:")], "", 1)
	limited := bare
	limited.Faults = []string{contract.FaultRateLimit}
	limited.Config += "rateLimit: { headers: { limit: L, remaining: R, reset: S }, status: 403 }\n"
	head.Spec = strings.Replace(head.Spec, "{ get: {", "{ head: {", 1)
	kinds := bare // with an optional parameter alone
	kinds.Spec = strings.Replace(kinds.Spec, "operationId: checkAlerts, ", "operationId: checkAlerts, parameters: [{ name: kind, in: query, schema: { type: string, enum: [secrets, updates] } }], ", 1)
	oneKind := kinds
	oneKind.Auth, oneKind.Spec = []string{contract.AuthPAT}, strings.Replace(oneKind.Spec, "[secrets, updates]", "[secrets]", 1)
	const both, more = "  checkAlerts: { answers: { 204: {}, 404: {} } }\n", "  checkAlerts: { answers: { 404: {} } }\n"
	const each = ", and the emulator held the same each time: with one credential it has one answer"
	const onePat, two = "got the statuses 204 with pat, 404 with pat" + each, "got the statuses 204 with pat, 404 with pat, 204 with bearer, 404 with bearer" + each
	const byKind = "the answer depends on the credential: 204 with pat, 404 with bearer"
	const beside = "  checkAlerts: { expect: { resource: repo, key: acme/app }, answers: { 404: {} } }\n"
	account200 := alerts(strings.Split(alsoWhole, `"204"`)[0]) // an object of the account, or a 404
	account200.Spec = strings.Replace(strings.Replace(account200.Spec, "/repos/{owner}/{repo}/alerts", "/alerts", 1), account200.Spec[strings.Index(account200.Spec, "parameters:"):strings.Index(account200.Spec, "responses:")], "", 1)
	onlyPAT := if204
	onlyPAT.Auth = []string{contract.AuthPAT}
	theApp := func(r *kit.Request) (*kit.Response, error) {
		repo, _ := r.Store.Get("repo", "acme/app")
		return kit.JSON(http.StatusOK, repo), nil
	}
	forFirst := func(first, other kit.Handler) kit.Handler { // by the credential, of which that of pat comes first
		var seen atomic.Value
		return func(r *kit.Request) (*kit.Response, error) {
			if is := r.Header.Get("Authorization"); !seen.CompareAndSwap(nil, is) && seen.Load() != is {
				return other(r)
			}
			return first(r)
		}
	}
	inTurn := func(yes, no int) kit.Handler { // so many times each
		var n atomic.Int64
		return func(*kit.Request) (*kit.Response, error) {
			if int(n.Add(1)-1)%(yes+no) < yes {
				return kit.NoContent(), nil
			}
			return nil, kit.NotFound()
		}
	}
	object := func(r *kit.Request) (*kit.Response, error) {
		if _, err := rightAlerts(r); err != nil {
			return nil, err
		}
		repo, _ := r.Store.Get("repo", r.Path["owner"]+"/"+r.Path["repo"])
		return kit.JSON(http.StatusOK, repo), nil
	}
	noFor := func(fits func(kind string) bool, right kit.Handler) kit.Handler {
		return func(r *kit.Request) (*kit.Response, error) {
			if fits(r.Query.Get("kind")) {
				return nil, kit.NotFound()
			}
			return right(r)
		}
	}
	secrets, empty := func(kind string) bool { return kind == "secrets" }, func(kind string) bool { return kind == "" }
	account := func(ctx context.Context, c caller, _ conformance.Input) (conformance.Output, error) {
		_, err := c.get(ctx, "/alerts")
		if err != nil && strings.Contains(err.Error(), "404") {
			return conformance.Out(false, ""), nil
		}
		return conformance.Out(err == nil, ""), err
	}
	quiet := func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		_, err := account(ctx, c, in)
		return conformance.Output{}, err
	}
	silent := func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		_, err := isOn(ctx, c, in)
		return conformance.Output{}, err
	}
	again := func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		out, err := isOn(ctx, c, in)
		if err != nil && strings.Contains(err.Error(), "503") {
			return isOn(ctx, c, in)
		}
		return out, err
	}
	kindOf := func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		address := "/alerts"
		if in.Has("kind") {
			address += "?kind=" + in.Query("kind")
		}
		_, err := c.get(ctx, address)
		if err != nil && strings.Contains(err.Error(), "404") {
			return conformance.Out(false, ""), nil
		}
		return conformance.Out(err == nil, ""), err
	}
	yes := func(*kit.Request) (*kit.Response, error) { return kit.NoContent(), nil }
	no := func(*kit.Request) (*kit.Response, error) { return nil, kit.NotFound() }
	for name, tc := range map[string]struct {
		vendor      madeup.Vendor
		cases, more string // more is of cases/more.yaml
		handler     kit.Handler
		binding     conformance.Call[caller]
		id, want    string // a case with a part of its reason or its notes, or with none; every other one passes
		fails       bool
	}{
		"a no for a value of an enum": {if204, yesOrNo, "", noFor(secrets, rightAlerts), isOn, "optional/kind", "the value secrets is refused with the status 404. When that is right, answers lists this value under it", true},
		"the same beside an expect":   {if200, whole, "", noFor(secrets, object), conformance.HTTP[caller], "optional/kind", "the value secrets is refused with the status 404", true},
		"right beside an expect":      {if200, whole, "", object, conformance.HTTP[caller], "", "", false},
		"HEAD, whose body nobody sees": {head, strings.Replace(yesOrNo, "204:", "200:", 1), "", func(r *kit.Request) (*kit.Response, error) {
			_, err := rightAlerts(r)
			return &kit.Response{Status: http.StatusOK}, err
		}, conformance.HTTP[caller], "", "", false},
		"no parameter, both listed":            {bare, "  checkAlerts: { answers: { 204: {}, 404: {} } }\n", "", yes, account, "answers/404/pat", none, false},
		"the other one, both listed":           {bare, "  checkAlerts: { answers: { 204: {}, 404: {} } }\n", "", yes, account, "error/404", "the 404 was played: no parameter leads to it, so the handler was not asked for it", false},
		"yes and no in turn":                   {bare, both, "", inTurn(1, 1), account, "answers/204/pat", two, true},
		"twice yes, and twice no":              {bare, both, "", inTurn(2, 2), account, "answers/404/bearer", two, true},
		"in turn, listed in two files":         {bare, "  checkAlerts: { answers: { 204: {} } }\n", more, inTurn(4, 4), account, "answers/404/pat/more", two, true},
		"in turn, with a call between":         {oneKind, strings.Replace(strings.Replace(both, ", 404: {}", "", 1), "} }\n", "}, unchecked: { kind: x } }\n", 1), more, inTurn(1, 1), kindOf, "answers/204/pat", onePat, true},
		"always no, both listed":               {bare, both, "", no, account, "answers/204/pat", "nothing was asked for the status 204: no parameter leads to it, and the answer has 404", false},
		"always no, and the 404 is played too": {bare, both, "", no, account, "error/404", "", false},
		"a value gets the other one":           {kinds, strings.Replace(both, "} }\n", "}, unchecked: { kind: x } }\n", 1), "", noFor(secrets, yes), kindOf, "optional/kind", "the value secrets is refused with the status 404", true},
		"the credential decides":               {bare, both, "", forFirst(yes, no), account, "answers/404/pat", byKind, false},
		"the credential decides, from bearer":  {bare, both, "", forFirst(yes, no), conformance.HTTP[caller], "answers/404/bearer", byKind, false},
		"the credential decides, not a played": {bare, both, "", forFirst(yes, no), account, "error/404", "", false},
		"a value, and the credential decides":  {kinds, strings.Replace(both, "} }\n", "}, unchecked: { kind: x } }\n", 1), "", forFirst(noFor(secrets, yes), no), kindOf, "optional/kind", "the value secrets is refused with the status 404", true},
		"an effect of the credential alone":    {kinds, "  checkAlerts: { answers: { 204: [{}, { kind: updates }], 404: [{}, { kind: updates }] } }\n", "", forFirst(yes, no), kindOf, "effect/kind", "no case with an expect shows its effect", true},
		"the other kind, where one is listed":  {if204, yesOrNo, "", forFirst(rightAlerts, no), isOn, "answers/204/bearer", "the answer has the status 404, and answers in the cases has 204", true},
		"an effect with one credential":        {kinds, "  checkAlerts: { answers: { 204: [{}, { kind: updates }], 404: {} } }\n", "", forFirst(yes, noFor(empty, yes)), kindOf, "", "", false},
		"only the first call is a yes":         {onlyPAT, "  checkAlerts:\n    params: { owner: acme }\n    answers: { 204: { repo: app }, 404: { repo: quiet } }\n    notFound: { owner: nobody }\n    unchecked: { kind: x }\n", "", inTurn(1, 1000), isOn, "answers/204/pat", onePat, true},
		"an object, or a 404":                  {account200, beside, "", theApp, quiet, "answers/404/pat", "nothing was asked for the status 404: no parameter leads to it, and the answer has 200", false},
		"an object, and the 404 is played":     {account200, beside, "", theApp, quiet, "error/404", "the 404 was played: no parameter leads to it, so the handler was not asked for it", false},
		"a 403 beside an expect":               {account200, beside, "", func(*kit.Request) (*kit.Response, error) { return nil, kit.Forbidden() }, quiet, "answers/404/pat", "the answer has the status 403, and answers in the cases has 404", true},
		"always a 404 beside an expect":        {account200, beside, "", no, quiet, "valid/pat", "the client takes the status 404 for an answer", true},
		"a 404 after the object": {account200, beside, "", func() kit.Handler {
			var n atomic.Int64
			return func(r *kit.Request) (*kit.Response, error) {
				if n.Add(1) > 2 { // the two of valid
					return nil, kit.NotFound()
				}
				return theApp(r)
			}
		}(), quiet, "answers/404/pat", "got the statuses 200 with pat, 404 with pat", true},
		"a value gets the same no":             {kinds, strings.Replace(both, "} }\n", "}, unchecked: { kind: x } }\n", 1), "", no, kindOf, "optional/kind", "", false},
		"an effect of what never came":         {kinds, "  checkAlerts: { answers: { 204: [{}, { kind: updates }], 404: {} } }\n", "", yes, kindOf, "effect/kind", "no case with an expect shows its effect", true},
		"a limit, without a library":           {limited, "  checkAlerts: { answers: { 204: {}, 403: {} } }\n", "", yes, conformance.HTTP[caller], "", "", false},
		"nothing that is not there":            {if204, "  checkAlerts:\n    params: { owner: acme }\n    answers: { 204: { repo: app } }\n    unchecked: { owner: x, repo: x, kind: x }\n", "", yes, conformance.HTTP[caller], "error/404", "without notFound in cases.yaml the handler is never asked for something that is not there", false},
		"no parameter, one listed":             {bare, "  checkAlerts: { answers: { 204: {} } }\n", "", yes, account, "error/404", "the client takes the status 404 for an answer. When that is right, answers lists the 404 too: 404: {} where no parameter leads to it", true},
		"parameters, one listed":               {if204, "  checkAlerts:\n    params: { owner: acme }\n    answers: { 204: { repo: app } }\n    unchecked: { owner: x, repo: x, kind: x }\n", "", yes, isOn, "error/404", "When that is right, answers lists the 404 too, with parameters that lead to it", true},
		"no parameter, and another status":     {bare, "  checkAlerts: { answers: { 204: {}, 404: {} } }\n", "", func(*kit.Request) (*kit.Response, error) { return nil, kit.Forbidden() }, account, "answers/404/pat", "the answer has the status 403, and answers in the cases has 404", true},
		"it is wanted, and nothing shows it":   {anyKind, needing, "", noFor(empty, object), conformance.HTTP[caller], "effect/kind", "without kind the answer is an error, which shows that it has to be there", true},
		"the same, with a client that says no": {anyKind, needing, "", noFor(empty, object), isOn, "effect/kind", "without kind the answer is an error, which shows that it has to be there", true},
		"it is wanted, and a second pair has it": {twoKinds, needing + "    unchecked: { other: x }\n", "  checkAlerts: { params: { owner: acme, repo: site, kind: all, other: more }, expect: { resource: repo, key: acme/site } }\n", func(r *kit.Request) (*kit.Response, error) {
			if r.Query.Get("kind") == "" && r.Path["repo"] == "site" {
				r.Path["repo"] = "app"
				return object(r)
			}
			if resp, err := noFor(empty, object)(r); err == nil {
				return resp, nil
			}
			return kit.JSON(http.StatusNotFound, kit.Object{"why": "off"}), nil
		}, silent, "", "", false},
		"a no where the object is": {if200, whole, "", noFor(empty, object), conformance.HTTP[caller], "valid/pat", "the client has an error: the answer has the status 404", true},
		"a limit that is taken for a no": {limited, "  checkAlerts: { answers: { 204: {}, 403: {} } }\n", "", yes, func(ctx context.Context, c caller, _ conformance.Input) (conformance.Output, error) {
			_, err := c.get(ctx, "/alerts")
			if err != nil && strings.Contains(err.Error(), "403") {
				err = nil
			}
			return conformance.Output{}, err
		}, "fault/rate-limit", "the client takes the status 403 for an answer", true},
		"a 404 after a failure": {faulty, "  checkAlerts:\n    params: { owner: acme }\n    answers: { 404: { repo: quiet } }\n    notFound: { owner: nobody }\n    unchecked: { kind: x, owner: x, repo: x }\n", "  checkAlerts: { params: { owner: acme }, answers: { 204: { repo: app } } }\n", rightAlerts, again, "", "", false},
		"a failure that is taken for a no": {faulty, yesOrNo, "", rightAlerts, func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
			out, err := isOn(ctx, c, in)
			if err != nil && strings.Contains(err.Error(), "503") {
				err = nil
			}
			return out, err
		}, "fault/server-error", "the client takes the status 503 for an answer", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ofVendor(t, tc.vendor, tc.cases, func(s *kit.Server) { s.Handle("checkAlerts", tc.handler) }, map[string]conformance.Call[caller]{"checkAlerts": tc.binding})
			if tc.more != "" {
				s.Cases.(fstest.MapFS)["cases/more.yaml"] = &fstest.MapFile{Data: []byte(file + tc.more)}
			}
			fails, _, result := failing(t, s)
			if !tc.fails && len(fails) > 0 || tc.fails && fails["checkAlerts/"+tc.id] == "" {
				t.Errorf("got %v", fails)
			}
			if i := slices.IndexFunc(result.Cases, func(c contract.CaseResult) bool { return c.ID == "checkAlerts/"+tc.id }); tc.id != "" && (i < 0 || !strings.Contains(result.Cases[i].Reason, tc.want) || tc.want == "" && result.Cases[i].Reason != "") {
				t.Errorf("got %+v", result.Cases)
			}
			for _, c := range result.Cases {
				if says := strings.Contains(c.Reason, "depends on the credential"); says && (!strings.Contains(name, "credential") || strings.Contains(c.Reason, "nothing was asked")) {
					t.Errorf("%s: %s", c.ID, c.Reason)
				}
			}
		})
	}
}

// An emulator that counts its calls is not taken for one whose answer depends on the credential, whatever the period is.
func TestAnswersInTurn(t *testing.T) {
	t.Parallel()
	v := alerts(only204)
	v.Spec = strings.Replace(strings.Replace(v.Spec, "/repos/{owner}/{repo}/alerts", "/alerts", 1), v.Spec[strings.Index(v.Spec, "parameters:"):strings.Index(v.Spec, "responses:")], "", 1)
	for period := 2; period <= 8; period++ {
		for good := 1; good < period; good++ {
			t.Run(fmt.Sprintf("%d of %d", good, period), func(t *testing.T) {
				t.Parallel()
				var n atomic.Int64
				s := ofVendor(t, v, "  checkAlerts: { answers: { 204: {}, 404: {} } }\n", func(s *kit.Server) {
					s.Handle("checkAlerts", func(*kit.Request) (*kit.Response, error) {
						if int(n.Add(1)-1)%period < good {
							return kit.NoContent(), nil
						}
						return nil, kit.NotFound()
					})
				}, nil)
				if fails, _, _ := failing(t, s); !strings.Contains(fails["checkAlerts/answers/204/pat"], "with one credential it has one answer") {
					t.Errorf("got %v", fails)
				}
			})
		}
	}
}

// An answer with a body has an expect, and those beside it that have none are under answers.
func TestAnswersBesideABody(t *testing.T) {
	t.Parallel()
	const whole = "  checkAlerts:\n    params: { owner: acme, repo: app }\n    expect: { resource: repo, key: acme/app }\n    answers: { 204: { repo: site }, 404: { repo: quiet } }\n    notFound: { owner: nobody }\n    unchecked: { kind: It changes nothing }\n"
	for name, tc := range map[string]struct {
		site *kit.Response
		want string
	}{
		"right":            {kit.NoContent(), ""},
		"the other of two": {nil, "the answer has the status 200, and answers in the cases has 204 for these parameters"},
	} {
		s := ofVendor(t, alerts(alsoWhole), whole, func(s *kit.Server) {
			s.Handle("checkAlerts", func(r *kit.Request) (*kit.Response, error) {
				repo, there := r.Store.Get("repo", r.Path["owner"]+"/"+r.Path["repo"])
				if !there || repo["on"] != true {
					return nil, kit.NotFound()
				}
				if r.Path["repo"] == "site" && tc.site != nil {
					return tc.site, nil
				}
				return kit.JSON(http.StatusOK, repo), nil
			})
		}, nil)
		if fails, _, _ := failing(t, s); fails["checkAlerts/answers/204/pat"] != tc.want || tc.want == "" && len(fails) > 0 {
			t.Errorf("%s: got %v", name, fails)
		}
	}
}

// Nobody hears in silence that an object which the operation can give was never asked for.
func TestAnswersWithoutTheBody(t *testing.T) {
	t.Parallel()
	const note = "the operation has a good answer with a body too, and the case has no expect for it"
	for good, want := range map[string]bool{only204: false, alsoWhole: true} {
		s := ofVendor(t, alerts(good), yesOrNo, func(s *kit.Server) { s.Handle("checkAlerts", rightAlerts) }, nil)
		for _, c := range isGreen(t, good, s).Cases {
			if strings.Contains(c.ID, "/answers/") && slices.Contains(c.Notes, note) != want {
				t.Errorf("%s: %s has the notes %q", good, c.ID, c.Notes)
			}
		}
	}
}

// A status that the operation cannot have is refused before anything runs.
func TestAnswersThatCannotBe(t *testing.T) {
	t.Parallel()
	for answers, want := range map[string]string{
		"{ 200: { repo: app }, 404: { repo: quiet } }": "operations.checkAlerts.answers.200: neither the specification nor the plan has it for the operation, but 204, 401, 403, 404",
		"{ yes: { repo: app } }":                       "the key must be a status such as 204",
		"{ 401: { repo: app } }":                       "operations.checkAlerts.answers.401: says that the credential is wrong",
		"{}":                                           "operations.checkAlerts.answers: must not be empty",
		"{ 204: [] }":                                  "must not be empty",
		"{ 204: { kind: updates } }":                   "operations.checkAlerts.answers.204.repo: is missing",
		"{ 204: [{ repo: app }, {}] }":                 "operations.checkAlerts.answers.204[1].repo: is missing",
		"{ 204: { repo: app }, 404: { repo: app } }":   "operations.checkAlerts.answers.404: has the same parameters as 204, and only one of the two can be right",
	} {
		s := ofVendor(t, alerts(only204), "  checkAlerts: { params: { owner: acme }, answers: "+answers+" }\n", func(s *kit.Server) { s.Handle("checkAlerts", rightAlerts) }, nil)
		if _, _, err := conformance.Execute(t.Context(), s, t.TempDir()+"/out"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", answers, err, want)
		}
	}
	// The same request for two answers, in one file or in two.
	const yes, whole, only = "{ params: { owner: acme }, answers: { 204: { repo: app } } }", "{ params: { owner: acme, repo: app }, expect: { resource: repo, key: acme/app } }", ", and only one of the two can be right"
	for _, tc := range []struct {
		vendor            madeup.Vendor
		cases, more, want string
	}{
		{alerts(only204), yes, "{ params: { owner: acme, repo: quiet }, answers: { 404: [{}, { repo: app }] } }", "cases/more.yaml: operations.checkAlerts.answers.404[1]: has the same parameters as 204 in cases.yaml" + only},
		{alerts(alsoWhole), whole, "{ params: { repo: app }, answers: { 404: { owner: acme } } }", "cases/more.yaml: operations.checkAlerts.answers.404: has the same parameters as expect in cases.yaml" + only},
		{alerts(alsoWhole), yes, whole, "cases/more.yaml: operations.checkAlerts.expect: has the same parameters as 204 in cases.yaml" + only},
	} {
		s := ofVendor(t, tc.vendor, "  checkAlerts: "+tc.cases+"\n", func(s *kit.Server) { s.Handle("checkAlerts", rightAlerts) }, nil)
		s.Cases.(fstest.MapFS)["cases/more.yaml"] = &fstest.MapFile{Data: []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations:\n  checkAlerts: " + tc.more + "\n")}
		if _, _, err := conformance.Execute(t.Context(), s, t.TempDir()+"/out"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s and %s: got %v, want %q", tc.cases, tc.more, err, tc.want)
		}
	}
	s := ofVendor(t, alerts(alsoWhole), "  checkAlerts: { params: { owner: acme }, answers: { 200: { repo: app } } }\n", func(s *kit.Server) { s.Handle("checkAlerts", rightAlerts) }, nil)
	lacking := ofVendor(t, alerts(alsoWhole), "  checkAlerts: { expect: { resource: repo, key: acme/app }, answers: { 204: { owner: acme, repo: site } } }\n", func(s *kit.Server) { s.Handle("checkAlerts", rightAlerts) }, nil)
	if _, _, err := conformance.Execute(t.Context(), lacking, t.TempDir()+"/out"); err == nil || !strings.HasSuffix(err.Error(), "operations.checkAlerts.params: is missing") {
		t.Errorf("an expect without params: %v", err)
	}
	graph := graphSuite(t, strings.Replace(orgCases, "    params:", "    answers: { 404: { login: none } }\n    params:", 1), conformance.Query[caller](orgQuery), graphHandlers(nil))
	if _, _, err := conformance.Execute(t.Context(), graph, t.TempDir()+"/out"); err == nil || !strings.Contains(err.Error(), "answers.404: is for an operation of a REST API") {
		t.Errorf("GraphQL: %v", err)
	}
	if _, _, err := conformance.Execute(t.Context(), s, t.TempDir()+"/out"); err == nil || !strings.Contains(err.Error(), "answers.200: the specification declares a body for it: params and expect say what it has") {
		t.Errorf("a status with a body: %v", err)
	}
}

package proxy

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Every GraphQL document goes to one address, and its answers have one status: the proxy tells them apart by what is in
// them.
func TestGraphQLVerdicts(t *testing.T) {
	const (
		ghToken = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
		org     = `{"query": "query($l: String!) { mine: org(login: $l) { login } }", "variables": {"l": "secret-login"}}`
		good    = `{"data": {"mine": {"login": "secret-login"}}}`
		errs    = `{"data": {"mine": null}, "errors": [{"message": "no secret-login", "path": ["mine"]}]}`
		noTeam  = "X-Emulator-Gap: not-implemented; op=Query.org; fields=Org.teams"
	)
	for name, tc := range map[string]struct {
		body    string
		answer  http.HandlerFunc
		verdict contract.Verdict
		op      string
		kinds   string
		says    string // the gate, with coverage
	}{
		"ok":                 {org, reply(200, good), contract.OK, "Query.org", "", "coverage: Query.org, with use: read: no right answer had Org.teams, Team.members"},
		"errors":             {org, reply(200, errs), contract.OK, "Query.org", "", "errors: the last answer of Query.org had one error with the status 200 (record 1)"},
		"null for a text":    {org, reply(200, `{"data": {"mine": {"login": null}}}`), contract.ResponseViolation, "Query.org", "res.body-invalid", "response-violation: Query.org: res.body-invalid at /data/*/login: must not be null"},
		"an extra key":       {org, reply(200, `{"data": {"mine": {"login": "x", "plan": "x"}}}`), contract.ResponseViolation, "Query.org", "res.body-invalid", "at /data/*/plan: was not asked for"},
		"a 401":              {org, reply(401, `{"message": "no"}`), contract.OK, "Query.org", "", "credential: the last call of Query.org was refused (status 401, record 1)"},
		"a gap":              {org, reply(200, `{"data": null, "errors": [{"message": "x"}]}`, noTeam), contract.NotImplemented, "Query.org", "", "not-implemented: Query.org (Org.teams), once"},
		"not in the scope":   {`{"query": "{ org(login: \"x\") { owner { login } } }"}`, reply(200, good), contract.UnscopedOperation, "Query.org", "", "unscoped-operation: Query.org (Org.owner), once"},
		"a null":             {org, reply(200, `{"data": {"mine": null}}`), contract.OK, "Query.org", "", "was never exercised: no right answer without errors that is not null"},
		"introspection":      {`{"query": "{ __schema { types { name } } }"}`, reply(200, good), contract.UnscopedOperation, "Query.__schema", "", "unscoped-operation: Query.__schema, once"},
		"not in the schema":  {`{"query": "{ mine: nothing(a: \"secret-login\") }"}`, reply(200, good), contract.UnknownOperation, "", "", "unknown-operation: POST api.vendor.invalid/graphql, once: the schema has no Query.nothing"},
		"a token as a field": {`{"query": "{ ` + ghToken + `(a: 1) { login } }"}`, reply(200, good), contract.UnknownOperation, "", "req.foreign-credential", "once: the schema has no Query.[redacted]"},
		"a persisted query":  {`{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "secret"}}}`, reply(200, good), contract.UnknownOperation, "", "", "a persisted query is not supported"},
		"a slash behind it":  {org, reply(200, good), contract.RequestViolation, "Query.org", "req.param-invalid", "request-violation: Query.org: req.param-invalid at path: has a slash at its end, and the declared path is /graphql"},
		"no document":        {`{"query": "{ secret-login"}`, reply(200, good), contract.UnknownOperation, "", "", "its body holds no GraphQL document"},
		"a wrong variable":   {`{"query": "query($l: String!) { org(login: $l) { login } }", "variables": {"l": 5}}`, reply(200, `{"errors": [{"message": "x"}]}`), contract.RequestViolation, "Query.org", "req.variable-invalid", "request-violation: Query.org: req.variable-invalid at body/variables/*: is not a value of String"},
		"no field of a type": {`{"query": "{ org(login: \"x\") { secretLogin } }"}`, reply(200, `{"errors": [{"message": "x"}]}`), contract.RequestViolation, "Query.org", "req.query-invalid", "at body/query/1:21: breaks GraphQL's rule FieldsOnCorrectType"},
	} {
		folder, err := contract.Open(os.DirFS(madeup.Folder(t, madeup.GraphQL())))
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir() + "/out"
		w, err := report.New(dir, report.Options{Scope: folder.Scope, Config: folder.Config, SignIn: folder.SignIn, FailOn: "bar"})
		if err != nil {
			t.Fatal(err)
		}
		s := start(t, func(o *Options) { o.Folder, o.Report = folder, w })
		s.dir = dir
		s.stub.does(tc.answer)
		address := s.URL() + "/graphql"
		if name == "a slash behind it" {
			address += "/"
		}
		req, err := http.NewRequest(http.MethodPost, address, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		r := s.lastRecord(t)
		if r.Verdict != tc.verdict || r.Op != tc.op || kinds(r) != tc.kinds {
			t.Errorf("%s: got %s for %q with %q, want %s for %q with %q", name, r.Verdict, r.Op, kinds(r), tc.verdict, tc.op, tc.kinds)
		}
		gate, err := report.NewGate("bar", "read")
		if err != nil {
			t.Fatal(err)
		}
		result, err := gate.Judge(dir)
		if err != nil {
			t.Fatal(err)
		}
		if all := strings.Join(result.Reasons, "\n"); !strings.Contains(all, tc.says) || strings.Contains(all, "secret") || strings.Contains(all, ghToken) {
			t.Errorf("%s: the gate says %s", name, all)
		}
		// No value and no alias is in a file at the level info.
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if data, err := os.ReadFile(dir + "/" + f.Name()); err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), ghToken) || strings.Contains(string(data), "mine") {
				t.Errorf("%s: %s holds a value, or cannot be read: %v", name, f.Name(), err)
			}
		}
	}
}

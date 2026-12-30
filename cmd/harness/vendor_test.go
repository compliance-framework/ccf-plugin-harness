package main

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// thing is a vendor with one operation.
func thing(auth ...string) madeup.Vendor {
	return madeup.Vendor{Auth: auth, Operations: []contract.ScopeOperation{{ID: "getThing"}}, Baseline: `{ thing: [{ object: { id: a } }] }`,
		Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\nresources: [{ name: thing, schema: \"#/components/schemas/Thing\", key: [id] }]\n",
		Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
security: [{ api: [], app: [] }]
paths: { "/things/{id}": { get: { operationId: getThing, parameters: [{ name: id, in: path, required: true, schema: { type: string } }],
  responses: { "200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Thing" } } } }, "401": { description: no }, "404": { description: no } } } } }
components:
  securitySchemes: { api: { type: apiKey, in: header, name: DD-API-KEY }, app: { type: apiKey, in: header, name: DD-APPLICATION-KEY }, token: { type: http, scheme: bearer } }
  schemas: { Thing: { type: object, required: [id], properties: { id: { type: string } } } }
`}
}

// served starts the emulator of a vendor, and gives the flags of a proxy for it.
func served(t *testing.T, v madeup.Vendor) (dir string, flags []string) {
	t.Helper()
	dir = madeup.Folder(t, v)
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("getThing", func(r *kit.Request) (*kit.Response, error) {
		o, ok := r.Store.Get("thing", r.Path["id"])
		if !ok {
			return nil, kit.NotFound()
		}
		answer := kit.JSON(200, o)
		if strings.Contains(v.Spec, "application/scim+json") {
			answer.Header.Set("Content-Type", "application/scim+json")
		}
		return answer, nil
	})
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	return dir, []string{"--contract", dir, "--upstream", server.URL, "--creds", creds}
}

// The credentials of every kind reach the command, and what is not the emulator's fails the run and is written
// nowhere.
func TestRunWithAUserAndWithKeys(t *testing.T) {
	t.Parallel()
	const both, half = "mix " + contract.AuthAPIKey + "," + contract.AuthBearer, "mix " + contract.AuthAPIKey // where one requirement has a key and a token
	const curl = `curl -sS -o /dev/null "${EMU_URL%/}/things/a" `
	for name, tc := range map[string]struct {
		auth, headers string // auth with a + has a header of harness.yaml, which the specification has too
		code          int
		want          string
	}{
		"basic":                                {contract.AuthBasic, `-u "$EMU_USER:$EMU_PASSWORD"`, 0, ""},
		"somebody's user":                      {contract.AuthBasic, `-u "me@example.com:$EMU_PASSWORD"`, 1, "req.foreign-credential at header/authorization"},
		"a token in its place":                 {contract.AuthBasic, `-H "Authorization: Bearer $EMU_TOKEN"`, 1, "has a scheme that none of the plan's kinds of auth has"},
		"signed":                               {"signed", `-u "$EMU_USER:hunter2hunter2"`, 0, "note: requests are signed, as basicAuth in harness.yaml says, and the signatures are not checked"},
		"a token, not signed":                  {"signed", `-u "$EMU_USER:gh""p_hunter2hunter2hunter2hunter2"`, 1, "req.foreign-credential at header/authorization: is not one that the emulator made,"},
		"a foreign user twice":                 {"signed", `-u "hunter2hunter2:hunter2hunter2"`, 1, "req.foreign-credential at header/authorization"},
		"a real token, and nobody says signed": {contract.AuthBasic, `-u "$EMU_USER:gh""p_hunter2hunter2hunter2hunter2"`, 1, "req.foreign-credential at header/authorization: is not one that the emulator made,"},
		"nobody says signed":                   {contract.AuthBasic, `-u "$EMU_USER:hunter2hunter2"`, 1, "basicAuth: { user: key, password: signed } in harness.yaml says so"},
		"both keys":                            {contract.AuthAPIKey, `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY" -H "DD-APPLICATION-KEY: $EMU_KEY_DD_APPLICATION_KEY"`, 0, ""},
		"one key":                              {contract.AuthAPIKey, `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY"`, 1, "req.auth-shape at header/dd-application-key: is missing"},
		"the keys the wrong way round":         {contract.AuthAPIKey, `-H "DD-API-KEY: $EMU_KEY_DD_APPLICATION_KEY" -H "DD-APPLICATION-KEY: $EMU_KEY_DD_API_KEY"`, 1, "credential: the last call of getThing was refused (status 401, record 1)"},
		"the header of OAuth 1.0":              {contract.AuthAPIKey, `-H "Authorization: OAuth oauth_consumer_key=\"$EMU_KEY_DD_API_KEY\", oauth_token=\"$EMU_KEY_DD_APPLICATION_KEY\""`, 1, "the harness does not read the header of OAuth 1.0, whose parts are the keys and a signature"},
		"the password as the user":             {contract.AuthBasic, `-u "$EMU_PASSWORD:$EMU_USER"`, 1, "credential: the last call of getThing was refused (status 401, record 1)"},
		"a real key":                           {contract.AuthAPIKey, `-H "DD-API-KEY: hunter2hunter2" -H "DD-APPLICATION-KEY: $EMU_KEY_DD_APPLICATION_KEY"`, 1, "req.foreign-credential at header/dd-api-key"},
		"the variable is gone":                 {contract.AuthAPIKey, `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY" -H "DD-APPLICATION-KEY: ${DD_APP_KEY:-$EMU_KEY_DD_APPLICATION_KEY}"`, 0, ""},
		"a key and a token":                    {both, `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY" -H "Authorization: Bearer $EMU_TOKEN"`, 0, ""},
		"the key alone":                        {both, `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY"`, 1, "req.auth-shape at header/authorization: is missing"},
		"the token alone":                      {both, `-H "Authorization: Bearer $EMU_TOKEN"`, 1, "req.auth-shape at header/dd-api-key: is missing"},
		"the key alone, and harness.yaml has its header":            {both + "+", `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY"`, 1, "req.auth-shape at header/authorization: is missing"},
		"the token alone, and harness.yaml has the header":          {both + "+", `-H "Authorization: Bearer $EMU_TOKEN"`, 1, "req.auth-shape at header/dd-api-key: is missing"},
		"without its cookie":                                        {both + "=", `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY" -H "Authorization: Bearer $EMU_TOKEN"`, 0, "note: getThing: the specification wants a key in the cookie sid beside the credential in Authorization, and the harness does not look there"},
		"half of what is said":                                      {half, `-H "DD-API-KEY: $EMU_KEY_DD_API_KEY"`, 0, "note: getThing: the specification wants a token in Authorization beside the key"},
		"a key that stands alone":                                   {"alone", `-H "Authorization: $EMU_KEY_AUTHORIZATION"`, 0, ""},
		"a word before it, where a token can stand too":             {"alone,bearer", `-H "Authorization: Bearer $EMU_KEY_AUTHORIZATION"`, 1, "req.auth-shape at header/authorization: has a word before the key, and harness.yaml says that nothing stands there"},
		"another word before it":                                    {"alone,bearer", `-H "Authorization: Token token=$EMU_KEY_AUTHORIZATION"`, 1, "req.auth-shape at header/authorization: has a word before the key"},
		"the key alone, where a token can stand too":                {"alone,bearer", `-H "Authorization: $EMU_KEY_AUTHORIZATION"`, 0, ""},
		"the token, where only the specification has the key there": {"spec,bearer", `-H "Authorization: Bearer $EMU_TOKEN"`, 0, ""},
		"the key there behind a word, which nobody forbids":         {"spec,bearer", `-H "Authorization: Bearer $EMU_KEY_AUTHORIZATION"`, 0, ""},
		"the token, where a key can stand alone":                    {"alone,bearer", `-H "Authorization: Bearer $EMU_TOKEN"`, 0, ""},
		"a word before a key that stands alone":                     {"alone", `-H "Authorization: Bearer $EMU_KEY_AUTHORIZATION"`, 1, "req.auth-shape at header/authorization: has a word before the key, and harness.yaml says that nothing stands there"},
	} {
		v := thing(strings.Split(strings.NewReplacer("signed", contract.AuthBasic, "alone", contract.AuthAPIKey, "spec", contract.AuthAPIKey).Replace(strings.TrimRight(strings.TrimPrefix(tc.auth, "mix "), "+=")), ",")...)
		if strings.HasPrefix(tc.auth, "alone") || strings.HasPrefix(tc.auth, "spec") {
			v.Spec = strings.Replace(v.Spec, "security: [{ api: [], app: [] }]", map[bool]string{false: "security: [{ own: [] }]", true: "security: [{ own: [] }, { token: [] }]"}[tc.auth != "alone"], 1)
			v.Spec = strings.Replace(v.Spec, "securitySchemes: {", "securitySchemes: { own: { type: apiKey, in: header, name: Authorization },", 1)
			if !strings.HasPrefix(tc.auth, "spec") {
				v.Config += "apiKeyHeaders: { Authorization: \"\" }\n"
			}
		}
		if tc.auth == "signed" {
			v.Config += "basicAuth: { user: key, password: signed }\n"
		}
		if strings.HasPrefix(tc.auth, "mix ") {
			v.Spec = strings.Replace(v.Spec, "security: [{ api: [], app: [] }]", "security: [{ api: [], token: [] }]", 1)
		}
		if strings.HasSuffix(tc.auth, "+") {
			v.Config += "apiKeyHeaders: { DD-API-KEY: \"\" }\n"
		}
		if strings.HasSuffix(tc.auth, "=") {
			v.Spec = strings.NewReplacer("token: [] }", "token: [], sid: [] }", "securitySchemes: {", "securitySchemes: { sid: { type: apiKey, in: cookie, name: sid },").Replace(v.Spec)
		}
		dir, flags := served(t, v)
		var check bytes.Buffer
		if err := run([]string{"scope", "check", "--dir", dir}, env{stdout: &check, stderr: &check}); err != nil || strings.Contains(check.String(), "beside the ") != strings.HasPrefix(tc.want, "note: getThing") {
			t.Errorf("%s: scope check: %v, %s", name, err, check.String())
		}
		out := filepath.Join(t.TempDir(), "out")
		var stdout, stderr bytes.Buffer
		err := run(append(append([]string{"run", "--out", out}, flags...), "--", "sh", "-c", curl+tc.headers),
			env{environ: append(os.Environ(), "DD_APP_KEY=hunter2hunter2"), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
		if exitCode(err) != tc.code || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s: exit code %d, %v\n%s", name, exitCode(err), err, stderr.String())
		}
		for file, text := range contents(t, out) {
			if strings.Contains(text, "hunter2") || strings.Contains(text, "me@example.com") || strings.Contains(text, contract.TokenPrefix) {
				t.Errorf("%s: %s holds a credential", name, file)
			}
		}
	}
}

// A run that is green names what the specification declares and no answer had. It does not matter that the answer
// requires another field.
func TestRunNamesFieldsThatWereInNoAnswer(t *testing.T) {
	t.Parallel()
	const note = "harness: note: getThing: declared, and in no answer: /mfa"
	const untold = "harness: note: getThing: the specification declares no field of what comes back"
	for object, want := range map[string]bool{"{ id: a }": true, "{ id: a, mfa: false }": false} {
		v := thing(contract.AuthBearer)
		v.Spec = strings.Replace(v.Spec, "properties: { id: { type: string } }", "properties: { id: { type: string }, mfa: { type: boolean } }", 1)
		v.Baseline = strings.Replace(v.Baseline, "{ id: a }", object, 1)
		_, flags := served(t, v)
		out := filepath.Join(t.TempDir(), "out")
		var stderr bytes.Buffer
		err := run(append(append([]string{"run", "--out", out}, flags...), "--", "sh", "-c", `curl -sS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/things/a"`),
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stderr, stderr: &stderr})
		if err != nil || strings.Contains(stderr.String(), note) != want {
			t.Errorf("%q: %v with %s", object, err, stderr.String())
		}
		stderr.Reset()
		if err := run([]string{"report", "gate", "--out", out}, env{stdout: &stderr, stderr: &stderr}); err != nil || strings.Contains(stderr.String(), note) != want {
			t.Errorf("%q, by report gate: %v with %s", object, err, stderr.String())
		}
	}
	// The same with another type of JSON, and with a schema that says nothing.
	for schema, want := range map[string]string{`application/scim+json: { schema: { $ref: "#/components/schemas/Thing" }`: note, "application/json: { schema: { type: object }": untold, "application/json: {": untold} {
		v := thing(contract.AuthBearer)
		v.Spec = strings.Replace(v.Spec, "properties: { id: { type: string } }", "properties: { id: { type: string }, mfa: { type: boolean } }", 1)
		const usual = `"200": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Thing" }`
		v.Spec = strings.Replace(v.Spec, usual, `"203": { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/Thing" } } } }, "200": { description: ok, content: { `+schema, 1)
		_, flags := served(t, v)
		var stderr bytes.Buffer
		err := run(append(append([]string{"run", "--out", filepath.Join(t.TempDir(), "out")}, flags...), "--", "sh", "-c", `curl -sS -o /dev/null -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/things/a"`),
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stderr, stderr: &stderr})
		if err != nil || !strings.Contains(stderr.String(), want) {
			t.Errorf("%s: %v with %s", schema, err, stderr.String())
		}
	}
}

func TestWhatThePlanReads(t *testing.T) {
	folder, err := contract.Open(os.DirFS(madeup.Folder(t, thing(contract.AuthBearer))))
	if err != nil {
		t.Fatal(err)
	}
	field := func(path string) contract.InputField {
		return contract.InputField{Path: path, From: []string{"getThing"}}
	}
	plan := &specs.Plan{Manifest: &contract.Manifest{Subjects: []contract.Subject{{Fields: []contract.InputField{field("things[].id"), field("id"), field("thing.mfaOn"), {Path: "x", CollectedAt: "y"}}}}}}
	var stderr bytes.Buffer
	reads, err := env{stderr: &stderr}.readsOf(folder, plan)
	if err != nil || fmt.Sprint(reads) != "map[getThing:[/id]]" {
		t.Errorf("got %v, %v", reads, err)
	}
	if got := stderr.String(); strings.Count(got, "note:") != 1 || !strings.Contains(got, "the plan reads thing.mfaOn from getThing, and the specification declares no such field in an answer") {
		t.Errorf("got %s", got)
	}
	if reads, err := (env{}).readsOf(folder, nil); reads != nil || err != nil {
		t.Errorf("without a plan: %v, %v", reads, err)
	}
}

func TestWhatThePlanReadsOfGraphQL(t *testing.T) {
	folder, err := contract.Open(os.DirFS(madeup.Folder(t, madeup.GraphQL())))
	if err != nil {
		t.Fatal(err)
	}
	var fields []contract.InputField
	for _, path := range []string{"org.plan", "teams[].mfa", "org.teams[].members[].login", "org.owner"} {
		fields = append(fields, contract.InputField{Path: path, From: []string{"Query.org"}})
	}
	var stderr bytes.Buffer
	reads, err := env{stderr: &stderr}.readsOf(folder, &specs.Plan{Manifest: &contract.Manifest{Subjects: []contract.Subject{{Fields: fields}}}})
	if err != nil || fmt.Sprint(reads) != "map[Query.org:[/plan /teams/nodes/members/nodes/login]]" {
		t.Errorf("got %v, %v", reads, err)
	}
	if got := stderr.String(); strings.Count(got, "note:") != 2 || !strings.Contains(got, "the plan reads teams[].mfa from Query.org, and nothing that the scope lists there has such a field") || !strings.Contains(got, "the plan reads org.owner from") {
		t.Errorf("got %s", got)
	}
}

// Whoever starts an emulator and a run at once does not have to wait for the file with the credentials.
func TestRunWaitsForTheCredentials(t *testing.T) {
	_, flags := served(t, thing(contract.AuthBearer))
	there := flags[len(flags)-1]
	data, err := os.ReadFile(there)
	if err != nil {
		t.Fatal(err)
	}
	later := filepath.Join(filepath.Dir(there), "later.json")
	flags[len(flags)-1] = later
	try := func(patience time.Duration) (string, error) {
		var out bytes.Buffer
		err := run(append(append([]string{"run", "--out", filepath.Join(t.TempDir(), "out")}, flags...), "--", "true"), env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &out, stderr: &out, patience: patience})
		return out.String(), err
	}
	if _, err := try(200 * time.Millisecond); exitCode(err) != 3 || !strings.Contains(err.Error(), "later.json is not there after 200ms") {
		t.Errorf("a file that never comes: %v", err)
	}
	// As an emulator does it: whoever sees the file sees all of it.
	time.AfterFunc(300*time.Millisecond, func() { _ = files.Write(filepath.Dir(later), filepath.Base(later), data, 0o600) })
	if said, err := try(10 * time.Second); err != nil {
		t.Errorf("a file that comes later: %v with %s", err, said)
	}
}

// A parent that no operation of the scope answers with needs no schema, and a folder whose emulator does not start is
// not called good without a word.
func TestAResourceWithoutASchema(t *testing.T) {
	v := thing(contract.AuthBearer)
	v.Config = strings.Replace(v.Config, "resources: [{ name: thing, ", "resources: [{ name: room, key: [id] }, { name: thing, parent: room, ", 1)
	v.Baseline = `{ room: [{ object: { id: r, anything: 1 } }], thing: [{ parent: r, object: { id: a } }] }`
	check := func(v madeup.Vendor) string {
		var out bytes.Buffer
		if err := run([]string{"scope", "check", "--dir", madeup.Folder(t, v)}, env{stdout: &out, stderr: &out}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if said := check(v); said != "" {
		t.Errorf("got %s", said)
	}
	v.Baseline = strings.Replace(v.Baseline, "id: a", "id: 5", 1)
	if said := check(v); !strings.Contains(said, "an emulator with them does not start") {
		t.Errorf("got %q", said)
	}
}

// A key in the query is the emulator's or foreign, whatever it is called, and it is in no file: not where the emulator
// repeats it, in a link and in a text.
func TestRunWithAKeyInTheQuery(t *testing.T) {
	t.Parallel()
	const at, foreign = "q", "Kd7-from-elsewhere" // a name that says nothing
	v := thing(contract.AuthAPIKey)
	v.Spec = strings.Replace(strings.Replace(v.Spec, "security: [{ api: [], app: [] }]", "security: [{ q: [] }]", 1), "securitySchemes: {", "securitySchemes: { q: { type: apiKey, in: query, name: "+at+" },", 1)
	v.Spec = strings.Replace(v.Spec, "properties: { id: { type: string } }", "properties: { id: { type: string }, note: { type: string }, next: { type: string } }", 1)
	dir := madeup.Folder(t, v)
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("getThing", func(r *kit.Request) (*kit.Response, error) {
		answer := kit.JSON(200, kit.Object{"id": "a", "note": "for " + r.Query.Get(at), "next": r.Address() + "?page=2&" + at + "=" + r.Query.Get(at)})
		answer.Header.Set("Link", "<"+r.Address()+"?"+at+"="+r.Query.Get(at)+">; rel=\"next\"")
		return answer, nil
	})
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	for name, tc := range map[string]struct {
		query string
		code  int
		want  string
	}{
		"the emulator's":     {"?q=$EMU_KEY_Q", 0, ""},
		"by the short name":  {"?q=$EMU_API_KEY", 0, ""},
		"none":               {"", 1, "req.auth-shape at query/q: is missing"},
		"a foreign one":      {"?q=" + foreign, 1, "req.foreign-credential at query/q"},
		"beside a good one":  {"?q=$EMU_KEY_Q&q=" + foreign, 1, "req.foreign-credential at query/q"},
		"escaped wrong":      {"?q=" + foreign + "%zz", 1, "req.foreign-credential at query/q"},
		"under another name": {"?q=$EMU_KEY_Q&other=" + foreign, 1, "req.param-undeclared at query/other"},
	} {
		out := filepath.Join(t.TempDir(), "out")
		var stderr bytes.Buffer
		err := run([]string{"run", "--out", out, "--contract", dir, "--upstream", server.URL, "--creds", creds, "--", "sh", "-c", `curl -gsS -o /dev/null "${EMU_URL%/}/things/a` + tc.query + `"`},
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stderr, stderr: &stderr})
		if exitCode(err) != tc.code || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s: exit code %d, %v\n%s", name, exitCode(err), err, stderr.String())
		}
		files := contents(t, out)
		files["the terminal"] = stderr.String()
		for file, text := range files {
			if strings.Contains(text, foreign) || strings.Contains(text, contract.TokenPrefix) {
				t.Errorf("%s: %s holds a credential: %s", name, file, text)
			}
		}
	}
}

// An emulator that was not stopped keeps its port, and the next one writes its credentials and ends. Every call would get a
// 401 then, and nobody would know why.
func TestRunWithAnotherEmulator(t *testing.T) {
	_, old := served(t, thing(contract.AuthBearer))
	_, flags := served(t, thing(contract.AuthBearer))
	flags[slices.Index(flags, "--upstream")+1] = old[slices.Index(old, "--upstream")+1]
	out := filepath.Join(t.TempDir(), "out")
	var said bytes.Buffer
	err := run(append(append([]string{"run", "--out", out}, flags...), "--", "echo", "it ran"), env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &said, stderr: &said})
	if exitCode(err) != exitInfra || !strings.Contains(err.Error(), "is not the one that wrote the file of --creds") || strings.Contains(said.String(), "it ran") {
		t.Errorf("got %v with %s", err, said.String())
	}
	if _, ok := contents(t, out)[contract.TranscriptFile]; ok {
		t.Error("there are reports of a run that did not take place")
	}
}

// A credential of another kind than the plan's would be one that the client may not use.
func TestRunGivesTheCredentialsOfThePlan(t *testing.T) {
	for auth, want := range map[string]string{
		contract.AuthPAT:    "EMU_GRAPHQL_URL EMU_TOKEN EMU_URL",
		contract.AuthBasic:  "EMU_GRAPHQL_URL EMU_PASSWORD EMU_URL EMU_USER",
		contract.AuthAPIKey: "EMU_GRAPHQL_URL EMU_KEY_DD_API_KEY EMU_KEY_DD_APPLICATION_KEY EMU_URL",
		contract.AuthBasic + "," + contract.AuthBearer: "EMU_GRAPHQL_URL EMU_PASSWORD EMU_TOKEN EMU_URL EMU_USER",
	} {
		_, flags := served(t, thing(strings.Split(auth, ",")...))
		var stdout, stderr bytes.Buffer
		err := run(append(append([]string{"run", "--out", filepath.Join(t.TempDir(), "out")}, flags...), "--", "sh", "-c", "env | grep ^EMU_ | cut -d= -f1 | sort | tr '\\n' ' '"),
			env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
		if got := strings.TrimSpace(stdout.String()); err != nil || got != want {
			t.Errorf("%s: %v, got %s, want %s\n%s", auth, err, got, want, stderr.String())
		}
	}
}

// Where the specification or harness.yaml has a key no file of a run has what stands there, also when the plan has no
// api-key. When the plan has no sign-in at all, the harness gave the client nothing, so it is foreign, and not sent on.
func TestAKeyThatThePlanDoesNotHave(t *testing.T) {
	t.Parallel()
	const key = "0123456789abcdef0123456789abcdef"
	const curl = `curl -sS -o /dev/null -w "%{http_code}" "${EMU_URL%/}/things/a`
	for name, tc := range map[string]struct {
		auth         []string
		args         string
		code         int
		status, want string
	}{
		"no sign-in, a header":            {nil, `" -H "DD-API-KEY: ` + key + `"`, 1, "401", "req.foreign-credential at header/dd-api-key"},
		"no sign-in, the query":           {nil, `?app_key=` + key + `"`, 1, "401", "req.foreign-credential at query/app_key"},
		"no sign-in, nothing":             {nil, `"`, 0, "200", ""},
		"a token, and a key in a header":  {[]string{contract.AuthBearer}, `" -H "Authorization: Bearer $EMU_TOKEN" -H "DD-API-KEY: ` + key + `"`, 0, "200", ""},
		"a token, and a key in the query": {[]string{contract.AuthBearer}, `?app_key=` + key + `" -H "Authorization: Bearer $EMU_TOKEN"`, 1, "200", "query/app_key"},
	} {
		for _, level := range []string{"debug", "info"} {
			t.Run(name+", "+level, func(t *testing.T) {
				t.Parallel()
				v := thing(tc.auth...)
				if v.Auth == nil {
					v.Auth = []string{}
				}
				v.Spec = strings.NewReplacer("in: header, name: DD-APPLICATION-KEY", "in: query, name: app_key", "security: [{ api: [], app: [] }]", "security: [{ api: [] }, { app: [] }, { token: [] }]").Replace(v.Spec)
				_, flags := served(t, v)
				out := filepath.Join(t.TempDir(), "out")
				var stdout, stderr bytes.Buffer
				err := run(append(append([]string{"run", "--log-level", level, "--out", out}, flags...), "--", "sh", "-c", curl+tc.args), env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
				if exitCode(err) != tc.code || stdout.String() != tc.status || !strings.Contains(stderr.String(), tc.want) {
					t.Errorf("exit %d, status %s: %s", exitCode(err), stdout.String(), stderr.String())
				}
				files := contents(t, out)
				files["the terminal"] = stderr.String()
				for file, text := range files {
					if strings.Contains(text, key[:16]) {
						t.Errorf("%s has the key", file)
					}
				}
			})
		}
	}
}

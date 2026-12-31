package contract

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const securedDocument = `{"openapi": "3.0.3", "security": %s,
 "components": {"securitySchemes": {
  "api": {"type": "apiKey", "in": "header", "name": "DD-API-KEY"}, "app": {"type": "apiKey", "in": "header", "name": "DD-APPLICATION-KEY"},
  "query": {"type": "apiKey", "in": "query", "name": "api_key"}, "cookie": {"type": "apiKey", "in": "cookie", "name": "sid"},
  "oauth": {"type": "oauth2"}, "user": {"type": "http", "scheme": "Basic"}, "bearer": {"type": "http", "scheme": "bearer"}}},
 "paths": {"/a": {"parameters": [], "summary": "x", "get": {"operationId": "a"%s}}, "/b": {"get": {}}}}`

func TestWays(t *testing.T) {
	for name, tc := range map[string]struct{ all, own, want string }{
		"for every operation":        {`[{"api": []}]`, ``, "map[GET /b:[{[Dd-Api-Key] false false false}] a:[{[Dd-Api-Key] false false false}]]"},
		"several at once":            {`[]`, `, "security": [{"app": [], "api": []}, {"oauth": []}]`, "map[a:[{[Dd-Api-Key Dd-Application-Key] false false false} {[] true false false}]]"},
		"a key and a token at once":  {`[]`, `, "security": [{"api": [], "bearer": []}, {"app": []}]`, "map[a:[{[Dd-Api-Key] true false false} {[Dd-Application-Key] false false false}]]"},
		"a key and a user at once":   {`[]`, `, "security": [{"api": [], "user": []}]`, "map[a:[{[Dd-Api-Key] false true false}]]"},
		"an operation's own":         {`[{"api": []}]`, `, "security": [{"api": [], "app": []}]`, "map[GET /b:[{[Dd-Api-Key] false false false}] a:[{[Dd-Api-Key Dd-Application-Key] false false false}]]"},
		"one that needs none":        {`[{"api": []}]`, `, "security": []`, "map[GET /b:[{[Dd-Api-Key] false false false}]]"},
		"in the query":               {`[]`, `, "security": [{"query": []}]`, "map[a:[{[?api_key] false false false}]]"},
		"in a cookie":                {`[]`, `, "security": [{"cookie": []}]`, "map[a:[{[=sid] false false false}]]"},
		"in the query or a header":   {`[]`, `, "security": [{"query": []}, {"api": []}]`, "map[a:[{[?api_key] false false false} {[Dd-Api-Key] false false false}]]"},
		"a scheme that is not there": {`[{"gone": []}]`, ``, "map[]"},
	} {
		got, err := Ways([]byte(fmt.Sprintf(securedDocument, tc.all, tc.own)))
		if err != nil || fmt.Sprint(got) != tc.want {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
	if _, err := Ways([]byte("openapi: 3")); err == nil {
		t.Error("YAML is taken")
	}
}

// What an operation needs together is wanted together, as far as the scope has the kinds.
func TestWaysOfAnOperation(t *testing.T) {
	const alone, both = "{[A] false false false}", "{[A] true false false}"
	key, token, mix, user := Way{Keys: []string{"A"}}, Way{Token: true}, Way{Keys: []string{"A"}, Token: true}, Way{Keys: []string{"A"}, Basic: true}
	for name, tc := range map[string]struct {
		kinds []string
		ways  []Way
		want  string
		note  string
	}{
		"nobody says it":              {[]string{AuthAPIKey, AuthBearer}, nil, "[{[] true false false} {[A B] false false false}]", ""},
		"together":                    {[]string{AuthAPIKey, AuthBearer}, []Way{mix}, "[" + both + "]", ""},
		"together or the key":         {[]string{AuthAPIKey, AuthBearer}, []Way{mix, key}, "[" + both + " " + alone + "]", ""},
		"together or the token":       {[]string{AuthAPIKey, AuthPAT}, []Way{mix, token}, "[{[] true false false} " + both + "]", ""},
		"the key, and the plan says":  {[]string{AuthAPIKey, AuthBearer}, []Way{key}, "[{[] true false false} " + alone + "]", ""},
		"together, and no token":      {[]string{AuthAPIKey}, []Way{mix}, "[" + alone + "]", "wants a token in Authorization beside the key"},
		"together, and no user":       {[]string{AuthAPIKey}, []Way{user}, "[" + alone + "]", "wants a user in Authorization beside the key"},
		"together, and no key":        {[]string{AuthBearer}, []Way{mix}, "[{[] true false false}]", "wants a key in A beside the credential in Authorization"},
		"one that the scope has":      {[]string{AuthAPIKey}, []Way{mix, key}, "[" + alone + "]", ""},
		"nothing that the scope has":  {[]string{AuthAPIKey}, []Way{token}, "[{[A B] false false false}]", ""},
		"a user, or a key and a user": {[]string{AuthAPIKey, AuthBasic}, []Way{user, {Basic: true}}, "[{[] false true false} {[A] false true false}]", ""},
		"a key, and one in a cookie":  {[]string{AuthAPIKey}, []Way{{Keys: []string{"=sid", "A"}}}, "[" + alone + "]", "wants a key in the cookie sid beside the key, and the harness does not look there: a client that leaves it out is not found"},
		"a token, and a cookie":       {[]string{AuthBearer}, []Way{{Keys: []string{"=sid"}, Token: true}}, "[{[] true false false}]", "wants a key in the cookie sid beside the credential"},
		"a key, or one in a cookie":   {[]string{AuthAPIKey}, []Way{{Keys: []string{"=sid"}}, key}, "[" + alone + "]", ""},
	} {
		s := SignIn{Kinds: tc.kinds, Keys: map[string]string{"A": "", "B": ""}, byOp: map[string][]Way{}}
		ways, _ := s.known("op", tc.ways)
		s.byOp["op"] = s.with(ways)
		if got := fmt.Sprint(s.Ways("op")); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
		if notes := strings.Join(s.Notes, ""); (notes == "") != (tc.note == "") || !strings.Contains(notes, tc.note) {
			t.Errorf("%s: the notes are %q", name, notes)
		}
	}
}

func TestSignInOfAFolder(t *testing.T) {
	const keys = `[{"api": [], "app": []}]`
	for name, tc := range map[string]struct {
		auth, document, config string
		want                   string // the headers with what stands before the key; or the error
	}{
		"from the specification":         {`["api-key"]`, fmt.Sprintf(securedDocument, keys, ""), "", "map[Dd-Api-Key: Dd-Application-Key:]"},
		"from harness.yaml":              {`["api-key"]`, `{}`, `apiKeyHeaders: { x-api-key: "", Authorization: "SSWS " }, `, "map[Authorization:SSWS  X-Api-Key:]"},
		"alone in Authorization":         {`["api-key"]`, `{}`, `apiKeyHeaders: { authorization: "" }, `, "map[Authorization:]"},
		"harness.yaml has the last word": {`["api-key"]`, fmt.Sprintf(securedDocument, keys, ""), `apiKeyHeaders: { X-Other: "" }, `, "map[X-Other:]"},
		"another kind":                   {`["pat"]`, fmt.Sprintf(securedDocument, keys, ""), "", "map[]"},
		"nobody says it":                 {`["api-key"]`, `{}`, "", "name its header under apiKeyHeaders in harness.yaml"},
		"in the query":                   {`["api-key"]`, fmt.Sprintf(securedDocument, `[{"query": []}]`, ""), "", "map[?api_key:]"},
		"in the query, by harness.yaml":  {`["api-key"]`, `{}`, `apiKeyParams: [key, token], `, "map[?key: ?token:]"},
		"in a cookie":                    {`["api-key"]`, fmt.Sprintf(securedDocument, `[{"cookie": []}]`, ""), "", "GET /b: the specification wants the API key in the cookie sid, which the harness does not support"},
	} {
		m := folder()
		m["spec/rest.json"].Data = []byte(tc.document)
		m["scope.json"].Data = []byte(strings.Replace(string(m["scope.json"].Data), `["pat"]`, tc.auth, 1))
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "requiredResponseHeaders", tc.config+"requiredResponseHeaders", 1))
		m["spec.lock"].Data = []byte(strings.Replace(string(m["spec.lock"].Data), Sum([]byte("{}")), Sum([]byte(tc.document)), 1))
		f, err := Open(m)
		if err != nil {
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if got := fmt.Sprint(f.SignIn.Keys); got != tc.want || f.SignIn.KeyAlone != strings.Contains(tc.config, `uthorization: ""`) {
			t.Errorf("%s: got %s, want %s; alone: %v", name, got, tc.want, f.SignIn.KeyAlone)
		}
	}
	if EmuKeyName("key[a.b]") != "EMU_KEY_KEY_A_B_" || EmuKeyName("DD-API-KEY") != "EMU_KEY_DD_API_KEY" || !IsEmuName("EMU_KEY_X") || !IsEmuName("EMU_USER") || IsEmuName("EMU_OTHER") {
		t.Error("the names of the variables")
	}
}

// harness.yaml says where a key goes and what stands before it. What a request needs beside the key stays.
func TestKeysOfHarnessYAMLKeepTheRequirements(t *testing.T) {
	for name, tc := range map[string]struct{ auth, security, headers, want, note string }{
		"the header that both have":  {`["api-key", "bearer"]`, `[{"api": [], "bearer": []}]`, `DD-API-KEY: "Key "`, "[{[Dd-Api-Key] true false false}] map[Dd-Api-Key:Key ]", ""},
		"one header of two":          {`["api-key"]`, `[{"api": [], "app": []}]`, `DD-API-KEY: ""`, "[{[Dd-Api-Key Dd-Application-Key] false false false}] map[Dd-Api-Key: Dd-Application-Key:]", ""},
		"another header":             {`["api-key", "bearer"]`, `[{"api": [], "bearer": []}]`, `X-Other: ""`, "[{[X-Other] true false false}] map[X-Other:]", ""},
		"another header for two":     {`["api-key"]`, `[{"api": [], "app": []}]`, `X-Other: ""`, "[{[X-Other] false false false}] map[X-Other:]", "wants keys in Dd-Api-Key and in Dd-Application-Key, and harness.yaml has them in X-Other"},
		"one of two, and another":    {`["api-key"]`, `[{"api": [], "app": []}]`, `DD-API-KEY: "", X-Other: ""`, "[{[Dd-Api-Key X-Other] false false false}] map[Dd-Api-Key: X-Other:]", ""},
		"a header for a cookie":      {`["api-key", "basic"]`, `[{"cookie": [], "user": []}]`, `X-Other: ""`, "[{[X-Other] false true false}] map[X-Other:]", ""},
		"in the header of the token": {`["api-key", "bearer"]`, `[{"api": [], "bearer": []}]`, `Authorization: "SSWS "`, "[{[] true false false} {[Authorization] false false false}] map[Authorization:SSWS ]", ""},
		"no key in it":               {`["api-key", "bearer"]`, `[{"bearer": []}]`, `X-Other: ""`, "[{[] true false false} {[X-Other] false false false}] map[X-Other:]", ""},
		"a token or a cookie":        {`["api-key", "bearer"]`, `[{"bearer": []}, {"cookie": []}]`, "", "the specification wants the API key in the cookie sid, which the harness does not support", ""},
	} {
		m := folder()
		document := fmt.Sprintf(securedDocument, tc.security, "")
		m["spec/rest.json"].Data = []byte(document)
		m["scope.json"].Data = []byte(strings.Replace(string(m["scope.json"].Data), `["pat"]`, tc.auth, 1))
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "requiredResponseHeaders", "apiKeyHeaders: { "+tc.headers+" }, requiredResponseHeaders", 1))
		m["spec.lock"].Data = []byte(strings.Replace(string(m["spec.lock"].Data), Sum([]byte("{}")), Sum([]byte(document)), 1))
		f, err := Open(m)
		if err != nil {
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if got := fmt.Sprint(f.SignIn.Ways("a"), f.SignIn.Keys); got != tc.want {
			t.Errorf("%s: got %s\nwant %s", name, got, tc.want)
		}
		if notes := strings.Join(f.SignIn.Notes, ""); (notes == "") != (tc.note == "") || !strings.Contains(notes, tc.note) {
			t.Errorf("%s: the notes are %q", name, notes)
		}
	}
}

func TestBasicAuth(t *testing.T) {
	for config, want := range map[string]string{
		`{ keyAs: user, password: X }`: "", `{ keyAs: user }`: "", `{ user: key, password: signed }`: "",
		`{ user: key, password: X }`: "basicAuth.password: must be signed", `{ user: key }`: "basicAuth.password: must be signed",
		`{ password: X }`: "must have keyAs or user", `{ keyAs: user, user: key, password: signed }`: "must have keyAs or user", `{ user: name }`: "basicAuth.user",
	} {
		_, err := ParseConfig("harness.yaml", []byte(strings.Replace(string(folder()["harness.yaml"].Data), "requiredResponseHeaders", "basicAuth: "+config+", requiredResponseHeaders", 1)))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", config, err)
		}
	}
}

// Without a kind in the plan nobody has to sign in. Before there is a kind for an App, a token is taken.
func TestASignInThatNobodyWants(t *testing.T) {
	none := SignIn{None: true}
	none.withoutCredential(map[string][]Way{"a": {{Keys: []string{"?api_key", "A"}}}})
	if len(none.Ways("a")) > 0 || none.HasToken() || none.TakesFixedTokens() || none.TakesApp() || len(none.Keys) > 0 {
		t.Errorf("got %+v with %v", none, none.Ways("a"))
	}
	if !none.TakesParam("a", "api_key") || none.TakesParam("a", "A") {
		t.Error("a key in the query is not taken where the specification has it, or elsewhere")
	}
	if notes := strings.Join(none.Notes, ""); !strings.Contains(notes, "auth: []") {
		t.Errorf("the notes are %q", notes)
	}
	if later := (SignIn{}); len(later.Ways("a")) != 1 || !later.HasToken() || !later.TakesFixedTokens() || !later.TakesApp() {
		t.Errorf("got %+v with %v", later, later.Ways("a"))
	}
}

// Before there was authPending an empty auth was also that of a plan whose kinds were still to come. Where harness.yaml says
// how clients sign in, it is one of those.
func TestAnEmptyAuthThatMeansLater(t *testing.T) {
	const again, waits = "harness scope project", `"auth": [], "authPending": ["github-app"]`
	open := func(auth, config, index string) (*Folder, error) {
		m := folder()
		m["scope.json"].Data = []byte(strings.Replace(string(m["scope.json"].Data), `"auth": ["pat"]`, auth, 1))
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "undeclaredParams: []", "undeclaredParams: []"+config, 1))
		before := m["spec/rest.index.json"].Data
		after := []byte(strings.Replace(string(before), `"operations": [`, `"operations": [`+index, 1))
		m["spec.lock"].Data = []byte(strings.Replace(string(m["spec.lock"].Data), Sum(before), Sum(after), 1))
		m["spec/rest.index.json"].Data = after
		return Open(m)
	}
	for name, config := range map[string]string{
		"apiKeyHeaders": `{ X-Api-Key: "" }`, "apiKeyParams": "[key]", "basicAuth": "{ keyAs: user, password: X }", "oauth2": `{ tokenUrl: "https://auth.vendor.example/token" }`, "jwtBearer": "{ uses: [bearer] }",
	} {
		config = ", " + name + ": " + config
		_, err := open(`"auth": []`, config, "")
		if _, ok := errors.AsType[*MismatchError](err); !ok || !strings.Contains(err.Error(), "harness.yaml has "+name+",") || !strings.Contains(err.Error(), again) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := open(waits, config, ""); err != nil {
			t.Errorf("%s, and a kind that waits: %v", name, err)
		}
	}
	// What gives an App its token is in GitHub's specification, whoever reads it, so it is no more than a hint.
	const app = `{"id": "apps/token", "method": "POST", "path": "/app/installations/{installation_id}/access_tokens"}, `
	for name, tc := range map[string]struct {
		auth, index string
		told        bool
	}{"an App": {`"auth": []`, app, true}, "an App that waits": {waits, app, false}, "no App": {`"auth": []`, `{"id": "a", "method": "GET", "path": "/app/installations/{id}"}, {"id": "b", "method": "POST", "path": "/users/{id}/access_tokens"}, `, false}} {
		f, err := open(tc.auth, "", tc.index)
		if err != nil {
			t.Fatal(name, err)
		}
		if notes := strings.Join(f.SignIn.Notes, ""); strings.Contains(notes, again) != tc.told || strings.Contains(notes, "apps/token") != tc.told {
			t.Errorf("%s: %q", name, notes)
		}
	}
}

// The token of an actor stands in each place that takes one, and nothing else changes.
func TestTheCredentialsOfAnActor(t *testing.T) {
	all := Creds{Token: "t", Bearer: "b", App: CredsApp{ID: 1, KeyFile: "app"}, Basic: &CredsBasic{User: "u", Password: "p"}, OAuth2: &CredsOAuth2{ClientID: "c", ClientSecret: "s"},
		JWT: &CredsJWT{ClientID: "j", KeyFile: "key"}, Keys: map[string]string{"X-Key": "k", "X-Id": "i"}, Params: map[string]string{"key": "q"}, Actors: map[string]string{"limited": "l"}}
	before, _ := JSON(all)
	got := all.As("limited", SignIn{Kinds: []string{AuthBasic}})
	want := all
	want.Token, want.Bearer, want.Basic, want.OAuth2 = "l", "l", &CredsBasic{User: "u", Password: "l"}, &CredsOAuth2{ClientID: "c", ClientSecret: "l"}
	want.Keys, want.Params = map[string]string{"X-Key": "l", "X-Id": "l"}, map[string]string{"key": "l"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if after, _ := JSON(all); string(after) != string(before) {
		t.Errorf("the credentials that may do everything are now %s", after)
	}
	for name, basic := range map[string]BasicAuth{"the key as the user": {KeyAs: "user"}, "a signed request": {User: "key", Password: "signed"}} {
		if got := all.As("limited", SignIn{Basic: basic}).Basic; got.User != "l" || got.Password != "p" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	if got := (Creds{Bearer: "b", Actors: all.Actors}).As("limited", SignIn{}); got.Token != "" || got.Bearer != "l" || got.OAuth2 != nil || got.Keys != nil {
		t.Errorf("it has more than before: %+v", got)
	}
	for kind, want := range map[string]bool{AuthPAT: true, AuthBearer: true, AuthGitHubApp: true, AuthAPIKey: true, AuthBasic: true, AuthOAuth2: true, AuthJWTBearer: false} {
		if got := (SignIn{Kinds: []string{kind}}).TakesActors(); got != want {
			t.Errorf("%s: got %v", kind, got)
		}
	}
	if (SignIn{None: true}).TakesActors() || !(SignIn{}).TakesActors() {
		t.Error("a server without sign-in, or a plan that has no kind yet")
	}
}

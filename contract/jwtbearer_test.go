package contract

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// jwtFolder is folder with the auth jwt-bearer. own goes into harness.yaml.
func jwtFolder(own string) fstest.MapFS {
	m := folder()
	replace(m, "scope.json", `"auth": ["pat"]`, `"auth": ["jwt-bearer"]`)
	replace(m, "harness.yaml", "requiredResponseHeaders", own+" requiredResponseHeaders")
	return m
}

const google = "jwtBearer: {uses: [bearer, grant], tokenUrl: 'https://auth.example.com/token', credentialsFile: google-service-account},"

func TestJWTBearer(t *testing.T) {
	f, err := Open(jwtFolder(google))
	if err != nil {
		t.Fatal(err)
	}
	call := f.SignIn.JWT
	if call == nil || call.Op != TokenOperation || call.Path != "/token" || call.ExpiresIn != 3600 || !slices.Equal(call.Hosts, []string{"api.example.com"}) || !call.Takes(JWTForGrant) || call.Takes(JWTForClient) {
		t.Errorf("got %+v", call)
	}
	if f.SignIn.Token != nil || !f.SignIn.HasToken() || f.SignIn.TakesFixedTokens() {
		t.Error("the client is taken for one with a secret, or for one with a fixed token")
	}
	if op, ok := f.Scope.Operation(TokenOperation); !ok || op.Use != UseAuth || f.Scope.Requests.TokenExchange[AuthJWTBearer] != TokenOperation {
		t.Errorf("the scope has %+v", f.Scope.Requests)
	}
	if spec := f.Specs[TokenSpec]; !strings.Contains(string(spec.SubsetData), "x-www-form-urlencoded") || !strings.Contains(string(spec.SubsetData), "RFC 7523, signed JWTs") {
		t.Errorf("the token address takes %s", spec.SubsetData)
	}
	if f, err = Open(jwtFolder("jwtBearer: {uses: [bearer]},")); err != nil {
		t.Fatal(err)
	}
	if call = f.SignIn.JWT; call == nil || call.Op != "" || f.Specs[TokenSpec] != nil || len(f.Scope.Operations) != 1 {
		t.Errorf("without a token address there is %+v", call)
	}
	if f, err = Open(folder()); err != nil || f.SignIn.JWT != nil {
		t.Errorf("a folder without the kind has %+v, %v", f.SignIn.JWT, err)
	}
	empty := jwtFolder("")
	text := string(empty["scope.json"].Data)
	empty["scope.json"].Data = []byte(text[:strings.Index(text, `{"id"`)] + text[strings.Index(text, `"errors": []}`)+len(`"errors": []}`):])
	if _, err := Open(empty); err != nil {
		t.Errorf("an emulator that has nothing yet: %v", err)
	}
	for name, tc := range map[string]struct{ own, want string }{
		"nothing said":                    {"", "harness.yaml: jwtBearer is missing"},
		"no use":                          {"jwtBearer: {uses: []},", "jwtBearer.uses"},
		"another use":                     {"jwtBearer: {uses: [other]},", "jwtBearer.uses[0]: must be"},
		"no address":                      {"jwtBearer: {uses: [client]},", "jwtBearer.tokenUrl: is missing"},
		"an address for nothing":          {"jwtBearer: {uses: [bearer], tokenUrl: 'https://auth.example.com/token'},", "jwtBearer.tokenUrl: belongs to grant and client"},
		"an address with a query":         {"jwtBearer: {uses: [grant], tokenUrl: 'https://auth.example.com/token?a=b'},", "jwtBearer.tokenUrl: must be an address such as"},
		"another form of the credentials": {strings.Replace(google, "google-service-account", "other", 1), "jwtBearer.credentialsFile"},
	} {
		if _, err := Open(jwtFolder(tc.own)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %s", name, err, tc.want)
		}
	}
	taken := jwtFolder(google)
	index := string(taken["spec/rest.index.json"].Data)
	replace(taken, "spec/rest.index.json", `"GET", "path": "/orgs/{org}"`, `"POST", "path": "/token"`)
	replace(taken, "spec.lock", Sum([]byte(index)), Sum(taken["spec/rest.index.json"].Data))
	if _, err := Open(taken); err == nil || !strings.HasSuffix(err.Error(), "orgs/get of rest has the path of jwtBearer.tokenUrl too: give the route an endpointPrefix") {
		t.Errorf("a path that the vendor has too: %v", err)
	}
	both := jwtFolder(google)
	replace(both, "scope.json", `["jwt-bearer"]`, `["jwt-bearer", "oauth2-client-credentials"]`)
	replace(both, "harness.yaml", "jwtBearer", "oauth2: {tokenUrl: 'https://auth.example.com/other'}, jwtBearer")
	if _, err := Open(both); err == nil || !strings.Contains(err.Error(), "the harness has one address for tokens") {
		t.Errorf("two token addresses: %v", err)
	}
	replace(both, "harness.yaml", google, "jwtBearer: {uses: [bearer]},")
	if f, err := Open(both); err != nil || f.SignIn.Token == nil || f.SignIn.JWT == nil || f.SignIn.JWT.Op != "" {
		t.Errorf("a client with a secret beside one that signs its calls: %v", err)
	}
}

func TestClientOfCreds(t *testing.T) {
	const token = "emu_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for client, want := range map[string]string{
		`{"clientId": "emu-abcdefgh@example.iam.gserviceaccount.com", "keyId": "k", "credentialsFile": "service-account.json"}`: "",
		`{"clientId": "` + token + `", "keyId": "k", "keyFile": "client-key.pem"}`:                                              "",
		`{"clientId": "somebody@example.iam.gserviceaccount.com", "keyId": "k", "keyFile": "client-key.pem"}`:                   "jwtBearer.clientId: must start with emu_ or emu-",
		`{"clientId": "` + token + `", "keyId": "k"}`:                                                                           "jwtBearer: must have the name of one file",
		`{"clientId": "` + token + `", "keyId": "k", "keyFile": "../key.pem"}`:                                                  "jwtBearer: must have the name of one file",
		`{"clientId": "` + token + `", "keyId": "k", "keyFile": "key.pem", "credentialsFile": "file.json"}`:                     "jwtBearer: must have the name of one file",
	} {
		_, err := ParseCreds("creds.json", []byte(`{"token": "`+token+`", "bearer": "`+token+`", "app": {"id": 1, "installationId": 1, "keyFile": "app-key.pem"}, "jwtBearer": `+client+`}`))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", client, err, want)
		}
	}
}

// A .proto file does not say where a key goes. Over gRPC it is a header and over REST a parameter, and one of them is enough.
func TestKeysOfProtobuf(t *testing.T) {
	m := protobufFolder()
	replace(m, "scope.json", `"auth": ["pat"]`, `"auth": ["pat", "api-key"]`)
	replace(m, "spec/rest.json", "{}", `{"paths": {"/orgs/{org}": {"get": {"operationId": "orgs/get", "security": [{"a": []}]}}}, "components": {"securitySchemes": {"a": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}}}}`)
	replace(m, "spec.lock", "spec/rest.json, sha256: "+Sum([]byte("{}")), "spec/rest.json, sha256: "+Sum(m["spec/rest.json"].Data))
	f, err := Open(m)
	if err != nil {
		t.Fatal(err)
	}
	want := []Way{{Token: true}, {Keys: []string{"X-Goog-Api-Key"}}, {Keys: []string{InQuery("key")}}}
	if got := f.SignIn.Ways("depot.v1.Depot/GetCrate"); !reflect.DeepEqual(got, want) {
		t.Errorf("a method has %+v", got)
	}
	if got := f.SignIn.Ways("orgs/get"); !reflect.DeepEqual(got, []Way{{Token: true}, {Keys: []string{"X-Api-Key"}}}) {
		t.Errorf("an operation of OpenAPI has %+v", got)
	}
	if got := f.SignIn.KeyNames(); !slices.Equal(got, []string{InQuery("key"), "X-Api-Key", "X-Goog-Api-Key"}) {
		t.Errorf("the keys are %q", got)
	}
}

// Each API has the places of its own key. Those of a protobuf specification are for its methods alone, and those of
// harness.yaml for the API beside it that says nothing.
func TestKeysOfProtobufBesideAnotherAPI(t *testing.T) {
	const google = "[{[X-Goog-Api-Key] false false false} {[?key] false false false}]"
	token := `{"paths": {"/orgs/{org}": {"get": {"operationId": "orgs/get", "security": [{"a": []}]}}}, "components": {"securitySchemes": {"a": {"type": "http", "scheme": "bearer"}}}}`
	for name, tc := range map[string]struct{ auth, rest, config, ways, messages, fails string }{
		"nobody says it":              {`["api-key"]`, `{}`, "", "", "", "the specification does not say where the key goes: name its header under apiKeyHeaders"},
		"harness.yaml says it":        {`["api-key"]`, `{}`, `{ X-Api-Key: "" }`, "[{[X-Api-Key] false false false}]", google, ""},
		"harness.yaml corrects it":    {`["api-key"]`, strings.Replace(token, `"type": "http", "scheme": "bearer"`, `"type": "apiKey", "in": "header", "name": "X-Old"`, 1), `{ X-Api-Key: "" }`, "[{[X-Api-Key] false false false}]", google, ""},
		"a token in its place":        {`["api-key", "bearer"]`, token, "", "[{[] true false false}]", "[{[] true false false} " + google[1:], ""},
		"a token, and the kind lacks": {`["api-key"]`, token, "", "", "", "the specification does not say where the key goes"},
	} {
		m := protobufFolder()
		replace(m, "scope.json", `"auth": ["pat"]`, `"auth": `+tc.auth)
		replace(m, "spec/rest.json", "{}", tc.rest)
		replace(m, "spec.lock", "spec/rest.json, sha256: "+Sum([]byte("{}")), "spec/rest.json, sha256: "+Sum(m["spec/rest.json"].Data))
		if tc.config != "" {
			replace(m, "harness.yaml", "requiredResponseHeaders", "apiKeyHeaders: "+tc.config+", requiredResponseHeaders")
		}
		f, err := Open(m)
		if err != nil || tc.fails != "" {
			if tc.fails == "" || err == nil || !strings.Contains(err.Error(), tc.fails) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		show := func(op string) string {
			return strings.ReplaceAll(fmt.Sprint(f.SignIn.Ways(op)), InQuery("key"), "?key")
		}
		if ways, messages := show("orgs/get"), show("depot.v1.Depot/GetCrate"); ways != tc.ways || messages != tc.messages {
			t.Errorf("%s: OpenAPI has %s, and protobuf %s", name, ways, messages)
		}
	}
	// Without another API the places of harness.yaml are for the methods.
	m := protobufFolder()
	replace(m, "scope.json", `"auth": ["pat"]`, `"auth": ["api-key"]`)
	replace(m, "harness.yaml", "requiredResponseHeaders", `apiKeyHeaders: { X-Api-Key: "" }, requiredResponseHeaders`)
	f, err := Open(m)
	if err != nil {
		t.Fatal(err)
	}
	f.Scope.Operations = slices.DeleteFunc(f.Scope.Operations, func(op ScopeOperation) bool { return op.Spec != "depot" })
	signIn, err := f.signIn()
	if got := signIn.Ways("depot.v1.Depot/GetCrate"); err != nil || !reflect.DeepEqual(got, []Way{{Keys: []string{"X-Api-Key"}}, {Keys: []string{"X-Api-Key"}}}) {
		t.Errorf("a plan with protobuf alone has %+v, %v", got, err)
	}
}

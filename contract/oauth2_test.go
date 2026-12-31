package contract

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// clientFolder is folder with the auth oauth2-client-credentials. more goes into harness.yaml.
func clientFolder(document, more string) fstest.MapFS {
	m := folder()
	edit := func(name, from, to string) {
		m[name].Data = []byte(strings.Replace(string(m[name].Data), from, to, 1))
	}
	edit("scope.json", `["pat"]`, `["`+AuthOAuth2+`"]`)
	edit("harness.yaml", "undeclaredParams: []", "undeclaredParams: []"+more)
	edit("spec.lock", Sum([]byte("{}")), Sum([]byte(document)))
	m["spec/rest.json"].Data = []byte(document)
	return m
}

const (
	declared   = `{"components": {"securitySchemes": {"a": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "%s"}}}, "b": {"type": "oauth2", "flows": {"authorizationCode": {"tokenUrl": "https://other.example.com/token"}}}}}}`
	tokenURL   = `, oauth2: {tokenUrl: "https://auth.example.com/oauth/token"}`
	tokenIndex = `{"format": "openapi", "operations": [{"id": "orgs/get", "method": "GET", "path": "/orgs/{org}"}, {"id": "token", "method": "POST", "path": "%s"}]}`
)

// withTokenOperation puts an operation into the vendor's own specification, and into the scope when it is the exchange.
func withTokenOperation(m fstest.MapFS, path string, exchange bool) fstest.MapFS {
	index := fmt.Sprintf(tokenIndex, path)
	lock := strings.Replace(string(m["spec.lock"].Data), Sum(m["spec/rest.index.json"].Data), Sum([]byte(index)), 1)
	m["spec/rest.index.json"].Data, m["spec.lock"].Data = []byte(index), []byte(lock)
	if exchange {
		scope := strings.Replace(string(m["scope.json"].Data), `"errors": []}]`, `"errors": []}, {"id": "token", "spec": "rest", "use": "auth", "docs": "https://example.com", "pagination": "none", "errors": [401]}]`, 1)
		m["scope.json"].Data = []byte(strings.Replace(scope, `"requests": {}`, `"requests": {"tokenExchange": {"`+AuthOAuth2+`": "token"}}`, 1))
	}
	return m
}

func TestTheTokenAddress(t *testing.T) {
	for name, m := range map[string]fstest.MapFS{
		"in harness.yaml":          clientFolder("{}", tokenURL),
		"in the specification":     clientFolder(fmt.Sprintf(declared, "https://auth.example.com/oauth/token"), ""),
		"in both, and one is ours": clientFolder(fmt.Sprintf(declared, "https://old.example.com/oauth/token"), tokenURL),
	} {
		f, err := Open(m)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := &TokenCall{Op: TokenOperation, Path: "/oauth/token", OAuth2: OAuth2{TokenURL: f.Config.OAuth2.TokenURL, ClientAuth: []string{InHeader, InBody}, Bodies: []string{"form"}, ExpiresIn: 3600}}
		if !reflect.DeepEqual(f.SignIn.Token, want) {
			t.Errorf("%s: got %+v", name, f.SignIn.Token)
		}
		if r := f.Config.Routes[len(f.Config.Routes)-1]; r.Spec != TokenSpec || r.Path != "/oauth/token" || len(r.Hosts) != 1 || r.Hosts[0] != "auth.example.com" {
			t.Errorf("%s: the route is %+v", name, r)
		}
		if op, ok := f.Scope.Operation(TokenOperation); !ok || op.Use != UseAuth || op.Docs != "https://auth.example.com/oauth/token" || len(f.Written.Operations) != 1 || len(f.Written.Requests.TokenExchange) != 0 {
			t.Errorf("%s: the scope is %+v, and as written %+v", name, f.Scope, f.Written)
		}
		if !json.Valid(f.Specs[TokenSpec].SubsetData) || !f.SignIn.HasToken() || f.SignIn.TakesFixedTokens() {
			t.Errorf("%s: %+v", name, f.SignIn)
		}
	}
	f, err := Open(withTokenOperation(clientFolder("{}", ", oauth2: {scopes: [a]}"), "/oauth/token", true))
	if err != nil || f.Specs[TokenSpec] != nil || f.SignIn.Token == nil || f.SignIn.Token.Op != "token" || f.SignIn.Token.Path != "/oauth/token" || f.SignIn.Token.Scopes[0] != "a" {
		t.Errorf("the plan's own operation: got %+v, %v", f, err)
	}
	if f, err := Open(folder()); err != nil || f.SignIn.Token != nil || f.Scope != f.Written {
		t.Errorf("another kind of auth: %v", err)
	}
}

func TestTokenAddressesThatAreRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		m    fstest.MapFS
		want string
	}{
		"nobody says it":                     {clientFolder("{}", ""), "tokenUrl: \"https://auth.vendor.example/oauth/token\""},
		"the specification has a poor one":   {clientFolder(fmt.Sprintf(declared, "https://auth.example.com:8443/token"), ""), "the specification's tokenUrl must be an address such as"},
		"the specification has a part of it": {clientFolder(fmt.Sprintf(declared, "/token"), ""), NoTokenURL},
		"one that the specification has too": {withTokenOperation(clientFolder("{}", tokenURL), "/oauth/token", false), "token of rest has the path of oauth2.tokenUrl too"},
		"one with an operation and tokenUrl": {withTokenOperation(clientFolder("{}", tokenURL), "/oauth/token", true), "the plan names token for the token"},
		"one with an operation and bodies":   {withTokenOperation(clientFolder("{}", ", oauth2: {bodies: [json]}"), "/oauth/token", true), "the plan names token for the token"},
		"the specification has two of them":  {clientFolder(strings.Replace(fmt.Sprintf(declared, "https://auth.example.com/token"), `"authorizationCode"`, `"clientCredentials"`, 1), ""), NoTokenURL},
		"an address without TLS":             {clientFolder("{}", `, oauth2: {tokenUrl: "http://auth.example.com/oauth/token"}`), "oauth2.tokenUrl"},
		"an operation with a parameter":      {withTokenOperation(clientFolder("{}", ""), "/{tenant}/token", true), "the path of token has a parameter"},
	} {
		_, err := Open(tc.m)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	m := withTokenOperation(clientFolder("{}", ""), "/oauth/token", true)
	index := strings.Replace(string(m["spec/rest.index.json"].Data), `"POST"`, `"GET"`, 1)
	m["spec.lock"].Data = []byte(strings.Replace(string(m["spec.lock"].Data), Sum(m["spec/rest.index.json"].Data), Sum([]byte(index)), 1))
	m["spec/rest.index.json"].Data = []byte(index)
	if _, err := Open(m); err == nil || !strings.Contains(err.Error(), "RFC 6749 wants a POST") {
		t.Errorf("an operation that is no POST: %v", err)
	}
	m = clientFolder("{}", tokenURL)
	for name, file := range m {
		if !strings.HasPrefix(name, "spec/") {
			file.Data = []byte(strings.NewReplacer(`"spec": "rest"`, `"spec": "oauth2"`, "spec: rest", "spec: oauth2", "id: rest", "id: oauth2", "spec/rest.", "spec/oauth2.").Replace(string(file.Data)))
			continue
		}
		delete(m, name)
		m[strings.Replace(name, "rest", "oauth2", 1)] = file
	}
	if _, err := Open(m); err == nil || !strings.Contains(err.Error(), "the id oauth2 is the harness's own here") {
		t.Errorf("a specification with the harness's own id: %v", err)
	}
	m = clientFolder("{}", tokenURL)
	m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "prefix: /}", "prefix: /}, {spec: rest, hosts: [b.example.com], path: /oauth/token}", 1))
	if _, err := Open(m); err == nil || !strings.Contains(err.Error(), "the route of rest has the path of oauth2.tokenUrl") {
		t.Errorf("a route with the same path: %v", err)
	}
	// The first issue of an emulator only sets up its folder. Nobody has to know the address then.
	m = clientFolder("{}", "")
	scope := string(m["scope.json"].Data)
	from, to := strings.Index(scope, `"operations": [`), strings.Index(scope, `"requests"`)
	m["scope.json"].Data = []byte(scope[:from] + `"operations": [], ` + scope[to:])
	if f, err := Open(m); err != nil || f.SignIn.Token != nil {
		t.Errorf("no operation yet: %v", err)
	}
}

func TestTokenURLs(t *testing.T) {
	if got := TokenURLs([]byte("x")); got != nil {
		t.Errorf("got %q", got)
	}
	if got := TokenURLs([]byte(fmt.Sprintf(declared, "https://a.example.com/t"))); len(got) != 1 || got[0] != "https://a.example.com/t" {
		t.Errorf("got %q", got)
	}
}

func TestTokenErrorCode(t *testing.T) {
	for status, want := range map[int]string{400: "invalid_request", 401: "invalid_client", 413: "invalid_request", 429: "server_error", 500: "server_error"} {
		body, err := new(Config).ErrorBody(TokenSpec, status, "", "no", "")
		if err != nil || !strings.Contains(string(body), `"error": "`+want+`"`) && !strings.Contains(string(body), `"error":"`+want+`"`) {
			t.Errorf("%d: got %s, %v, want %s", status, body, err, want)
		}
	}
}

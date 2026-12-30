package openapi

import (
	"os"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

// The plan names an operation of the vendor's own specification for the token. Both have a say then.
func TestCheckTokenRequest(t *testing.T) {
	const was, is = "application/json: { schema: { type: object, properties: { scope: { type: string } } } }", "application/json: { schema: { type: object, properties: { grant_type: { type: string, enum: [client_credentials] }, client_id: { type: string }, client_secret: { type: string } } } }"
	f := folder(t, was, is+", application/x-www-form-urlencoded: { schema: { type: object } }", "{ token: {", "{ access_token: {")
	f.Scope.Auth, f.Scope.Requests.TokenExchange = []string{contract.AuthOAuth2}, map[string]string{contract.AuthOAuth2: "tokens/create"}
	f.SignIn = contract.SignIn{Kinds: f.Scope.Auth, Token: &contract.TokenCall{Op: "tokens/create", OAuth2: contract.OAuth2{ClientAuth: []string{contract.InBody}}}}
	c := newCodec(t, f)
	const form = "Content-Type: application/x-www-form-urlencoded"
	for name, tc := range map[string]struct {
		body, media, want string
	}{
		"JSON":                       {`{"grant_type": "client_credentials", "client_id": "a", "client_secret": "b"}`, "", ""},
		"a form":                     {"grant_type=client_credentials&client_id=a&client_secret=b", form, ""},
		"a wrong grant, once":        {`{"grant_type": "x", "client_id": "a", "client_secret": "b"}`, "", "req.body-invalid /grant_type enum: one of client_credentials"},
		"a wrong grant in a form":    {"grant_type=x&client_id=a&client_secret=b", form, "req.body-invalid /grant_type must be client_credentials"},
		"no secret":                  {`{"grant_type": "client_credentials", "client_id": "a"}`, "", "req.auth-shape /client_secret is missing"},
		"a type that nobody takes":   {"<x/>", "Content-Type: application/xml", "req.content-type header/content-type is not declared"},
		"a field that is not theirs": {`{"grant_type": "client_credentials", "client_id": "a", "client_secret": "b", "n": 1}`, "", "req.body-field-undeclared /n is not declared"},
	} {
		headers := []string{"Authorization:"}
		if tc.media != "" {
			headers = append(headers, tc.media)
		}
		req := request("POST /tokens", tc.body, headers...)
		if got := text(c.CheckRequest(req, c.Identify(req))); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
	// The other operations take the token as ever.
	if req := request("GET /things", "", "Authorization:"); text(c.CheckRequest(req, c.Identify(req))) != "req.auth-shape header/authorization is missing" {
		t.Error("a call without a token is taken")
	}
}

// harness.yaml says what the vendor's token address takes, so a client that sends something else is told of it.
func TestTheBodiesOfATokenAddress(t *testing.T) {
	folder, err := contract.Open(os.DirFS(madeup.Folder(t, madeup.Vendor{Auth: []string{contract.AuthOAuth2}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\noauth2: { tokenUrl: \"https://auth.vendor.invalid/token\" }\n"})))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(folder, contract.TokenSpec)
	if err != nil {
		t.Fatal(err)
	}
	req := request("POST /token", `{"grant_type": "client_credentials", "client_id": "a", "client_secret": "b"}`, "Authorization:")
	if got := text(c.CheckRequest(req, c.Identify(req))); got != "req.content-type header/content-type is not declared; bodies under oauth2 in harness.yaml says whether the vendor takes a form, JSON or both: [form, json]" {
		t.Errorf("got %s", got)
	}
}

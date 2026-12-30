package openapi

import (
	"net/url"
	"os"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

// A request for a token with a signed JWT is judged by codec.CheckAssertionRequest, and not as a call with a token.
func TestARequestWithAnAssertion(t *testing.T) {
	folder, err := contract.Open(os.DirFS(madeup.Folder(t, madeup.Vendor{Auth: []string{contract.AuthJWTBearer}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\njwtBearer: { uses: [grant], tokenUrl: \"https://auth.vendor.invalid/token\" }\n"})))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(folder, contract.TokenSpec)
	if err != nil {
		t.Fatal(err)
	}
	const grant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	for media, tc := range map[string]struct{ body, others string }{
		"application/x-www-form-urlencoded": {"assertion=a&grant_type=" + url.QueryEscape(grant), ""},
		"application/json":                  {`{"assertion": "a", "grant_type": "` + grant + `"}`, "req.content-type header/content-type is not declared; "},
	} {
		req := request("POST /token", tc.body, "Authorization:", "Content-Type: "+media)
		if got := text(c.CheckRequest(req, c.Identify(req))); got != tc.others+"req.auth-shape /assertion not a JWT" {
			t.Errorf("%s: got %s", media, got)
		}
	}
}

package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The client's secret belongs to the token address. A call of the API that has it anywhere is wrong, and so is one with
// a token that the token address did not give.
func TestWhatBelongsToTheTokenAddress(t *testing.T) {
	const secret = "emu_Secret+Secret"
	c := &Credentials{Creds: contract.Creds{Token: "emu_token", Bearer: "emu_bearer", OAuth2: &contract.CredsOAuth2{ClientID: "emu_id", ClientSecret: secret}}}
	signIn := contract.SignIn{Kinds: []string{contract.AuthOAuth2}, Token: &contract.TokenCall{Op: contract.TokenOperation}}
	basic := &http.Request{Header: http.Header{}}
	basic.SetBasicAuth("emu_id", secret)
	good := func(change func(*codec.Request)) *codec.Request {
		r := &codec.Request{Path: "/things", Header: http.Header{"Authorization": {"Bearer emu_given"}}}
		if change != nil {
			change(r)
		}
		return r
	}
	for name, tc := range map[string]struct {
		req  *codec.Request
		want string
	}{
		"a token that was given": {good(nil), ""},
		"as the token":           {good(func(r *codec.Request) { r.Header.Set("Authorization", "Bearer "+secret) }), "header/authorization"},
		"as Basic":               {good(func(r *codec.Request) { r.Header = basic.Header }), "header/authorization"},
		"in another header":      {good(func(r *codec.Request) { r.Header.Set("X-Secret", secret) }), "header/x-secret"},
		"in the query":           {good(func(r *codec.Request) { r.RawQuery = "a=" + url.QueryEscape(secret) }), "query"},
		"in the body":            {good(func(r *codec.Request) { r.Body = []byte(`{"a": "` + secret + `"}`) }), "body"},
		"in the path":            {good(func(r *codec.Request) { r.Path = "/things/" + secret }), "path"},
		"a fixed token":          {good(func(r *codec.Request) { r.Header.Set("Authorization", "Bearer emu_token") }), "header/authorization"},
		"another fixed token":    {good(func(r *codec.Request) { r.Header.Set("Authorization", "Bearer emu_bearer") }), "header/authorization"},
	} {
		got := c.astray(tc.req, "listThings", signIn)
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].At != tc.want || got[0].Kind != contract.ReqAuthShape) {
			t.Errorf("%s: got %v, want %q", name, got, tc.want)
		}
	}
	if got := c.astray(good(func(r *codec.Request) { r.Header = basic.Header }), contract.TokenOperation, signIn); len(got) != 0 {
		t.Errorf("at the token address: %v", got)
	}
	signIn.Kinds = append(signIn.Kinds, contract.AuthPAT)
	if got := c.astray(good(func(r *codec.Request) { r.Header.Set("Authorization", "Bearer emu_token") }), "listThings", signIn); len(got) != 0 {
		t.Errorf("a fixed token that the plan has too: %v", got)
	}
}

// A client library reads the error of the RFC, also where the vendor's own operation gives the token.
func TestRefuseToken(t *testing.T) {
	p := &Proxy{options: Options{Folder: &contract.Folder{Config: &contract.Config{ErrorEnvelopes: map[string]contract.SpecEnvelope{
		"rest": {Template: map[string]any{"message": "{{.Message}}"}}, "list": {Template: []any{"{{.Message}}"}}}}}}}
	for _, tc := range []struct {
		spec          string
		status        int
		authorization string
		want          string
	}{
		{contract.TokenSpec, 401, "", `{"error":"invalid_client","error_description":"no"}`},
		{contract.TokenSpec, 413, "", `{"error":"invalid_request","error_description":"no"}`},
		{contract.TokenSpec, 502, "Basic x", `{"error":"server_error","error_description":"no"}`},
		{"rest", 401, "Basic x", `{"error":"invalid_client","error_description":"no","message":"no"}`},
		{"list", 400, "", `{"error":"invalid_request","error_description":"no"}`},
	} {
		w, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/token", nil)
		if tc.authorization != "" {
			r.Header.Set("Authorization", tc.authorization)
		}
		p.refuseToken(w, r, tc.spec, tc.status, "no")
		if w.Code != tc.status || w.Body.String() != tc.want || w.Header().Get("Cache-Control") != "no-store" || (w.Header().Get("WWW-Authenticate") != "") != (tc.status == 401 && tc.authorization != "") {
			t.Errorf("%s: got %d %s with %v", tc.spec, w.Code, w.Body, w.Header())
		}
	}
}

package proxy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func isTokenCall(op string, signIn contract.SignIn) bool {
	return signIn.Token != nil && op != "" && op == signIn.Token.Op || isAssertionCall(op, signIn)
}

// checkAuth judges how a request presents its credential, whatever kind of call it is.
func checkAuth(req *codec.Request, op string, signIn contract.SignIn) []codec.Finding {
	if !isTokenCall(op, signIn) {
		return codec.CheckAuth(codec.WithParams(req.Header, req.RawQuery, signIn), signIn, op, false)
	}
	check := func() []codec.Finding { return codec.CheckTokenRequest(req, signIn.Token) }
	if isAssertionCall(op, signIn) {
		check = func() []codec.Finding { return codec.CheckAssertionRequest(req, signIn.JWT) }
	}
	return slices.DeleteFunc(check(), func(f codec.Finding) bool { return f.Kind != contract.ReqAuthShape })
}

// refuseToken answers a request for a token in the place of the emulator, as RFC 6749 has it in 5.2: a client library reads
// the error there, and not the vendor's message. A vendor's own operation has the vendor's form beside it.
func (p *Proxy) refuseToken(w http.ResponseWriter, r *http.Request, spec string, status int, message string) {
	body := map[string]any{}
	if data, err := p.options.Folder.Config.ErrorBody(spec, status, "", message, ""); err == nil && json.Unmarshal(data, &body) != nil {
		body = map[string]any{} // the vendor's errors are a list
	}
	body["error"], body["error_description"] = contract.TokenErrorCode(status), message
	data, _ := json.Marshal(body) // it came from JSON
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	if status == http.StatusUnauthorized && r.Header.Get("Authorization") != "" {
		h.Set("WWW-Authenticate", `Basic realm="token"`)
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// foreignClient gives the places in a request for a token where a credential stands that the emulator did not make.
func (c *Credentials) foreignClient(req *codec.Request) []string {
	var out []string
	for _, one := range codec.TokenCredentials(req) {
		if !c.own(one.Value) && !slices.Contains(out, one.At) {
			out = append(out, one.At)
		}
	}
	return out
}

// isClient tells whether a request for a token has the emulator's own id and secret, or the secret of an actor.
func (c *Credentials) isClient(op string, signIn contract.SignIn, req *codec.Request) bool {
	if c == nil || c.OAuth2 == nil || !isTokenCall(op, signIn) {
		return false
	}
	id, secret, _ := codec.TokenClient(req)
	if id != c.OAuth2.ClientID {
		return false
	}
	for _, actor := range c.actors() {
		if secret == actor {
			return true
		}
	}
	return secret == c.OAuth2.ClientSecret
}

// astray finds credentials that belong to the token address in a call of the API: the client's secret, wherever it
// stands, and a token that nobody gave out for it.
func (c *Credentials) astray(req *codec.Request, op string, signIn contract.SignIn) []codec.Finding {
	var out []codec.Finding
	if signIn.JWT != nil {
		out = c.astrayJWT(req, op, signIn)
	}
	secret := c != nil && c.OAuth2 != nil && signIn.Token != nil
	if c == nil || !secret && (signIn.JWT == nil || signIn.JWT.Op == "") || isTokenCall(op, signIn) {
		return out
	}
	add := func(at, rule string) {
		out = append(out, codec.Finding{Kind: contract.ReqAuthShape, At: at, Rule: rule})
	}
	const rule = "is the client's secret, which only the token address may get"
	has := func(text string) bool {
		if !secret {
			return false
		}
		if strings.Contains(text, c.OAuth2.ClientSecret) {
			return true
		}
		plain, err := url.QueryUnescape(text)
		return err == nil && strings.Contains(plain, c.OAuth2.ClientSecret)
	}
	for name, lines := range req.Header {
		for _, line := range lines {
			if has(line) || slices.ContainsFunc(codec.Credentials(http.Header{name: {line}}, []string{name}), has) {
				add("header/"+strings.ToLower(name), rule)
				break
			}
		}
	}
	for at, text := range map[string]string{"query": req.RawQuery, "path": req.Path, "body": string(req.Body)} {
		if has(text) {
			add(at, rule)
		}
	}
	if _, value := codec.Authorization(req.Header); !signIn.TakesFixedTokens() && (value == c.Token || value == c.Bearer) && value != "" {
		add("header/authorization", "is a fixed token, and the vendor takes those that its token address gives")
	}
	slices.SortFunc(out, func(a, b codec.Finding) int { return strings.Compare(a.At, b.At) })
	return out
}

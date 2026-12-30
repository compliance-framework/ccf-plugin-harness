package kit

import (
	"net/http"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// tokenTime is the time by which a token runs out: that of the wire, and what somebody added to the scenario's clock
// since it was loaded. So a test can let an hour go by, and a client that goes on with its old token is refused.
func (l *loaded) tokenTime(wire time.Time) time.Time { return wire.Add(l.clock.Sub(l.begin)) }

func noHandler(*Request) (*Response, error) { return nil, errBroken("error") }

// giveToken answers a request for a token with client credentials, as RFC 6749 has it in 4.4.3, 5.1 and 5.2.
func (s *Server) giveToken(c *call, token *contract.TokenCall) (*Response, error) {
	refuse := func(status int, code, why string) (*Response, error) {
		resp := s.vendorError(c, &statusError{status: status, message: why, more: map[string]any{"error": code, "error_description": why}})
		if status == http.StatusUnauthorized && c.Header.Get("Authorization") != "" {
			resp.Header.Set("WWW-Authenticate", `Basic realm="token"`)
		}
		return uncached(resp), nil
	}
	if status, code, why := codec.TokenError(c.spec.CheckRequest(c.raw, c.match)); code != "" {
		return refuse(status, code, why)
	}
	s.mu.Lock()
	now, life := s.loaded.tokenTime(s.now()), s.loaded.life
	s.mu.Unlock()
	if life == 0 {
		life = time.Duration(token.ExpiresIn) * time.Second
	}
	id, secret, scope := codec.TokenClient(c.raw)
	value, err := s.issuer.Grant(id, secret, life, now)
	if err != nil {
		return refuse(http.StatusUnauthorized, "invalid_client", "the id or the secret of the client is not right")
	}
	status := http.StatusOK
	if !c.spec.Declares(c.Op, status) && c.spec.Declares(c.Op, http.StatusCreated) {
		status = http.StatusCreated
	}
	body := map[string]any{"access_token": value}
	more := map[string]any{"token_type": "Bearer", "expires_in": int(life / time.Second)}
	if scope != "" {
		more["scope"] = scope
	}
	for name, v := range more { // the answer of a vendor's own operation can have less than the RFC's
		if c.spec.DeclaresField(c.Op, status, "/"+name) {
			body[name] = v
		}
	}
	return finished(uncached(JSON(status, body)))
}

// uncached says that no cache may keep an answer.
func uncached(resp *Response) *Response {
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("Pragma", "no-cache")
	return resp
}

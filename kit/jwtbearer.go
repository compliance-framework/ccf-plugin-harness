package kit

import (
	"net/http"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// giveTokenForJWT answers a request for a token with a signed JWT, as giveToken does it for an id and a secret.
func (s *Server) giveTokenForJWT(c *call, jwt *contract.JWTCall) (*Response, error) {
	refuse := func(status int, code, why string) (*Response, error) {
		return uncached(s.vendorError(c, &statusError{status: status, message: why, more: map[string]any{"error": code, "error_description": why}})), nil
	}
	if status, code, why := codec.AssertionError(c.spec.CheckRequest(c.raw, c.match)); code != "" {
		return refuse(status, code, why)
	}
	s.mu.Lock()
	now, life := s.loaded.tokenTime(s.now()), s.loaded.life
	s.mu.Unlock()
	if life == 0 {
		life = time.Duration(jwt.ExpiresIn) * time.Second
	}
	assertion, use, _ := codec.Assertion(c.raw)
	token, err := s.issuer.Exchange(assertion, use, c.raw.Base+c.raw.Path, life, now)
	switch {
	case err != nil && use == contract.JWTForGrant:
		return refuse(http.StatusBadRequest, "invalid_grant", err.Error())
	case err != nil:
		return refuse(http.StatusUnauthorized, "invalid_client", err.Error())
	}
	body := map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(life / time.Second)}
	if _, _, scope := codec.TokenClient(c.raw); scope != "" {
		body["scope"] = scope
	}
	return finished(uncached(JSON(http.StatusOK, body)))
}

package codec

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

const (
	jwtGrant         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	jwtAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	jwtLife = time.Hour   // the longest that a JWT may say
	jwtSkew = time.Minute // how far a client's clock may be ahead
)

// usesOfJWT is where a folder says what the vendor takes a signed JWT for.
const usesOfJWT = "uses under jwtBearer in " + contract.ConfigFile

// scopes is a list of scopes as RFC 6749 has it in 3.3.
var scopes = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$`)

// checkJWT judges the token of a call where the scope has jwt-bearer, beside what checkToken says of every token.
func checkJWT(h http.Header, s contract.SignIn) []Finding {
	scheme, value := Authorization(h)
	switch {
	case value == "" || len(h.Values(authorization)) > 1 || strings.ContainsAny(value, " \t"):
		return nil // checkToken has said it
	case !jwt.Is(value) && (s.JWT.Op != "" || s.Token != nil || s.TakesFixedTokens()):
		return nil // a token that the client got for its JWT, or that belongs to another kind
	case !jwt.Is(value):
		return fail(authorization, "is no signed JWT, and the vendor takes nothing else, as "+usesOfJWT+" says")
	case scheme == "token":
		return fail(authorization, "has a signed JWT behind another word than Bearer")
	}
	if _, err := JudgeJWT(value, contract.JWTAsToken, "", s.JWT); err != nil {
		return fail(authorization, err.Error())
	}
	return nil
}

// JudgeJWT reads a signed JWT, and says why it is none for one of the uses. address is the token address as the client has
// it. Whose key signed the JWT, and whether it is good now, CheckClient says. No error holds a part of the JWT.
func JudgeJWT(text, use, address string, call *contract.JWTCall) (*jwt.Token, error) {
	t, err := jwt.ParseClient(text)
	if err != nil {
		return nil, err
	}
	google := call.CredentialsFile == contract.GoogleServiceAccount
	forToken := len(t.Audience) == 1 && call.Op != "" && (t.Audience[0] == call.TokenURL || address != "" && t.Audience[0] == address)
	forHost := len(t.Audience) == 1 && slices.ContainsFunc(call.Hosts, func(host string) bool { return t.Audience[0] == "https://"+host+"/" })
	why := ""
	switch life, dated := t.Expires.Sub(t.IssuedAt), !t.IssuedAt.IsZero(); {
	case !call.Takes(use) && use == contract.JWTAsToken:
		why = "is a signed JWT, which the vendor takes at its token address only, as " + usesOfJWT + " says"
	case !call.Takes(use):
		why = "is a signed JWT for something that " + usesOfJWT + " does not list"
	case t.Subject == "" && (use != contract.JWTForGrant || !google): // Google's clients leave it out there
		why = "has no sub"
	case t.Subject != "" && t.Subject != t.Issuer:
		why = "has another sub than iss: it asks for the rights of somebody else, which the harness does not have"
	case !dated && (google || use == contract.JWTAsToken): // for others RFC 7523 does not ask for it
		why = "has no iat"
	case dated && life <= 0:
		why = "ends before it begins: exp is not after iat"
	case dated && life > jwtLife:
		why = "is good for more than an hour after iat"
	case t.Scope != "" && !scopes.MatchString(t.Scope):
		why = "has a scope that is no list of words with one space between them"
	case len(t.Audience) > 1:
		why = "has more than one aud"
	case use != contract.JWTAsToken && len(t.Audience) == 0:
		why = "has no aud: it has to be the token address"
	case use != contract.JWTAsToken && !forToken:
		why = "has an aud that is not the token address"
	case use == contract.JWTForGrant && google && t.Scope == "":
		why = "has no scope: the token address gives access tokens, and no ID tokens"
	case use == contract.JWTAsToken && len(t.Audience) == 1 && !forHost && call.Op != "" && (forToken || strings.HasSuffix(t.Audience[0], call.Path)): // in a run it has another host
		why = "has the token address as its aud: such a JWT belongs there, and not into a call of the API"
	case use == contract.JWTAsToken && len(t.Audience) == 0 && t.Scope == "":
		why = "has neither a scope nor an aud"
	case use == contract.JWTAsToken && len(t.Audience) == 1 && !forHost:
		why = "has an aud that is not https://HOST/ with a host of a route in " + contract.ConfigFile
	case use == contract.JWTAsToken && google && len(t.Audience) > 0 && t.Scope != "": // AIP-4111
		why = "has both a scope and an aud, and Google wants one of them"
	}
	if why != "" {
		return nil, errors.New(why)
	}
	return t, nil
}

// CheckClient tells why a JWT that the client's key signed is still not good: it names another client or another key, or
// it is not its time. An empty text means that it is good. A JWT without a kid is, because RFC 7515 lets a client leave it
// out, and the client has one key.
func CheckClient(t *jwt.Token, client *contract.CredsJWT, now time.Time) string {
	switch {
	case t.Issuer != client.ClientID:
		return "has an iss that is not the client"
	case t.KeyID != "" && t.KeyID != client.KeyID:
		return "has a kid that is not the id of the client's key"
	case t.IssuedAt.After(now.Add(jwtSkew)):
		return "has an iat that is more than a minute ahead"
	case t.NotBefore.After(now.Add(jwtSkew)):
		return "has an nbf that is more than a minute ahead"
	case t.IssuedAt.IsZero() && t.Expires.After(now.Add(jwtLife+jwtSkew)): // JudgeJWT has not seen how long it is good
		return "is good for more than an hour, and has no iat"
	case !t.Expires.After(now):
		return "has run out"
	}
	return ""
}

// Assertion gives the signed JWT of a request for a token, and the use that it has there. The parameter with it is named
// at, as a finding has it.
func Assertion(req *Request) (text, use, at string) {
	params, _ := tokenParams(req)
	if params.Get("grant_type") == jwtGrant || !params.Has("client_assertion") {
		return params.Get("assertion"), contract.JWTForGrant, "/assertion"
	}
	return params.Get("client_assertion"), contract.JWTForClient, "/client_assertion"
}

// CheckAssertionRequest judges a request for a token with a signed JWT, as RFC 7523 has it, for the grants that the
// vendor takes. Whose key signed the JWT it does not say.
func CheckAssertionRequest(req *Request, call *contract.JWTCall) []Finding {
	var out []Finding
	add := func(kind, at, rule string) { out = append(out, Finding{Kind: kind, At: at, Rule: rule}) }
	query, _ := url.ParseQuery(req.RawQuery)
	for _, name := range placed {
		if query.Has(name) {
			add(contract.ReqAuthShape, "query/"+name, "is in the address, which logs keep: it belongs in the body")
		}
	}
	params, ok := tokenParams(req)
	if !ok {
		add(contract.ReqBodyInvalid, "body", "is no form that has the parameters of a token request")
		return out
	}
	for _, name := range []string{"grant_type", "assertion", "client_assertion", "client_assertion_type", "client_id", "scope"} {
		if len(params[name]) > 1 {
			add(contract.ReqBodyInvalid, "/"+name, "is there more than once")
		}
	}
	use := map[string]string{jwtGrant: contract.JWTForGrant, clientCredentials: contract.JWTForClient}[params.Get("grant_type")]
	switch grant := params.Get("grant_type"); {
	case grant == "":
		add(contract.ReqBodyInvalid, "/grant_type", "is missing")
	case use != "" && !call.Takes(use):
		add(contract.ReqBodyInvalid, "/grant_type", "asks for a token in a way that the vendor does not take: "+usesOfJWT+" has no "+use)
	case use == "" && flows[grant] != "":
		add(contract.ReqBodyInvalid, "/grant_type", "asks for "+flows[grant]+", which the harness does not have for the auth "+contract.AuthJWTBearer)
	case use == "":
		add(contract.ReqBodyInvalid, "/grant_type", "is none that the harness knows")
	}
	if strings.TrimSpace(req.Header.Get(authorization)) != "" {
		add(contract.ReqAuthShape, "header/authorization", "has a credential, and the signed JWT stands in the body, "+twoCredentials)
	}
	if params.Has("client_secret") {
		add(contract.ReqAuthShape, "/client_secret", "is there, and the client signs a JWT, "+twoCredentials)
	}
	text, _, at := Assertion(req)
	switch other := map[string]string{"/assertion": "client_assertion", "/client_assertion": "assertion"}[at]; {
	case use == contract.JWTForClient && at == "/assertion":
		add(contract.ReqAuthShape, "/client_assertion", "is missing")
		return out
	case params.Has(other):
		add(contract.ReqAuthShape, "/"+other, "is there beside "+at[1:]+", "+twoCredentials)
	case text == "":
		add(contract.ReqAuthShape, at, "is missing")
		return out
	}
	if use == "" || !call.Takes(use) {
		return out // for what the JWT would be is not known
	}
	t, err := JudgeJWT(text, use, req.Base+req.Path, call)
	if err != nil {
		add(contract.ReqAuthShape, at, err.Error())
	}
	if use == contract.JWTForClient {
		if params.Get("client_assertion_type") != jwtAssertionType {
			add(contract.ReqBodyInvalid, "/client_assertion_type", "must be "+jwtAssertionType)
		}
		if t != nil && params.Has("client_id") && params.Get("client_id") != t.Issuer {
			add(contract.ReqAuthShape, "/client_id", "is not the client that client_assertion names")
		}
	}
	if scope := params.Get("scope"); scope != "" && !scopes.MatchString(scope) {
		add(contract.ReqBodyInvalid, "/scope", "is no list of words with one space between them")
	}
	return out
}

// AssertionError is TokenError for a request with a signed JWT: when that is not good, the grant is not (RFC 7521, 4.1.1).
func AssertionError(findings []Finding) (status int, code, description string) {
	status, code, description = TokenError(findings)
	if code == "invalid_client" && strings.HasPrefix(description, "assertion ") {
		return http.StatusBadRequest, "invalid_grant", description
	}
	return status, code, description
}

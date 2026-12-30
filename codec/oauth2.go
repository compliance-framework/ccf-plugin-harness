package codec

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const clientCredentials = "client_credentials"

// flows are the grants that the harness knows and does not have, by the value of grant_type.
var flows = map[string]string{
	"authorization_code": "the authorization code",
	"refresh_token":      "refresh tokens",
	"password":           "a user's password",
	"urn:ietf:params:oauth:grant-type:jwt-bearer":     "signed assertions",
	"urn:ietf:params:oauth:grant-type:saml2-bearer":   "signed assertions",
	"urn:ietf:params:oauth:grant-type:device_code":    "devices",
	"urn:ietf:params:oauth:grant-type:token-exchange": "exchanged tokens",
}

const onlyClientCredentials = "the harness has client credentials only, which are an id and a secret"

// tokenParams reads the parameters of a token request from its form or its JSON. ok is false for a body that is
// neither.
func tokenParams(req *Request) (params url.Values, ok bool) {
	media, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	switch {
	case media == "application/x-www-form-urlencoded":
		params, err := url.ParseQuery(string(req.Body))
		return params, err == nil
	case IsJSON(media):
		var body map[string]any
		if json.Unmarshal(req.Body, &body) != nil {
			return nil, false
		}
		params = url.Values{}
		for name, value := range body {
			if text, isText := value.(string); isText {
				params.Set(name, text)
			} else if slices.Contains([]string{"grant_type", "client_id", "client_secret", "scope", "audience"}, name) {
				return nil, false
			}
		}
		return params, true
	}
	return nil, false
}

// TokenClient gives the id and the secret with which a client asks for a token, and the scope that it asks for. RFC
// 6749 has the first two encoded like a form in the header, and not every client does that.
func TokenClient(req *Request) (id, secret, scope string) {
	params, _ := tokenParams(req)
	id, secret, scope = params.Get("client_id"), params.Get("client_secret"), params.Get("scope")
	if user, password, ok := basic(Authorization(req.Header)); ok {
		id, secret = plain(user), plain(password)
	}
	return id, secret, scope
}

// Placed is a value and where in a request it stands, as a finding has it.
type Placed struct{ At, Value string }

// placed are the parameters of a request for a token that hold a credential, for every grant.
var placed = []string{"client_id", "client_secret", "client_assertion", "assertion", "refresh_token", "code", "password"}

// TokenParams are the names that RFC 6749 has for the parameters of such a request.
var TokenParams = append([]string{"grant_type", "scope", "audience", "username", "redirect_uri"}, placed...)

// TokenCredentials lists every credential that a request for a token has, those of other grants too: whoever sends one
// of them to an emulator has it from somewhere.
func TokenCredentials(req *Request) []Placed {
	var out []Placed
	if user, password, ok := basic(Authorization(req.Header)); ok {
		out = append(out, Placed{"header/authorization", plain(user)}, Placed{"header/authorization", plain(password)})
	}
	params, _ := tokenParams(req)
	query, _ := url.ParseQuery(req.RawQuery)
	for _, name := range placed {
		for _, value := range params[name] {
			out = append(out, Placed{"/" + name, value})
		}
		for _, value := range query[name] {
			out = append(out, Placed{"query/" + name, value})
		}
	}
	return slices.DeleteFunc(out, func(p Placed) bool { return p.Value == "" })
}

func plain(text string) string {
	if out, err := url.QueryUnescape(text); err == nil {
		return out
	}
	return text
}

// CheckTokenRequest judges a request for a token with client credentials, as RFC 6749 has it in 2.3.1 and 4.4.2, and
// with what the vendor wants beside it. Whether the id and the secret are right it does not say.
func CheckTokenRequest(req *Request, call *contract.TokenCall) []Finding {
	var out []Finding
	add := func(kind, at, rule string) { out = append(out, Finding{Kind: kind, At: at, Rule: rule}) }
	query, _ := url.ParseQuery(req.RawQuery)
	for _, name := range []string{"client_id", "client_secret"} {
		if query.Has(name) {
			add(contract.ReqAuthShape, "query/"+name, "is in the address, which logs keep: it belongs in Authorization or in the body")
		}
	}
	params, ok := tokenParams(req)
	if !ok {
		add(contract.ReqBodyInvalid, "body", "is no form and no JSON object that has the parameters of a token request as texts")
		return out
	}
	for _, name := range []string{"grant_type", "client_id", "client_secret", "scope", "audience"} {
		if len(params[name]) > 1 {
			add(contract.ReqBodyInvalid, "/"+name, "is there more than once")
		}
	}
	switch grant := params.Get("grant_type"); {
	case grant == "":
		add(contract.ReqBodyInvalid, "/grant_type", "is missing: it has to be "+clientCredentials)
	case flows[grant] != "":
		add(contract.ReqBodyInvalid, "/grant_type", "asks for "+flows[grant]+", which the harness does not have: "+onlyClientCredentials)
	case grant != clientCredentials:
		add(contract.ReqBodyInvalid, "/grant_type", "must be "+clientCredentials)
	}
	out = append(out, checkTokenClient(req, params, call)...)
	if len(call.Scopes) > 0 {
		asked := strings.Fields(params.Get("scope"))
		if len(asked) == 0 {
			add(contract.ReqBodyInvalid, "/scope", "is missing, and oauth2 in "+contract.ConfigFile+" says that the vendor wants one")
		} else if slices.ContainsFunc(asked, func(one string) bool { return !slices.Contains(call.Scopes, one) }) {
			add(contract.ReqBodyInvalid, "/scope", "has one that oauth2 in "+contract.ConfigFile+" does not list")
		}
	}
	if call.Audience != "" && params.Get("audience") != call.Audience {
		add(contract.ReqBodyInvalid, "/audience", "is not the one that oauth2 in "+contract.ConfigFile+" says")
	}
	return out
}

// twoCredentials ends what is said of a request that has the client's id and secret in more than one place.
const twoCredentials = "and RFC 6749 allows one of the two"

func checkTokenClient(req *Request, params url.Values, call *contract.TokenCall) []Finding {
	shape := func(at, rule string) []Finding {
		return []Finding{{Kind: contract.ReqAuthShape, At: at, Rule: rule}}
	}
	const inHeader, inBody = "header/authorization", "/client_secret"
	takes := func(place string) bool { return slices.Contains(call.ClientAuth, place) }
	if params.Has("client_assertion") || params.Has("client_assertion_type") {
		return shape("/client_assertion", "is a signed assertion, which the harness does not have: "+onlyClientCredentials)
	}
	there, secret := strings.TrimSpace(req.Header.Get(authorization)) != "", params.Get("client_secret")
	switch {
	case len(req.Header.Values(authorization)) > 1:
		return shape(inHeader, "is there more than once, "+twoCredentials)
	case there && secret != "":
		return shape(inBody, "is in the body, Authorization has a credential too, "+twoCredentials)
	case there && !takes(contract.InHeader):
		return shape(inHeader, "has a credential, and the vendor takes the client's id and secret in the body only, as clientAuth in "+contract.ConfigFile+" says. In golang.org/x/oauth2 that is AuthStyleInParams")
	case there:
		scheme, value := Authorization(req.Header)
		id, password, ok := basic(scheme, value)
		switch {
		case !ok:
			return shape(inHeader, "is not Basic with the client's id and secret")
		case id == "" || password == "":
			return shape(inHeader, "lacks the client's id or its secret")
		case params.Get("client_id") != "" && params.Get("client_id") != plain(id):
			return shape("/client_id", "is not the one in Authorization, "+twoCredentials)
		}
	case secret == "" && params.Get("client_id") == "":
		return shape(map[bool]string{true: inHeader, false: inBody}[takes(contract.InHeader)], "is missing, so the request has neither the client's id nor its secret")
	case !takes(contract.InBody):
		return shape(inBody, "is in the body, and the vendor takes the client's id and secret in Authorization only, as clientAuth in "+contract.ConfigFile+" says. In golang.org/x/oauth2 that is AuthStyleInHeader")
	case secret == "":
		return shape(inBody, "is missing")
	case params.Get("client_id") == "":
		return shape("/client_id", "is missing")
	}
	return nil
}

// TokenError turns what is wrong with a token request into the vendor's answer: a status and an error of RFC 6749,
// 5.2. An empty code means that nothing is wrong.
func TokenError(findings []Finding) (status int, code, description string) {
	rank := []string{"invalid_request", "unsupported_grant_type", "invalid_client", "invalid_scope"}
	best := len(rank)
	for _, f := range findings {
		var is string
		switch f.Kind {
		case contract.ReqAuthShape:
			is = "invalid_client"
			// 5.2 has these with what is malformed: more than one way to say who the client is, and one that 2.3.1 forbids.
			if strings.HasSuffix(f.Rule, twoCredentials) || strings.HasPrefix(f.At, "query/") {
				is = "invalid_request"
			}
		case contract.ReqBodyInvalid, contract.ReqContentType, contract.ReqParamInvalid, contract.ReqParamMissing, contract.ReqHeaderMissing:
			is = "invalid_request"
			if f.At == "/scope" {
				is = "invalid_scope"
			} else if f.At == "/grant_type" && !strings.HasPrefix(f.Rule, "is missing") {
				is = "unsupported_grant_type"
			}
		default: // such as a field that the vendor does not declare: the vendor would ignore it
			continue
		}
		if i := slices.Index(rank, is); i < best {
			best, description = i, strings.TrimPrefix(f.At, "/")+" "+f.Rule
		}
	}
	if best == len(rank) {
		return 0, "", ""
	}
	if code = rank[best]; code == "invalid_client" {
		return http.StatusUnauthorized, code, description
	}
	return http.StatusBadRequest, code, description
}

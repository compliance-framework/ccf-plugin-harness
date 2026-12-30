package contract

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

// Most vendors serve the address at which a client gets its token on a host of its own, and leave it out of their
// specifications. The harness has a small one for it then, which takes part like every other: in the host map, in the
// checks of both sides and in the reports.
const (
	TokenSpec      = "oauth2"       // the id of that specification
	TokenOperation = "oauth2/token" // and of its operation
)

// How a client sends its id and its secret.
const (
	InHeader = "header" // as the user and the password of Basic
	InBody   = "body"   // as client_id and client_secret
)

const defaultTokenLife = 3600 // seconds

// OAuth2 says how a client of the auth oauth2-client-credentials gets its token (RFC 6749, 4.4).
type OAuth2 struct {
	TokenURL   string   `json:"tokenUrl,omitempty" rule:"url" doc:"The vendor's token address, such as https://auth.vendor.example/oauth/token. It is left out where the specification says it, and where the plan names the operation as exchange"`
	ClientAuth []string `json:"clientAuth,omitempty" list:"nonempty unique" enum:"header|body" doc:"How the vendor takes the client's id and secret: header is Basic, and body is client_id and client_secret (default: both)"`
	Bodies     []string `json:"bodies,omitempty" list:"nonempty unique" enum:"form|json" doc:"How the vendor takes the body (default: form). With exchange the specification says it"`
	Scopes     []string `json:"scopes,omitempty" list:"nonempty unique" rule:"text" doc:"For a vendor that wants a scope: those that a client can ask for. Each request has to have one or more of them, and no other"`
	Audience   string   `json:"audience,omitempty" rule:"text" doc:"For a vendor that wants an audience: the one that each request has to have"`
	ExpiresIn  int      `json:"expiresIn,omitempty" min:"1" max:"31536000" doc:"How many seconds a token is good for (default: 3600)"`
}

// TokenCall is the call with which a client turns its id and its secret into a token.
type TokenCall struct {
	OAuth2        // with its defaults
	Op     string // the operation
	Path   string // at the proxy's address
}

func (o OAuth2) check(p *problems) {
	const at = "oauth2"
	if o.TokenURL == "" {
		return
	}
	if _, _, err := tokenAddress(o.TokenURL); err != nil {
		p.add(at+".tokenUrl", "%v", err)
	}
}

// tokenAddress takes a token address apart.
func tokenAddress(address string) (host, path string, err error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" || !shape.Accepts("host", u.Host) || len(u.Path) < 2 || !shape.Accepts("path", u.EscapedPath()) {
		return "", "", fmt.Errorf("must be an address such as https://auth.vendor.example/oauth/token, without a port and a query")
	}
	if own := "/" + strings.SplitN(u.Path, "/", 3)[1]; own == "/_emu" || own == "/_harness" {
		return "", "", fmt.Errorf("%s is the harness's own", own)
	}
	return u.Host, u.Path, nil
}

// IsTokenURL tells whether oauth2.tokenUrl can have an address.
func IsTokenURL(address string) bool {
	_, _, err := tokenAddress(address)
	return err == nil
}

// addTokenEndpoint gives a folder the specification of its token address, when none of the vendor's has it.
func (f *Folder) addTokenEndpoint() error {
	if !slices.Contains(f.Scope.Auth, AuthOAuth2) || f.Scope.Requests.TokenExchange[AuthOAuth2] != "" {
		return nil
	}
	address := f.Config.OAuth2.TokenURL
	if address == "" {
		if len(f.Scope.Operations) == 0 { // the first issue of an emulator only sets up its folder
			return nil
		}
		var found []string
		for _, id := range slices.Sorted(maps.Keys(f.Specs)) {
			if f.Specs[id].Format == FormatOpenAPI {
				found = append(found, TokenURLs(f.Specs[id].SubsetData)...)
			}
		}
		slices.Sort(found)
		if found = slices.Compact(found); len(found) != 1 {
			return &MismatchError{[]string{ConfigFile + ": " + NoTokenURL}}
		}
		address = found[0]
	}
	return f.addTokenSpec("oauth2.tokenUrl", address, "RFC 6749", "client credentials", f.Config.OAuth2.withDefaults().Bodies, AuthOAuth2)
}

// addTokenSpec adds the harness's own specification of a token address. setting is where harness.yaml has the address,
// and kind is the auth whose exchange it is.
func (f *Folder) addTokenSpec(setting, address, rfc, flow string, bodies []string, kind string) error {
	refuse := func(format string, args ...any) error {
		return &MismatchError{[]string{fmt.Sprintf(format, args...)}}
	}
	host, path, err := tokenAddress(address)
	if err != nil { // the one in harness.yaml was looked at when it was read
		return refuse("%s: the specification's tokenUrl %v", ConfigFile, err)
	}
	if f.Specs[TokenSpec] != nil {
		return refuse("%s: the id %s is the harness's own here: give that specification another one", LockFile, TokenSpec)
	}
	for _, r := range f.Config.Routes {
		if r.EndpointPrefix+r.BasePath+r.Path == path {
			return refuse("%s: the route of %s has the path of %s: give it an endpointPrefix", ConfigFile, r.Spec, setting)
		}
		if spec := f.Specs[r.Spec]; spec != nil {
			for _, op := range spec.Index.Operations {
				if op.Method == http.MethodPost && r.EndpointPrefix+r.BasePath+op.Path == path && r.LeadsTo(op.Path) {
					if kind != AuthOAuth2 {
						return refuse("%s: %s of %s has the path of %s too: give the route an endpointPrefix", ConfigFile, op.ID, r.Spec, setting)
					}
					return refuse("%s: %s of %s has the path of oauth2.tokenUrl too. When it is the operation that gives the token, name it as exchange in the plan's auth, and leave tokenUrl out; if not, give the route an endpointPrefix", ConfigFile, op.ID, r.Spec)
				}
			}
		}
	}
	data, err := tokenDocument(path, rfc+", "+flow, bodies)
	if err != nil {
		return err
	}
	f.Specs[TokenSpec] = &Spec{LockedSpec: LockedSpec{ID: TokenSpec, Format: FormatOpenAPI, Subset: LockedFile{Path: rfc}}, SubsetData: data,
		Index: &Index{Format: FormatOpenAPI, Operations: []IndexOperation{{ID: TokenOperation, Method: http.MethodPost, Path: path}}}}
	scope := *f.Scope
	f.Scope = &scope
	scope.Operations = append(slices.Clone(scope.Operations), ScopeOperation{ID: TokenOperation, Spec: TokenSpec, Use: UseAuth, Docs: address, Pagination: PaginationNone, Errors: []int{}})
	scope.Requests.TokenExchange = map[string]string{kind: TokenOperation}
	maps.Copy(scope.Requests.TokenExchange, f.Written.Requests.TokenExchange)
	f.Config.Routes = append(f.Config.Routes, Route{Spec: TokenSpec, Hosts: []string{host}, Path: path})
	if f.Config.ErrorEnvelopes == nil {
		f.Config.ErrorEnvelopes = map[string]SpecEnvelope{}
	}
	f.Config.ErrorEnvelopes[TokenSpec] = SpecEnvelope{Schema: schemaPointer + "error", Template: map[string]any{"error": "server_error", "error_description": "{{.Message}}"}} // ErrorBody goes by the status
	return nil
}

// TokenErrorCode is the error of RFC 6749, 5.2, that a status stands for when nothing says more. A client that gets
// server_error can try again, and one with a wrong secret must not.
func TokenErrorCode(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "invalid_client"
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return "invalid_request"
	}
	return "server_error"
}

// NoTokenURL says what to do about a plan whose token address nobody knows.
const NoTokenURL = "the scope has the auth " + AuthOAuth2 + ", and nothing says where the vendor gives out its tokens: name the address under oauth2 in " + ConfigFile + ", such as { tokenUrl: \"https://auth.vendor.example/oauth/token\" }, or the operation as exchange in the plan's auth when the specification has it"

// TokenURLToWrite is what harness init emulator writes when nobody says where the vendor gives out its tokens. The files
// can be read with it, so that the rest can be built, and nothing runs. guessedTokenURL is what it wrote before.
const (
	TokenURLToWrite = "https://write-the-token-address-of-the-vendor.invalid/here"
	guessedTokenURL = "https://auth.example.com/oauth/token"
)

// ToWrite tells what a person still has to write before an emulator can run with this folder.
func (f *Folder) ToWrite() error {
	for name := range f.Config.APIKeyHeaders {
		if http.CanonicalHeaderKey(name) == KeyHeaderToWrite {
			return &MismatchError{[]string{fmt.Sprintf("%s: apiKeyHeaders still has what harness init emulator wrote: look into the vendor's documentation for the header of the API key, and write it there with what stands before the key, such as { X-Api-Key: \"\" } or { Authorization: \"SSWS \" }, or write apiKeyParams: [api_key] in its place for a key in the query", ConfigFile)}}
		}
	}
	if u := f.Config.OAuth2.TokenURL; u == TokenURLToWrite || u == guessedTokenURL {
		return &MismatchError{[]string{fmt.Sprintf("%s: oauth2.tokenUrl is still what harness init emulator wrote: look into the vendor's documentation for the address that gives a token for client credentials, and write it there", ConfigFile)}}
	}
	if own := f.Config.JWTBearer; own != nil && own.TokenURL == TokenURLToWrite {
		return &MismatchError{[]string{fmt.Sprintf("%s: jwtBearer.tokenUrl is still what harness init emulator wrote: look into the vendor's documentation for the address that gives a token for a signed JWT, and write it there, or leave it out with uses: [bearer]", ConfigFile)}}
	}
	return nil
}

// TokenFlow is an address that gives tokens in a flow of OAuth 2.0.
type TokenFlow struct{ Flow, URL string }

// TokenURLs reads from an OpenAPI document where a client gets a token for client credentials.
func TokenURLs(document []byte) []string {
	var doc struct {
		Components struct {
			SecuritySchemes map[string]struct {
				Flows struct {
					ClientCredentials struct{ TokenURL string }
				}
			}
		}
	}
	if json.Unmarshal(document, &doc) != nil {
		return nil
	}
	var out []string
	for _, scheme := range doc.Components.SecuritySchemes {
		if u := scheme.Flows.ClientCredentials.TokenURL; strings.HasPrefix(u, "https://") {
			out = append(out, u)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (o OAuth2) withDefaults() OAuth2 {
	if o.ClientAuth == nil {
		o.ClientAuth = []string{InHeader, InBody}
	}
	if o.Bodies == nil {
		o.Bodies = []string{"form"}
	}
	if o.ExpiresIn == 0 {
		o.ExpiresIn = defaultTokenLife
	}
	return o
}

// tokenCall finds the operation that gives the tokens; nil when the scope has none.
func (f *Folder) tokenCall() (*TokenCall, error) {
	id := f.Scope.Requests.TokenExchange[AuthOAuth2]
	if id == "" {
		return nil, nil
	}
	refuse := func(format string, args ...any) (*TokenCall, error) {
		return nil, &MismatchError{[]string{fmt.Sprintf(format, args...)}}
	}
	own := id == TokenOperation
	if o := f.Config.OAuth2; !own && (o.TokenURL != "" || o.Bodies != nil) {
		return refuse("%s: oauth2 has tokenUrl or bodies, and the plan names %s for the token: its specification says both", ConfigFile, id)
	}
	scoped, _ := f.Scope.Operation(id)
	op, ok := f.Specs[scoped.Spec].Index.Operation(id)
	switch {
	case !ok || op.Method != http.MethodPost:
		return refuse("%s: %s cannot give a token for client credentials: RFC 6749 wants a POST", ScopeFile, id)
	case strings.Contains(op.Path, "{"):
		return refuse("%s: the path of %s has a parameter, and a token address has none: leave exchange out of the plan's auth, and name the address under oauth2.tokenUrl in %s", ScopeFile, id, ConfigFile)
	}
	for _, r := range f.Config.Routes { // check has seen to it that one leads there
		if r.Spec == scoped.Spec && r.LeadsTo(op.Path) {
			return &TokenCall{OAuth2: f.Config.OAuth2.withDefaults(), Op: id, Path: r.EndpointPrefix + r.BasePath + op.Path}, nil
		}
	}
	return nil, nil
}

// tokenDocument is the specification of a token address, as RFC 6749 has it in 4.4.2, 5.1 and 5.2. What a request
// has to have is not in it, because codec.CheckTokenRequest looks at that, for a vendor's own operation too.
func tokenDocument(path, title string, bodies []string) ([]byte, error) {
	type object = map[string]any
	text := object{"type": "string"}
	content := object{}
	for _, body := range bodies {
		content[map[string]string{"form": "application/x-www-form-urlencoded", "json": "application/json"}[body]] = object{"schema": object{"type": "object", "additionalProperties": true}}
	}
	answer := func(schema string) object {
		return object{"description": schema, "content": object{"application/json": object{"schema": object{"$ref": schemaPointer + schema}}}}
	}
	return JSON(object{
		"openapi": "3.0.3", "info": object{"title": title, "version": "1"},
		"paths": object{path: object{"post": object{
			"operationId": TokenOperation, "requestBody": object{"required": true, "content": content},
			"responses": object{"200": answer("token"), "400": answer("error"), "401": answer("error")},
		}}},
		"components": object{"schemas": object{
			"token": object{"type": "object", "required": []string{"access_token", "expires_in", "token_type"},
				"properties": object{"access_token": text, "token_type": text, "expires_in": object{"type": "integer", "minimum": 1}, "scope": text}},
			"error": object{"type": "object", "required": []string{"error"},
				"properties": object{"error": text, "error_description": text, "error_uri": text}},
		}},
	})
}

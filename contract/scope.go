package contract

import (
	"maps"
	"slices"
	"strings"
)

// Use says what an operation is for.
type Use string

// The uses.
const (
	UseRead Use = "read" // the plugin calls it to collect
	UseAuth Use = "auth" // a credential exchange
	UseSeed Use = "seed" // the vendor's own write operation, for a scenario to reach a state
)

// Uses lists the uses in the order of the reports.
func Uses() []Use { return []Use{UseRead, UseAuth, UseSeed} }

// The kinds of pagination.
const (
	PaginationNone       = "none"
	PaginationLink       = "link-header"
	PaginationCursor     = "cursor-param"
	PaginationPage       = "page-param"
	PaginationConnection = "graphql-connection"
)

// The kinds of auth that the harness has. A plan can name others.
const (
	AuthPAT       = "pat"
	AuthBearer    = "bearer"
	AuthGitHubApp = "github-app"
	AuthBasic     = "basic"
	AuthAPIKey    = "api-key"
	AuthOAuth2    = "oauth2-client-credentials"
	AuthJWTBearer = "jwt-bearer" // a client that signs a JWT with its private key, as RFC 7523 has it
	AuthSigV4     = "sigv4"      // a client of AWS, which signs each request with its secret key
)

// authKinds are those that the harness has.
var authKinds = []string{AuthPAT, AuthBearer, AuthGitHubApp, AuthBasic, AuthAPIKey, AuthOAuth2, AuthJWTBearer, AuthSigV4}

// AuthSupported tells whether the harness has this kind of auth.
func AuthSupported(kind string) bool {
	return slices.Contains(authKinds, kind)
}

// The faults that a scope can list.
const (
	FaultRateLimit   = "rate-limit" // covers secondary-rate-limit too
	FaultServerError = "server-error"
)

// FaultDisconnect is a connection that ends without an answer. No scope lists it, since it has no status.
const FaultDisconnect = "disconnect"

// FaultQueryError is an answer of GraphQL with errors and the status 200. No scope lists it: any operation can end so.
const FaultQueryError = "query-error"

// Scope is emulator/scope.json: the part of the plugin's plan that the emulator needs, for the
// operations that the emulator has so far.
type Scope struct {
	APIVersion string           `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string           `json:"kind" enum:"EmulatorScope" doc:"What the file is"`
	Plugin     string           `json:"plugin" rule:"plugin" doc:"The plugin that the emulator is for"`
	Manifest   ScopeSource      `json:"manifest" doc:"The plan this was projected from"`
	Operations []ScopeOperation `json:"operations" doc:"What the emulator has to answer, as far as it is built"`
	Requests   ScopeRequests    `json:"requests" doc:"Operations whose requests are judged in a way of their own"`
	Auth       []string         `json:"auth" list:"unique" rule:"slug" doc:"The kinds of credential the emulator accepts: pat, bearer, github-app, basic, api-key, oauth2-client-credentials, jwt-bearer or sigv4. Empty: the vendor's server wants none, unless authPending has a kind"`
	// AuthPending keeps apart a server without sign-in and an emulator that grows issue by issue.
	AuthPending []string `json:"authPending,omitempty" list:"nonempty unique" rule:"slug" doc:"Only while auth is empty: the kinds of the plan that wait for the operation that gives their token. Until then the emulator takes a token of its own"`
	Faults      []string `json:"faults" list:"unique" enum:"rate-limit|server-error" doc:"The faults whose status counts as documented for every operation"`
}

// ScopeSource names a manifest.
type ScopeSource struct {
	Commit string `json:"commit" rule:"commit" doc:"Of the repo with the plan"`
	SHA256 string `json:"sha256" rule:"sha256" doc:"Of the scope.yaml"`
}

// ScopeRequests names the operations whose requests are judged in a way of their own.
type ScopeRequests struct {
	TokenExchange map[string]string `json:"tokenExchange,omitempty" keys:"slug" rule:"operation" doc:"By kind of auth, the operation that turns its credential into a token"`
}

// ScopeOperation is one operation of the scope.
type ScopeOperation struct {
	ID         string   `json:"id" rule:"operation" doc:"The operationId; for GraphQL, Query.<field> or Mutation.<field>; for protobuf, <package>.<Service>/<Method>; for smithy, the name of the operation"`
	Spec       string   `json:"spec" rule:"slug" doc:"The id of its specification in spec.lock"`
	Use        Use      `json:"use" enum:"read|auth|seed" doc:"read: the plugin calls it to collect. auth: it gives a token for a credential. seed: a write of the vendor's own API, which the plugin never calls"`
	Docs       string   `json:"docs" rule:"url" doc:"The vendor's page about it"`
	Pagination string   `json:"pagination" enum:"none|link-header|cursor-param|page-param|graphql-connection" doc:"How a client gets the next page: by the Link header, by a cursor or an id from the answer, by a number that it counts itself, or by the connections of GraphQL. none: nobody looks for one"`
	StopsEarly string   `json:"stopsEarly,omitempty" rule:"text" doc:"Why the plugin does not read every list of this operation to its end, such as: newest first, until older than 90 days. Then a next page that nobody asked for is a note with this reason, and no failure. Only with pages"`
	Fields     []string `json:"fields,omitempty" list:"nonempty unique" rule:"field" doc:"GraphQL only: each selected Type.field whose type is an object, an interface or a union"`
	Errors     []int    `json:"errors" list:"unique" min:"400" max:"599" doc:"Every error status the vendor documents, in the specification or in prose"`
}

// ParseScope reads a scope.json.
func ParseScope(name string, data []byte) (*Scope, error) { return parse[Scope](name, data) }

// IsGraphQL tells whether an operation's id is that of a GraphQL root field.
func IsGraphQL(id string) bool {
	return strings.HasPrefix(id, "Query.") || strings.HasPrefix(id, "Mutation.")
}

// Operation finds an operation by its id. A nil scope has none.
func (s *Scope) Operation(id string) (ScopeOperation, bool) {
	if s != nil {
		for _, op := range s.Operations {
			if op.ID == id {
				return op, true
			}
		}
	}
	return ScopeOperation{}, false
}

// checkStop wants a reason that says something, of an operation that has pages.
func (op ScopeOperation) checkStop(p *problems, at string) {
	switch {
	case op.StopsEarly == "":
	case strings.TrimSpace(op.StopsEarly) == "":
		p.add(at+".stopsEarly", "is empty: say why the plugin stops before the end of a list")
	case op.Pagination == PaginationNone:
		p.add(at+".stopsEarly", "%s has pagination: none, so nobody looks for a next page and there is nothing to stop before", op.ID)
	}
}

func (s *Scope) check() []Problem {
	var p problems
	byID := map[string]ScopeOperation{}
	for i, op := range s.Operations {
		at := indexed("operations", i)
		if _, twice := byID[op.ID]; twice {
			p.add(at+".id", "%s is there twice", op.ID)
		}
		byID[op.ID] = op
		op.checkStop(&p, at)
		if !IsGraphQL(op.ID) && (op.Fields != nil || op.Pagination == PaginationConnection) {
			p.add(at, "%s is not a GraphQL operation, so it has no fields and no connection", op.ID)
		}
	}
	for i, kind := range s.Auth {
		if !AuthSupported(kind) {
			p.add(indexed("auth", i), "the harness does not have the auth kind %s yet: it has %s", kind, strings.Join(authKinds, ", "))
		}
		if _, ok := s.Requests.TokenExchange[kind]; kind == AuthGitHubApp && !ok {
			p.add("requests.tokenExchange", "github-app needs the operation that gives it a token")
		}
	}
	if len(s.Auth) > 0 && len(s.AuthPending) > 0 {
		p.add("authPending", "it is there only while auth is empty")
	}
	exchanges := map[string]bool{}
	for _, kind := range slices.Sorted(maps.Keys(s.Requests.TokenExchange)) {
		at, id := "requests.tokenExchange."+kind, s.Requests.TokenExchange[kind]
		if kind != AuthGitHubApp && kind != AuthOAuth2 || !slices.Contains(s.Auth, kind) {
			p.add(at, "only %s and %s have a token exchange, and only when auth lists them", AuthGitHubApp, AuthOAuth2)
		}
		if op, ok := byID[id]; !ok || op.Use != UseAuth {
			p.add(at, "%s is not an operation with use: auth", id)
		}
		exchanges[id] = true
	}
	for i, op := range s.Operations {
		if op.Use == UseAuth && !exchanges[op.ID] {
			p.add(indexed("operations", i), "%s has use: auth and is no token exchange", op.ID)
		}
	}
	return p
}

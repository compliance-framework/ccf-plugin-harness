package contract

import (
	"maps"
	"slices"
	"strings"
)

// How a client with a private key uses it.
const (
	JWTAsToken   = "bearer" // the signed JWT is the token of a call
	JWTForGrant  = "grant"  // it is exchanged for a token (RFC 7523, 2.1)
	JWTForClient = "client" // it stands in the place of the client's secret (RFC 7523, 2.2)
)

// GoogleServiceAccount is the one form of a file with credentials that the harness writes.
const GoogleServiceAccount = "google-service-account"

// JWTBearer says how a client of the auth jwt-bearer signs in: it has a private key, and signs a JWT with it.
type JWTBearer struct {
	Uses            []string `json:"uses" list:"nonempty unique" enum:"bearer|grant|client" doc:"What the vendor takes the signed JWT for: bearer, as the token of a call; grant, in exchange for a token; client, in the place of the client's secret when it asks for a token"`
	TokenURL        string   `json:"tokenUrl,omitempty" rule:"url" doc:"For grant and client: the vendor's token address, such as https://oauth2.googleapis.com/token"`
	CredentialsFile string   `json:"credentialsFile,omitempty" enum:"google-service-account" doc:"The form of the file that a client reads its credentials from; left out, it gets the key alone, as PEM"`
}

// JWTCall is what the two sides need to judge such a client.
type JWTCall struct {
	JWTBearer
	Op        string   // the operation that gives a token for a JWT; empty when uses has bearer alone
	Path      string   // of it, at the proxy's address
	ExpiresIn int      // for how many seconds such a token is good
	Hosts     []string // of the vendor, by the host map: a JWT for a call can name one of them as its audience
}

// Takes tells whether the vendor takes a JWT for a use.
func (j JWTBearer) Takes(use string) bool { return slices.Contains(j.Uses, use) }

func (j JWTBearer) exchanges() bool { return j.Takes(JWTForGrant) || j.Takes(JWTForClient) }

func (j *JWTBearer) check(p *problems) {
	const at = "jwtBearer.tokenUrl"
	switch {
	case j == nil:
	case j.exchanges() && j.TokenURL == "":
		p.add(at, "is missing: with grant and client a client gets a token there")
	case !j.exchanges() && j.TokenURL != "":
		p.add(at, "belongs to grant and client, and uses has neither")
	case j.TokenURL != "":
		if _, _, err := tokenAddress(j.TokenURL); err != nil {
			p.add(at, "%v", err)
		}
	}
}

// addJWTEndpoint gives a folder the specification of the address where a JWT is exchanged for a token.
func (f *Folder) addJWTEndpoint() error {
	if !slices.Contains(f.Scope.Auth, AuthJWTBearer) {
		return nil
	}
	refuse := func(why string) error {
		return &MismatchError{[]string{ConfigFile + ": " + why}}
	}
	own := f.Config.JWTBearer
	switch {
	case own == nil && len(f.Scope.Operations) == 0: // the first issue of an emulator only sets up its folder
		return nil
	case own == nil:
		return refuse("jwtBearer is missing, and the scope has the auth " + AuthJWTBearer + ": say what the vendor takes the signed JWT for, such as { uses: [bearer] }")
	case !own.exchanges():
		return nil
	case slices.Contains(f.Scope.Auth, AuthOAuth2):
		return refuse("the scope has " + AuthOAuth2 + " beside " + AuthJWTBearer + " with a token address, and the harness has one address for tokens")
	}
	return f.addTokenSpec("jwtBearer.tokenUrl", own.TokenURL, "RFC 7523", "signed JWTs", []string{"form"}, AuthJWTBearer)
}

// jwtCall gathers what is known of the clients with a key; nil when there are none.
func (f *Folder) jwtCall() *JWTCall {
	own := f.Config.JWTBearer
	if own == nil || !slices.Contains(f.Scope.Auth, AuthJWTBearer) {
		return nil
	}
	out := &JWTCall{JWTBearer: *own, ExpiresIn: defaultTokenLife}
	for _, r := range f.Config.Routes {
		if r.Spec == TokenSpec && own.exchanges() {
			out.Op, out.Path = TokenOperation, r.Path
			continue
		}
		out.Hosts = append(out.Hosts, r.Hosts...)
	}
	slices.Sort(out.Hosts)
	out.Hosts = slices.Compact(out.Hosts)
	return out
}

// CredsJWT is a client with a private key. The key is in one of two files beside creds.json, by credentialsFile in
// harness.yaml.
type CredsJWT struct {
	ClientID        string `json:"clientId" rule:"text" doc:"What a JWT has to name in iss and sub"`
	KeyID           string `json:"keyId" rule:"text" doc:"The id of the client's key, for the kid of a JWT"`
	KeyFile         string `json:"keyFile,omitempty" doc:"The private key alone, as PEM"`
	CredentialsFile string `json:"credentialsFile,omitempty" doc:"A file with all of them, in the form that the vendor's client libraries read"`
}

// ClientPrefix starts the id of a client that is minted in the form of an address, where no _ can stand.
const ClientPrefix = "emu-"

func (c *CredsJWT) check(p *problems) {
	const at = "jwtBearer"
	if c == nil {
		return
	}
	if !strings.HasPrefix(c.ClientID, TokenPrefix) && !strings.HasPrefix(c.ClientID, ClientPrefix) {
		p.add(at+".clientId", "must start with %s or %s", TokenPrefix, ClientPrefix)
	}
	if (c.KeyFile == "") == (c.CredentialsFile == "") || !besideCreds(c.KeyFile+c.CredentialsFile) {
		p.add(at, "must have the name of one file beside creds.json, as keyFile or as credentialsFile")
	}
}

// The places of the key of a protobuf specification, which has no word for them: those of Google's API keys.
var protobufKeys = []Way{{Keys: []string{googleHeader}}, {Keys: []string{InQuery(googleParam)}}}

const googleHeader, googleParam = "X-Goog-Api-Key", "key"

// KeyOwner is the name that a key goes by. Places with one name have one key: a header and a parameter that are called the
// same, and the two places of Google's API key.
func KeyOwner(place string) string {
	if place == googleHeader {
		return googleParam
	}
	name, _ := KeyParam(place)
	return name
}

// protobufWays gives the ways to sign in to the methods of a specification with a key, over gRPC and over REST.
func (f *Folder) protobufWays(spec string) map[string][]Way {
	out := map[string][]Way{}
	for _, op := range f.Scope.Operations {
		if op.Spec == spec && slices.Contains(f.Scope.Auth, AuthAPIKey) {
			out[op.ID] = slices.Clone(protobufKeys)
		}
	}
	return out
}

// besideMessages gives the ways to sign in to the methods of protobuf specifications, and the operations of the others. It
// gives none when there are no others: then the places of harness.yaml are for these methods.
func (f *Folder) besideMessages() (ofMessages map[string][]Way, others []ScopeOperation) {
	ofMessages = map[string][]Way{}
	for _, op := range f.Scope.Operations {
		if spec := f.Specs[op.Spec]; spec == nil || spec.Format != FormatProtobuf {
			others = append(others, op)
		} else {
			maps.Copy(ofMessages, f.protobufWays(op.Spec))
		}
	}
	if others == nil {
		return nil, nil
	}
	return ofMessages, others
}

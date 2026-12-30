package proxy

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
)

// Credentials are what an emulator made for its clients. Nothing else may be presented to it.
type Credentials struct {
	contract.Creds
	KeyFile string // the path of the App's private key
	key     *rsa.PublicKey
	client  *rsa.PublicKey // of the client in JWT
	given   sync.Map       // the JWTs that the emulator's answers had
}

// ReadCredentials reads a creds.json and the key beside it. Its errors never hold what is in them.
func ReadCredentials(name string) (*Credentials, error) {
	dir := os.DirFS(filepath.Dir(name))
	data, err := files.Read(dir, filepath.Base(name))
	if err != nil {
		return nil, err
	}
	creds, err := contract.ParseCreds(name, data)
	if err != nil {
		return nil, err
	}
	out := &Credentials{Creds: *creds, KeyFile: filepath.Join(filepath.Dir(name), creds.App.KeyFile)}
	if data, err = files.Read(dir, creds.App.KeyFile); err != nil {
		return nil, err
	}
	if out.key, err = publicKey(data); err != nil {
		return nil, fmt.Errorf("%s: %w", out.KeyFile, err)
	}
	if creds.JWT != nil {
		if err := out.readClientKey(dir); err != nil {
			return nil, err
		}
	}
	return out, nil
}

var errNoKey = errors.New("is not the PEM of an RSA private key")

func publicKey(data []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errNoKey
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return &key.PublicKey, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := key.(*rsa.PrivateKey); ok {
			return &key.PublicKey, nil
		}
	}
	return nil, errNoKey
}

// foreign gives the places in a request where a credential stands that the emulator did not make. The rule
// is whose it is, and not which header carries it:
//
//   - in a header of the scope's auth, headers, and in a parameter that carries a key every value has to be the
//     emulator's;
//   - in any other header, in a cookie, in the query, in the path and in the body, a value fails only when it
//     has the shape of a well-known vendor's token. What an unknown value there is cannot be told.
//
// A value that the emulator made is never foreign, whatever it looks like: a signature can have such a shape. Where the
// vendor's clients sign a JWT, one of another key has such a shape too, see lookout.
//
// A nil receiver knows no key, so no JWT is the emulator's then.
func (c *Credentials) foreign(r *codec.Request, signIn contract.SignIn, headers []string) []string {
	var out []string
	h, rawQuery, real := codec.WithParams(r.Header, r.RawQuery, signIn), r.RawQuery, c.lookout(signIn)
	for _, name := range slices.Sorted(maps.Keys(h)) {
		isForeign := func(line string) bool {
			return real(line) || slices.ContainsFunc(binaries(name, line), real)
		}
		if slices.Contains(headers, name) {
			isForeign = func(line string) bool {
				// A real token is one also where nobody looks for it, such as the user beside a good password.
				all := codec.Credentials(http.Header{name: {line}}, []string{name})
				return slices.ContainsFunc(codec.Presented(signIn, name, line), func(one string) bool { return !c.own(one) }) || slices.ContainsFunc(all, real)
			}
		}
		if slices.ContainsFunc(h[name], isForeign) {
			out = append(out, codec.At(name))
		}
	}
	query, err := url.ParseQuery(rawQuery)
	for _, name := range slices.Sorted(maps.Keys(query)) {
		if at := "query/" + name; !slices.Contains(out, at) && (real(name) || slices.ContainsFunc(query[name], real)) {
			out = append(out, at) // the report masks a name that is a token
		}
	}
	if err != nil && (secret.Anywhere(c.withoutOwn(rawQuery)) || real(rawQuery)) && !slices.ContainsFunc(out, func(at string) bool { return strings.HasPrefix(at, "query/") }) {
		out = append(out, "query") // a part that cannot be read
	}
	if plain, err := url.PathUnescape(r.Path); real(r.Path) || err == nil && real(plain) {
		out = append(out, "path")
	}
	if bodyHolds(r, real) || bodyHolds(unzipped(r), real) {
		out = append(out, "body")
	}
	return out
}

// bodyHolds looks for a well-known token in a body, also behind the escapes of JSON and of a form.
func bodyHolds(r *codec.Request, real func(string) bool) bool {
	if real(string(r.Body)) {
		return true
	}
	var v any
	if json.Unmarshal(r.Body, &v) == nil {
		return real(fmt.Sprint(v))
	}
	form, err := url.QueryUnescape(string(r.Body))
	return err == nil && real(form)
}

// realToken tells whether a text has a well-known vendor's token in it, as it is or in base64.
func (c *Credentials) realToken(text string) bool {
	return c.hasReal(text) || secret.Inside(text, c.hasReal)
}

func (c *Credentials) hasReal(text string) bool {
	return secret.Found(text) && secret.Found(c.withoutOwn(text))
}

var ownShapes = regexp.MustCompile(contract.TokenPrefix + `[A-Za-z0-9_]+|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)

// withoutOwn takes out of a text what the emulator made.
func (c *Credentials) withoutOwn(text string) string {
	return ownShapes.ReplaceAllStringFunc(text, func(s string) string {
		if c.own(s) {
			return " "
		}
		return s
	})
}

// own tells whether the emulator made a credential: a token that it minted or issued, or a JWT that the key of its App or
// of its client signed.
func (c *Credentials) own(credential string) bool {
	if strings.HasPrefix(credential, contract.TokenPrefix) || c.isClientsOwn(credential) {
		return true
	}
	token, err := jwt.Parse(credential)
	return err == nil && c != nil && token.SignedBy(c.key)
}

// misplaced finds the emulator's own credentials where only they tell that something is wrong: those of the token address in
// a call of the API, and a key behind a word in Authorization where harness.yaml says that it stands there alone. By its form
// that is a token, when the plan has a kind for one.
func (c *Credentials) misplaced(req *codec.Request, op string, signIn contract.SignIn) []codec.Finding {
	const place = "Authorization"
	out := c.astray(req, op, signIn)
	scheme, _ := codec.Authorization(req.Header)
	if c == nil || c.Key(place) == "" || !codec.HasWord(req.Header, signIn) || scheme != "bearer" && scheme != "token" || !signIn.HasToken() {
		return out
	}
	if key, _ := codec.Key(req.Header, place, ""); key == c.Key(place) {
		out = append(out, codec.Finding{Kind: contract.ReqAuthShape, At: codec.At(place), Rule: codec.WordBeforeKey})
	}
	return out
}

// kind names the kind of auth of a credential that is not foreign.
func (c *Credentials) kind(req *codec.Request, op string, folder *contract.Folder) string {
	h := codec.WithParams(req.Header, req.RawQuery, folder.SignIn)
	scheme, value := codec.Authorization(h)
	user, password, _ := (&http.Request{Header: h}).BasicAuth()
	hasKey := func(name string) bool {
		key, ok := codec.Key(h, name, folder.SignIn.Keys[name])
		return ok && c != nil && key == c.Key(name) && key != ""
	}
	switch {
	case slices.ContainsFunc(folder.SignIn.Ways(op), func(way contract.Way) bool {
		return len(way.Keys) > 0 && !slices.ContainsFunc(way.Keys, func(name string) bool { return !hasKey(name) })
	}):
		return contract.AuthAPIKey
	case c != nil && c.Basic != nil && scheme == "basic" && user == c.Basic.User && (password == c.Basic.Password || folder.SignIn.Basic.IsSigned()):
		return contract.AuthBasic
	case c.isClient(op, folder.SignIn, req):
		return contract.AuthOAuth2
	case folder.SignIn.JWT != nil && c.isJWTClient(req, op, folder.SignIn):
		return contract.AuthJWTBearer
	case c == nil || scheme != "bearer" && scheme != "token" || strings.HasPrefix(value, contract.TokenPrefix+"bad_"):
		return ""
	case value == c.Token:
		return contract.AuthPAT
	case value == c.Bearer:
		return contract.AuthBearer
	}
	for _, token := range c.Actors {
		if value == token {
			return contract.AuthPAT
		}
	}
	if folder.Scope.Requests.TokenExchange[contract.AuthGitHubApp] != "" {
		return contract.AuthGitHubApp // the App's own JWT, or a token that its exchange gave
	}
	if folder.SignIn.Token != nil {
		return contract.AuthOAuth2 // a token that the token address gave
	}
	return ""
}

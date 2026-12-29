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
//   - in a header of the scope's auth, headers, every value has to be the emulator's;
//   - in any other header, in a cookie, in the query, in the path and in the body, a value fails only when it
//     has the shape of a well-known vendor's token. What an unknown value there is cannot be told.
//
// A value that the emulator made is never foreign, whatever it looks like: a signature can have such a shape.
//
// A nil receiver knows no key, so no JWT is the emulator's then.
func (c *Credentials) foreign(r *codec.Request, headers []string) []string {
	var out []string
	h, rawQuery := r.Header, r.RawQuery
	for _, name := range slices.Sorted(maps.Keys(h)) {
		isForeign := c.realToken
		if slices.Contains(headers, name) {
			isForeign = func(line string) bool {
				// A real token is one also where nobody looks for it, such as the user beside a good password.
				all := codec.Credentials(http.Header{name: {line}}, []string{name})
				return slices.ContainsFunc(codec.Presented(name, line), func(one string) bool { return !c.own(one) }) || slices.ContainsFunc(all, c.realToken)
			}
		}
		if slices.ContainsFunc(h[name], isForeign) {
			out = append(out, "header/"+strings.ToLower(name))
		}
	}
	query, err := url.ParseQuery(rawQuery)
	for _, name := range slices.Sorted(maps.Keys(query)) {
		if c.realToken(name) || slices.ContainsFunc(query[name], c.realToken) {
			out = append(out, "query/"+name) // the report masks a name that is a token
		}
	}
	if err != nil && secret.Anywhere(c.withoutOwn(rawQuery)) && !slices.ContainsFunc(out, func(at string) bool { return strings.HasPrefix(at, "query/") }) {
		out = append(out, "query") // a part that cannot be read
	}
	if plain, err := url.PathUnescape(r.Path); c.realToken(r.Path) || err == nil && c.realToken(plain) {
		out = append(out, "path")
	}
	if c.bodyHolds(r) {
		out = append(out, "body")
	}
	return out
}

// bodyHolds looks for a well-known token in a body, also behind the escapes of JSON and of a form.
func (c *Credentials) bodyHolds(r *codec.Request) bool {
	if c.realToken(string(r.Body)) {
		return true
	}
	var v any
	if json.Unmarshal(r.Body, &v) == nil {
		return c.realToken(fmt.Sprint(v))
	}
	form, err := url.QueryUnescape(string(r.Body))
	return err == nil && c.realToken(form)
}

// realToken tells whether a text has a well-known vendor's token in it.
func (c *Credentials) realToken(text string) bool {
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

// own tells whether the emulator made a credential: a token that it minted or issued, or a JWT that its App's
// key signed.
func (c *Credentials) own(credential string) bool {
	if strings.HasPrefix(credential, contract.TokenPrefix) {
		return true
	}
	token, err := jwt.Parse(credential)
	return err == nil && c != nil && token.SignedBy(c.key)
}

// kind names the kind of auth of a credential that is not foreign.
func (c *Credentials) kind(h http.Header, scope *contract.Scope) string {
	scheme, value := codec.Authorization(h)
	switch {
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
	if scope.Requests.TokenExchange[contract.AuthGitHubApp] != "" {
		return contract.AuthGitHubApp // the App's own JWT, or a token that its exchange gave
	}
	return ""
}

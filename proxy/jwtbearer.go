package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// readyForJWT tells why a proxy cannot judge the clients of jwt-bearer with these credentials. c can be nil.
func (c *Credentials) readyForJWT(signIn contract.SignIn) error {
	switch {
	case signIn.JWT == nil: // the folder has nothing yet
		return nil
	case c == nil:
		return errors.New("the scope has the auth " + contract.AuthJWTBearer + ", and without the creds.json of the emulator nobody knows its client's key: name the file with --creds")
	case c.JWT == nil || c.client == nil || (c.JWT.CredentialsFile != "") != (signIn.JWT.CredentialsFile != ""):
		return errors.New("creds.json has no client as jwtBearer in " + contract.ConfigFile + " says: the emulator was built from other files, so build it again")
	}
	return nil
}

// serviceAccount is what the harness reads of a file with credentials. Everything else in it stays as it is.
type serviceAccount struct {
	Email string `json:"client_email"`
	KeyID string `json:"private_key_id"`
	Key   string `json:"private_key"`
}

// readClientKey reads the public part of the client's key from the file beside creds.json that c.JWT names.
func (c *Credentials) readClientKey(dir fs.FS) error {
	name := c.JWT.KeyFile + c.JWT.CredentialsFile
	data, err := files.Read(dir, name)
	if err != nil {
		return err
	}
	if c.JWT.CredentialsFile != "" {
		var file serviceAccount
		if json.Unmarshal(data, &file) != nil || file.Email != c.JWT.ClientID || file.KeyID != c.JWT.KeyID {
			return fmt.Errorf("%s: is not the file of the client in creds.json", name)
		}
		data = []byte(file.Key)
	}
	if c.client, err = publicKey(data); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// WriteClientFile gives the path of what a client of jwt-bearer signs in with. A file with credentials is a copy in dir,
// which has to be private to the run, with the token address of this run: that of the one beside creds.json leads nowhere. A
// key alone has no address in it, so there is no second copy of it.
func (c *Credentials) WriteClientFile(dir, tokenURL string) (string, error) {
	if c == nil || c.JWT == nil {
		return "", errors.New("the emulator has no client that signs a JWT")
	}
	beside, err := filepath.Abs(filepath.Dir(c.KeyFile))
	if err != nil {
		return "", err
	}
	if c.JWT.CredentialsFile == "" {
		return filepath.Join(beside, c.JWT.KeyFile), nil
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return "", err
	}
	data, err := files.Read(os.DirFS(beside), c.JWT.CredentialsFile)
	if err != nil {
		return "", err
	}
	var file map[string]any
	if json.Unmarshal(data, &file) != nil || file == nil {
		return "", fmt.Errorf("%s: is no JSON object", c.JWT.CredentialsFile)
	}
	file["token_uri"] = tokenURL
	if data, err = contract.JSON(file); err != nil {
		return "", err
	}
	return filepath.Join(dir, c.JWT.CredentialsFile), files.Write(dir, c.JWT.CredentialsFile, data, 0o600)
}

// lookout gives the judge of a text that can stand anywhere in a request: it finds a well-known vendor's token, as it is or
// in base64. Where the clients sign a JWT it finds every JWT too that the emulator neither signed nor gave, whatever is wrong
// with it, because a client library puts one where nobody expects it. For other kinds of auth a JWT can be anything. c can be
// nil.
func (c *Credentials) lookout(signIn contract.SignIn) func(text string) bool {
	if !signIn.Has(contract.AuthJWTBearer) {
		return c.realToken
	}
	plain := func(text string) bool {
		return c.hasReal(text) || slices.ContainsFunc(jwt.Found(text), func(one string) bool { return !c.own(one) && !c.gave(one) })
	}
	return func(text string) bool { return plain(text) || secret.Inside(text, plain) }
}

// remember keeps the JWTs of an answer. A client that sends one back, such as the token of a page, has it from the emulator.
func (c *Credentials) remember(e *report.Exchange, resp *codec.Response, signIn contract.SignIn) {
	if c == nil || !signIn.Has(contract.AuthJWTBearer) {
		return
	}
	plain := func(text string) bool {
		for _, one := range jwt.Found(text) {
			c.given.Store(one, true)
		}
		return false
	}
	look := func(text string) bool { return plain(text) || secret.Inside(text, plain) }
	body := &codec.Request{Body: resp.Body}
	bodyHolds(body, look)
	bodyHolds(unzipped(body), look)
	if e.Viewer != nil { // a message can be compressed, or a letter of the next field hangs on to the JWT
		if _, seen := e.Viewer.View(e.Match.Op, e.Request, resp); seen != nil {
			bodyHolds(&codec.Request{Body: seen.Body}, look)
		}
	}
	for _, h := range []http.Header{resp.Header, resp.Trailer} {
		for name, lines := range h {
			for _, line := range lines {
				look(line)
				for _, one := range binaries(name, line) {
					look(one)
				}
			}
		}
	}
}

// gave tells whether the emulator gave a JWT in this run. It is not one of its credentials for that.
func (c *Credentials) gave(text string) bool {
	if c == nil {
		return false
	}
	_, ok := c.given.Load(text)
	return ok
}

// unzipped is a request with the body that a client compressed, or one without a body.
func unzipped(r *codec.Request) *codec.Request {
	out := &codec.Request{}
	if zipped, err := gzip.NewReader(bytes.NewReader(r.Body)); err == nil {
		out.Body, _ = io.ReadAll(io.LimitReader(zipped, maxRequest)) // what comes before an error is looked at too
	}
	return out
}

// isAssertionCall tells whether an operation gives a token for a signed JWT.
func isAssertionCall(op string, signIn contract.SignIn) bool {
	return signIn.JWT != nil && op != "" && op == signIn.JWT.Op
}

// isClientsOwn tells whether a credential is the id of the client with a key, or a JWT that its key signed. What such a
// JWT says does not matter here: a wrong one is wrong, and not from elsewhere.
func (c *Credentials) isClientsOwn(credential string) bool {
	return c != nil && c.JWT != nil && (credential == c.JWT.ClientID || jwt.Signed(credential, c.client))
}

// isJWTClient tells whether a request signs in with the client's key, or with a token that it got for a JWT. Nothing in the
// request is foreign then. c can be nil.
func (c *Credentials) isJWTClient(req *codec.Request, op string, signIn contract.SignIn) bool {
	if c == nil || c.JWT == nil {
		return false
	}
	if isAssertionCall(op, signIn) {
		text, _, _ := codec.Assertion(req)
		return jwt.Signed(text, c.client)
	}
	_, value := codec.Authorization(req.Header)
	if jwt.Signed(value, c.client) {
		return true
	}
	// Of another token only the emulator knows for what it gave it. An App gets one too, and then it is counted for the App.
	fixed := value == c.Token || value == c.Bearer || strings.HasPrefix(value, contract.TokenPrefix+"bad_")
	for _, actor := range c.actors() {
		fixed = fixed || value == actor
	}
	return strings.HasPrefix(value, contract.TokenPrefix) && !fixed && signIn.JWT.Op != "" && !signIn.Has(contract.AuthGitHubApp)
}

// astrayJWT finds what is wrong with the client's JWT and only the emulator's credentials tell: it names another client or
// key, or is out of its time. It finds one in a wrong place too. What the codec says of its form it does not say again. c
// can be nil.
func (c *Credentials) astrayJWT(req *codec.Request, op string, signIn contract.SignIn) []codec.Finding {
	if c == nil || c.JWT == nil {
		return nil
	}
	var out []codec.Finding
	add := func(at, rule string) {
		out = append(out, codec.Finding{Kind: contract.ReqAuthShape, At: at, Rule: rule})
	}
	_, text := codec.Authorization(req.Header)
	use, at, exchange := contract.JWTAsToken, "header/authorization", isAssertionCall(op, signIn)
	if exchange {
		text, use, at = codec.Assertion(req)
	}
	if t, err := codec.JudgeJWT(text, use, req.Base+req.Path, signIn.JWT); err == nil {
		if why := codec.CheckClient(t, c.JWT, time.Now()); why != "" {
			add(at, why)
		} else if !t.SignedBy(c.client) { // but with the key of the emulator's App, or it would be foreign
			add(at, "is not signed with the client's key")
		}
	}
	has := func(text string) bool {
		return slices.ContainsFunc(ownShapes.FindAllString(text, -1), func(one string) bool { return jwt.Signed(one, c.client) })
	}
	const rule = "has a JWT that the client signed, which belongs into Authorization, or to the token address"
	for name, lines := range req.Header {
		if name != "Authorization" && slices.ContainsFunc(lines, has) {
			add("header/"+strings.ToLower(name), rule)
		}
	}
	places := map[string]string{"query": req.RawQuery, "path": req.Path, "body": string(req.Body)}
	if exchange { // where the codec looks at each parameter
		places = nil
	}
	for at, text := range places {
		if has(text) {
			add(at, rule)
		}
	}
	return out
}

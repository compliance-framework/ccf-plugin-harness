package conformance

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

// jwtAuth is what a client of jwt-bearer signs in with. Its file is in the folder of the emulator's own, which goes at the
// end of the suite, and never among the reports.
func (d *driver[C]) jwtAuth() (Auth, error) {
	call, client := d.folder.SignIn.JWT, d.Creds.JWT
	if call == nil || client == nil { // the folder has nothing yet
		return Auth{Kind: contract.AuthJWTBearer}, nil
	}
	tokenURL := d.Proxy.URL() + call.Path
	out := Auth{Kind: contract.AuthJWTBearer, ClientID: client.ClientID, ClientKeyID: client.KeyID}
	if call.Op != "" {
		out.TokenURL = tokenURL
	}
	dir := filepath.Join(filepath.Dir(d.Creds.KeyFile), "client")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return out, err
	}
	file, err := d.Creds.WriteClientFile(dir, tokenURL)
	if client.CredentialsFile != "" {
		out.CredentialsFile = file
	} else {
		out.ClientKeyFile = file
	}
	return out, err
}

// takesJWTsOnly tells whether every token has to be a JWT that a client signed. The bad token that the suite puts in the
// place of one is found by its form then.
func (d *driver[C]) takesJWTsOnly() bool {
	s := d.folder.SignIn
	return s.JWT != nil && s.JWT.Op == "" && s.Token == nil && !s.TakesFixedTokens()
}

// signs tells whether somebody signs in with a key of its own.
func (a Auth) signs() bool { return a.CredentialsFile+a.ClientKeyFile != "" }

// sign makes a JWT without a client library, for the API when aud is empty.
func (a Auth) sign(aud string) (string, error) {
	data, err := os.ReadFile(a.CredentialsFile + a.ClientKeyFile)
	if err != nil {
		return "", err
	}
	if a.CredentialsFile != "" {
		var file struct {
			Key string `json:"private_key"`
		}
		if json.Unmarshal(data, &file) != nil {
			return "", ownError("the file with its key cannot be read")
		}
		data = []byte(file.Key)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", ownError("its key cannot be read")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, isRSA := parsed.(*rsa.PrivateKey)
	if err != nil || !isRSA {
		return "", ownError("its key cannot be read")
	}
	now := time.Now()
	return jwt.SignClaims(key, a.ClientKeyID, map[string]any{"iss": a.ClientID, "sub": a.ClientID, "aud": aud, "scope": "conformance", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
}

// signedCredential is what a call of a signing client has in Authorization: the JWT where the vendor takes that, and
// otherwise a token for it.
func (d *driver[C]) signedCredential(ctx context.Context, t *transport, auth Auth) (string, error) {
	if d.folder.SignIn.JWT.Takes(contract.JWTAsToken) {
		return auth.sign("")
	}
	return d.clientToken(ctx, t, auth)
}

// assertionRequest is a request for a token with a signed JWT, by the first use that the vendor has for one.
func (d *driver[C]) assertionRequest(ctx context.Context, auth Auth) (*http.Request, error) {
	assertion, err := auth.sign(auth.TokenURL)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	if !d.folder.SignIn.JWT.Takes(contract.JWTForGrant) {
		form = url.Values{"grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, auth.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", formType)
	return req, nil
}

// exchanged makes a call with a client of jwt-bearer, and sees to it that somebody asks the token address: a client that
// signs its calls, as one of gRPC does, never does it. Then the exchange is made without the client, and alone tells so.
func (d *driver[C]) exchanged(other string, params map[string]any, alone *atomic.Bool) func(context.Context, *caller) error {
	address := d.auth[contract.AuthJWTBearer].TokenURL
	return func(ctx context.Context, c *caller) error {
		if _, err := c.call(ctx, other, params); err != nil || slices.ContainsFunc(c.sent(), func(e exchange) bool { return strings.Split(e.sent.URL.String(), "?")[0] == address }) {
			return err
		}
		alone.Store(true)
		token, err := c.token(ctx)
		if err != nil {
			return err
		}
		return c.with(ctx, other, params, token)
	}
}

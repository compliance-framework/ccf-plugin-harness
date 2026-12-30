package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

// The files with the client's key, by credentialsFile in harness.yaml.
const (
	clientKeyFile      = "client-key.pem"
	serviceAccountFile = "service-account.json"
)

// noTokenURL is the token address in a file with credentials, whose form wants one. The vendor's own would lead a client to
// the vendor, and that of the proxy the emulator does not know. Whoever starts a proxy makes a copy with its address.
const noTokenURL = "https://token-address-of-the-proxy.invalid/"

// signingClient is a client with a private key.
type signingClient struct {
	contract.CredsJWT
	key *rsa.PrivateKey
}

// mintClient makes the client of jwt-bearer, with a key of its own.
func (i *Issuer) mintClient() error {
	if i.signIn.JWT == nil { // the folder has nothing yet
		return nil
	}
	id := make([]byte, 20) // Google's have as many
	if _, err := rand.Read(id); err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	i.signer = &signingClient{contract.CredsJWT{ClientID: mint(), KeyID: hex.EncodeToString(id), KeyFile: clientKeyFile}, key}
	if i.signIn.JWT.CredentialsFile == contract.GoogleServiceAccount {
		i.signer.ClientID = contract.ClientPrefix + strings.ToLower(rand.Text()[:8]) + "@example.iam.gserviceaccount.com"
		i.signer.KeyFile, i.signer.CredentialsFile = "", serviceAccountFile
	}
	return nil
}

// jwtClient is the client as creds.json has it; nil without jwt-bearer.
func (i *Issuer) jwtClient() *contract.CredsJWT {
	if i.signer == nil {
		return nil
	}
	out := i.signer.CredsJWT
	return &out
}

// file has the client's key, for the folder of creds.json, by the name that creds.json has. Only the user can read it.
func (c *signingClient) file() (files.Own, error) {
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		return files.Own{}, err
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if c.CredentialsFile == "" {
		return files.PEM(c.KeyFile, key, 0o600), nil
	}
	// What a client library reads. Nothing in it leads to a vendor.
	data, err := contract.JSON(serviceAccount{
		Type: "service_account", Project: "example", KeyID: c.KeyID, Key: string(key), Email: c.ClientID, ID: "100000000000000000001",
		TokenURL: noTokenURL, Universe: "googleapis.com",
	})
	return files.Own{Name: c.CredentialsFile, Data: data, Perm: 0o600, Known: isServiceAccount}, err
}

type serviceAccount struct {
	Type     string `json:"type"`
	Project  string `json:"project_id"`
	KeyID    string `json:"private_key_id"`
	Key      string `json:"private_key"`
	Email    string `json:"client_email"`
	ID       string `json:"client_id"`
	TokenURL string `json:"token_uri"`
	Universe string `json:"universe_domain"`
}

// isServiceAccount knows a file that an emulator made. A person's can be the only copy of a real key, and JSON has no place
// for a mark, so the sign is a token address that no vendor has.
func isServiceAccount(data []byte) bool {
	var have serviceAccount
	return json.Unmarshal(data, &have) == nil && have.TokenURL == noTokenURL && strings.HasPrefix(have.Email, contract.ClientPrefix)
}

// BadJWT is why a JWT is refused. It says nothing of what stands in it.
type BadJWT struct{ Why string }

func (e *BadJWT) Error() string { return "the signed JWT " + e.Why }

// judge tells whether a JWT is good for a use at a time of the client's clock. address is the token address as the client
// has it.
func (i *Issuer) judge(text, use, address string, wall time.Time) (*jwt.Token, error) {
	if i.signer == nil {
		return nil, &BadJWT{"is of a kind that the vendor does not take"}
	}
	t, err := codec.JudgeJWT(text, use, address, i.signIn.JWT)
	if err != nil {
		return nil, &BadJWT{err.Error()}
	}
	if !t.SignedBy(&i.signer.key.PublicKey) { // before anything is said of the claims' values
		return nil, &BadJWT{"is not signed with the client's key"}
	}
	if why := codec.CheckClient(t, &i.signer.CredsJWT, wall); why != "" {
		return nil, &BadJWT{why}
	}
	return t, nil
}

// authenticateJWT finds who a JWT in the place of a token comes from. isJWT is false for a token that is none, such as one
// that the token address gave. now is the time by which tokens run out, which a test can move on, and a client signs by the
// real one: a JWT ends as long after its first call as the client meant, by either.
func (i *Issuer) authenticateJWT(scheme, value string, now time.Time) (who Actor, isJWT bool, err error) {
	if !jwt.Is(value) {
		return Actor{}, false, nil
	}
	wall := i.wall()
	t, err := i.judge(value, contract.JWTAsToken, "", wall)
	if err != nil || scheme != "bearer" {
		return Actor{}, true, ErrBad
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	one, known := i.issued[value]
	if !known {
		one = issue{expires: now.Add(t.Expires.Sub(wall))}
		i.issued[value] = one
	}
	if !now.Before(one.expires) {
		return Actor{}, true, ErrBad
	}
	return one.actor, true, nil
}

// Exchange gives a token for the signed JWT of a client. use and address are those of the request.
func (i *Issuer) Exchange(assertion, use, address string, life time.Duration, now time.Time) (token string, err error) {
	if use == contract.JWTAsToken {
		return "", errors.New("a JWT for a call is exchanged for nothing")
	}
	if _, err := i.judge(assertion, use, address, i.wall()); err != nil {
		return "", err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	token = mint()
	i.issued[token] = issue{expires: now.Add(life)}
	return token, nil
}

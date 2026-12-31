// Package auth makes the credentials of an emulator and recognises them. They are made when it starts,
// and nothing outside of it takes them.
package auth

import (
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

// TokenLife is how long a token that an App gets is good.
const TokenLife = time.Hour

const (
	appID          = 1001
	installationID = 2001
	keyFile        = "app-key.pem"

	jwtLife   = 10 * time.Minute // the longest that a JWT may say
	clockSkew = time.Minute      // how far a client's clock may be ahead
)

// Actor is who a request comes from.
type Actor struct {
	Name        string            // of a scenario's actor; empty for one that may do everything
	Permissions map[string]string // by area; an area that is not there is not limited
}

var levels = map[string]int{"none": 0, "read": 1, "write": 2, "admin": 3}

// Can tells whether the actor may use an area at a level: read, write or admin.
func (a Actor) Can(area, level string) bool {
	have, limited := a.Permissions[area]
	need, known := levels[level]
	return known && (!limited || levels[have] >= need)
}

// Issuer has the credentials of one emulator. Its methods can be called at the same time.
type Issuer struct {
	signIn        contract.SignIn
	token, bearer string
	basic         *contract.CredsBasic // nil: the vendor has no such thing
	keys          map[string]string    // by header
	client        *contract.CredsOAuth2
	aws           *contract.CredsAWS // nil: the vendor's clients do not sign so
	key           *rsa.PrivateKey
	signer        *signingClient   // for jwt-bearer
	wall          func() time.Time // by which clients sign

	instance string

	mu     sync.Mutex
	actors map[string]Actor  // by token
	names  map[string]string // the token of each actor, which stays the same over resets
	issued map[string]issue
}

// issue is a token that a client got for its other credentials.
type issue struct {
	actor   Actor
	expires time.Time
}

// NewIssuer makes a set of credentials for the ways to sign in that a vendor has.
func NewIssuer(signIn contract.SignIn) (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	i := &Issuer{signIn: signIn, instance: rand.Text()[:12], token: mint(), bearer: mint(), key: key, wall: time.Now, keys: map[string]string{}, actors: map[string]Actor{}, names: map[string]string{}, issued: map[string]issue{}}
	byName := map[string]string{} // a header and a parameter can have one name, and then they have one key
	for name := range signIn.Keys {
		variable := contract.EmuKeyName(contract.KeyOwner(name))
		byName[variable] = cmp.Or(byName[variable], mint())
		i.keys[name] = byName[variable]
	}
	if signIn.Token != nil {
		i.client = &contract.CredsOAuth2{ClientID: mint(), ClientSecret: mint()}
	}
	if signIn.Has(contract.AuthJWTBearer) {
		if err := i.mintClient(); err != nil {
			return nil, err
		}
	}
	if signIn.Has(contract.AuthSigV4) {
		i.aws = mintAWS()
	}
	if signIn.Has(contract.AuthBasic) {
		// Some vendors take only an address as the user.
		if i.basic = (&contract.CredsBasic{User: mint() + "@example.com", Password: mint()}); signIn.Basic.KeyAs != "" {
			i.basic = &contract.CredsBasic{User: mint(), Password: signIn.Basic.Password}
		} else if signIn.Basic.IsSigned() { // the password is what a client signs with
			i.basic.User = mint()
		}
	}
	return i, nil
}

func mint() string { return contract.TokenPrefix + rand.Text() + rand.Text()[:6] }

// Forget takes back the tokens that the exchange gave.
func (i *Issuer) Forget() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.issued = map[string]issue{}
}

// SetActors takes the actors of a scenario in the place of those before.
func (i *Issuer) SetActors(actors []contract.ScenarioActor) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.actors = map[string]Actor{}
	for _, a := range actors {
		if i.names[a.Token] == "" {
			i.names[a.Token] = mint()
		}
		i.actors[i.names[a.Token]] = Actor{Name: a.Token, Permissions: a.Permissions}
	}
}

// Creds lists the credentials, as creds.json has them.
func (i *Issuer) Creds() contract.Creds {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := contract.Creds{Instance: i.instance, Token: i.token, Bearer: i.bearer, App: contract.CredsApp{ID: appID, InstallationID: installationID, KeyFile: keyFile}, Basic: i.basic, OAuth2: i.client, JWT: i.jwtClient(), AWS: i.aws, Keys: map[string]string{}, Actors: map[string]string{}}
	for name, key := range i.keys {
		if param, inQuery := contract.KeyParam(name); inQuery {
			if out.Params == nil {
				out.Params = map[string]string{}
			}
			out.Params[param] = key
		} else {
			out.Keys[name] = key
		}
	}
	for token, a := range i.actors {
		out.Actors[a.Name] = token
	}
	return out
}

// Write puts creds.json at a path, and the App's private key beside it. Only the user can read them. It replaces those of
// an emulator that ran before, and no other file. One that is as it should be stays: an emulator writes them at every reset.
func (i *Issuer) Write(name string) error {
	data, err := contract.JSON(i.Creds())
	if err != nil {
		return err
	}
	dir := filepath.Dir(name)
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(i.key)})
	own := []files.Own{files.PEM(keyFile, key, 0o600)}
	if i.signer != nil {
		client, err := i.signer.file()
		if err != nil {
			return err
		}
		own = append(own, client)
	}
	own = append(own, files.Own{Name: filepath.Base(name), Data: data, Perm: 0o600, Known: isCreds}) // the last one, because readers wait for it
	err = files.Replace(dir, own...)
	if _, foreign := errors.AsType[*files.ForeignError](err); foreign {
		return fmt.Errorf("%w. Give another folder with --creds-out, or move the file away", err)
	}
	return err
}

// RemoveOld takes away what an emulator that ran before wrote for a path of creds.json. An emulator does it before anything
// else, so that whoever waits for the file gets the new one. A file of somebody else stays, and Write refuses it.
func RemoveOld(name string) error {
	dir := filepath.Dir(name)
	return errors.Join( // the first one is the one that others wait for
		files.RemoveKnown(dir, filepath.Base(name), isCreds),
		files.RemoveKnown(dir, keyFile, files.HasMark),
		files.RemoveKnown(dir, clientKeyFile, files.HasMark),
		files.RemoveKnown(dir, serviceAccountFile, isServiceAccount))
}

// isCreds knows the credentials of an emulator: nobody else has a token that the kit made.
func isCreds(data []byte) bool {
	creds, err := contract.ParseCreds("creds.json", data)
	return err == nil && strings.HasPrefix(creds.Token, contract.TokenPrefix)
}

// ErrMissing and ErrBad are why a request is refused.
var (
	ErrMissing = errors.New("Requires authentication") //nolint:staticcheck // the client reads it as the vendor writes it
	ErrBad     = errors.New("Bad credentials")         //nolint:staticcheck
)

// Authenticate finds who a request to an operation comes from. It takes only what the scope lists, and all of what one
// way to sign in has. Where the scope wants no credential nobody looks at one. h comes from codec.WithParams.
func (i *Issuer) Authenticate(h http.Header, op string, now time.Time) (Actor, error) {
	if i.signIn.None {
		return Actor{}, nil
	}
	why := ErrMissing
	for _, way := range codec.Ways(h, i.signIn, op) {
		who, err := i.by(way, h, now)
		if err == nil {
			return who, nil
		}
		if errors.Is(err, ErrBad) {
			why = err
		}
	}
	return Actor{}, why
}

func (i *Issuer) by(way contract.Way, h http.Header, now time.Time) (Actor, error) {
	if way.Signed { // AuthenticateSigned wants the whole request
		return Actor{}, ErrMissing
	}
	var who Actor
	parts := []func() (Actor, error){}
	if way.Keys != nil {
		parts = append(parts, func() (Actor, error) { return i.authenticateKeys(h, way.Keys) })
	}
	if way.Token {
		parts = append(parts, func() (Actor, error) { return i.authenticateToken(h, now) })
	}
	if way.Basic {
		parts = append(parts, func() (Actor, error) { return i.authenticateBasic(h) })
	}
	for _, part := range parts {
		one, err := part()
		if err != nil {
			return Actor{}, err
		}
		if one.Name != "" {
			who = one
		}
	}
	return who, nil
}

// authenticateToken does not take the App's JWT, which is only good for the exchange.
func (i *Issuer) authenticateToken(h http.Header, now time.Time) (Actor, error) {
	scheme, value := codec.Authorization(h)
	if scheme+value == "" {
		return Actor{}, ErrMissing
	}
	if scheme != "bearer" && scheme != "token" {
		return Actor{}, ErrBad
	}
	if i.signIn.JWT != nil {
		if who, isJWT, err := i.authenticateJWT(scheme, value, now); isJWT {
			return who, err
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if a, ok := i.actors[value]; ok && i.signIn.TakesFixedTokens() {
		return a, nil
	}
	if one, ok := i.issued[value]; ok && now.Before(one.expires) {
		return one.actor, nil
	}
	if i.signIn.TakesFixedTokens() && (value == i.token || value == i.bearer) {
		return Actor{}, nil
	}
	return Actor{}, ErrBad
}

// authenticateKeys wants every key. An actor's token can stand in the place of one.
func (i *Issuer) authenticateKeys(h http.Header, names []string) (Actor, error) {
	if !slices.ContainsFunc(names, func(name string) bool { return h.Get(name) != "" }) {
		return Actor{}, ErrMissing
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	var who Actor
	for _, name := range names {
		key, ok := codec.Key(h, name, i.signIn.Keys[name])
		ok = ok && (name != "Authorization" || !codec.HasWord(h, i.signIn))
		if a, isActor := i.actors[key]; ok && isActor {
			who = a
		} else if !ok || key != i.keys[name] {
			return Actor{}, ErrBad
		}
	}
	return who, nil
}

func (i *Issuer) authenticateBasic(h http.Header) (Actor, error) {
	if h.Get("Authorization") == "" {
		return Actor{}, ErrMissing
	}
	user, password, ok := (&http.Request{Header: h}).BasicAuth()
	i.mu.Lock()
	defer i.mu.Unlock()
	if a, isActor := i.actors[user]; ok && isActor && i.signIn.Basic.KeyAs != "" && password == i.basic.Password {
		return a, nil
	}
	if i.signIn.Basic.IsSigned() {
		a, isActor := i.actors[user]
		if !ok || password == "" || !isActor && user != i.basic.User {
			return Actor{}, ErrBad
		}
		return a, nil
	}
	if a, isActor := i.actors[password]; ok && isActor && user == i.basic.User {
		return a, nil
	}
	if !ok || user != i.basic.User || password != i.basic.Password {
		return Actor{}, ErrBad
	}
	return Actor{}, nil
}

// AuthenticateApp takes the App's JWT, as the token exchange wants it.
func (i *Issuer) AuthenticateApp(h http.Header, now time.Time) error {
	scheme, value := codec.Authorization(h)
	if scheme+value == "" {
		return ErrMissing
	}
	token, err := jwt.Parse(value)
	switch {
	case scheme != "bearer" || err != nil || !token.SignedBy(&i.key.PublicKey):
	case token.Issuer != strconv.Itoa(appID):
	case token.IssuedAt.After(now.Add(clockSkew)) || !token.Expires.After(now) || token.Expires.Sub(token.IssuedAt) > jwtLife:
	default:
		return nil
	}
	return ErrBad
}

// Issue gives a token for an installation. ok is false for one that does not exist.
func (i *Issuer) Issue(installation string, now time.Time) (token string, expires time.Time, ok bool) {
	if installation != strconv.Itoa(installationID) {
		return "", time.Time{}, false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	token, expires = mint(), now.Add(TokenLife)
	i.issued[token] = issue{expires: expires}
	return token, expires, true
}

// Grant gives a token for the id and the secret of a client. An actor's token can stand in the place of the secret,
// and then the new one may do what the actor may.
func (i *Issuer) Grant(id, secret string, life time.Duration, now time.Time) (token string, err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	who, isActor := i.actors[secret]
	if i.client == nil || id != i.client.ClientID || secret != i.client.ClientSecret && !isActor {
		return "", ErrBad
	}
	token = mint()
	i.issued[token] = issue{who, now.Add(life)}
	return token, nil
}

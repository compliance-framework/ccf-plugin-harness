package auth

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

var now = time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

func issuer(t *testing.T) *Issuer {
	t.Helper()
	i, err := NewIssuer(contract.SignIn{})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func header(value string) http.Header { return http.Header{"Authorization": {value}} }

// app signs a JWT with an issue and an expiry relative to now.
func app(t *testing.T, key *rsa.PrivateKey, iss string, iat, exp time.Duration) http.Header {
	t.Helper()
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	text := part(`{"alg":"RS256"}`) + "." + part(fmt.Sprintf(`{"iss":%s,"iat":%d,"exp":%d}`, iss, now.Add(iat).Unix(), now.Add(exp).Unix()))
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return header("Bearer " + text + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func TestAuthenticate(t *testing.T) {
	i := issuer(t)
	i.SetActors([]contract.ScenarioActor{{Token: "limited", Permissions: map[string]string{"members": "none", "teams": "read"}}})
	creds := i.Creds()
	issued, expires, ok := i.Issue("2001", now)
	if !ok || expires != now.Add(time.Hour) {
		t.Fatalf("no token for the installation: %v", expires)
	}
	if _, _, ok := i.Issue("2002", now); ok {
		t.Error("a token for an installation that does not exist")
	}
	for _, tc := range []struct {
		name  string
		value string
		at    time.Time
		actor string
		err   error
	}{
		{"the token", "Bearer " + creds.Token, now, "", nil},
		{"the token, as token", "token " + creds.Token, now, "", nil},
		{"the bearer", "Bearer " + creds.Bearer, now, "", nil},
		{"an actor", "Bearer " + creds.Actors["limited"], now, "limited", nil},
		{"an issued token", "token " + issued, now.Add(59 * time.Minute), "", nil},
		{"an issued token that expired", "token " + issued, now.Add(time.Hour), "", ErrBad},
		{"none", "", now, "", ErrMissing},
		{"basic", "Basic " + creds.Token, now, "", ErrBad},
		{"no scheme", creds.Token, now, "", ErrBad},
		{"another", "Bearer emu_bad_1", now, "", ErrBad},
		{"the App's JWT", app(t, i.key, `"1001"`, 0, time.Minute).Get("Authorization"), now, "", ErrBad},
	} {
		if a, err := i.Authenticate(header(tc.value), "", tc.at); !errors.Is(err, tc.err) || a.Name != tc.actor {
			t.Errorf("%s: got %q, %v", tc.name, a.Name, err)
		}
	}
	i.SetActors(nil)
	if _, err := i.Authenticate(header("token "+issued), "", now); err != nil {
		t.Error("a new scenario takes the issued tokens back")
	}
	if _, err := i.Authenticate(header("Bearer "+creds.Actors["limited"]), "", now); err == nil {
		t.Error("an actor outlives its scenario")
	}
	i.Forget()
	if _, err := i.Authenticate(header("token "+issued), "", now); err == nil {
		t.Error("an issued token outlives a reset")
	}
	i.SetActors([]contract.ScenarioActor{{Token: "limited"}})
	if i.Creds().Actors["limited"] != creds.Actors["limited"] {
		t.Error("an actor has another token after a reset")
	}
}

func TestAuthenticateApp(t *testing.T) {
	i, other := issuer(t), issuer(t)
	for _, tc := range []struct {
		name string
		h    http.Header
		err  error
	}{
		{"as ghinstallation makes it", app(t, i.key, `"1001"`, -30*time.Second, 90*time.Second), nil},
		{"with a number", app(t, i.key, `1001`, 0, 10*time.Minute), nil},
		{"a clock that is a little ahead", app(t, i.key, `"1001"`, time.Minute, 5*time.Minute), nil},
		{"a clock that is far ahead", app(t, i.key, `"1001"`, 61*time.Second, 5*time.Minute), ErrBad},
		{"expired", app(t, i.key, `"1001"`, -2*time.Minute, 0), ErrBad},
		{"too long", app(t, i.key, `"1001"`, 0, 10*time.Minute+time.Second), ErrBad},
		{"another App", app(t, i.key, `"1002"`, 0, time.Minute), ErrBad},
		{"another key", app(t, other.key, `"1001"`, 0, time.Minute), ErrBad},
		{"a token", header("Bearer " + i.token), ErrBad},
		{"none", http.Header{}, ErrMissing},
	} {
		if err := i.AuthenticateApp(tc.h, now); !errors.Is(err, tc.err) {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
}

func TestCan(t *testing.T) {
	a := Actor{Permissions: map[string]string{"members": "none", "teams": "read", "repos": "admin"}}
	for _, tc := range []struct {
		area, level string
		want        bool
	}{
		{"members", "read", false}, {"teams", "read", true}, {"teams", "write", false}, {"repos", "write", true}, {"other", "admin", true}, {"other", "everything", false},
	} {
		if got := a.Can(tc.area, tc.level); got != tc.want {
			t.Errorf("%s %s: got %v", tc.area, tc.level, got)
		}
	}
}

func TestWrite(t *testing.T) {
	i, dir := issuer(t), t.TempDir()
	if err := i.Write(filepath.Join(dir, "creds.json")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"creds.json", "app-key.pem"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "creds.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := contract.ParseCreds("creds.json", data); err != nil || c.Token != i.token || c.App.InstallationID != 2001 {
		t.Errorf("got %+v, %v", c, err)
	}
	if second := issuer(t); second.token == i.token {
		t.Error("two emulators have one token")
	}
}

func TestAuthenticateTheOtherKinds(t *testing.T) {
	basic := func(user, password string) http.Header {
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(user, password)
		return r.Header
	}
	with := func(signIn contract.SignIn) (*Issuer, contract.Creds) {
		i, err := NewIssuer(signIn)
		if err != nil {
			t.Fatal(err)
		}
		i.SetActors([]contract.ScenarioActor{{Token: "limited"}})
		return i, i.Creds()
	}
	check := func(name string, i *Issuer, h http.Header, actor string, want error) {
		t.Helper()
		if a, err := i.Authenticate(h, "op", now); !errors.Is(err, want) || a.Name != actor {
			t.Errorf("%s: got %q, %v", name, a.Name, err)
		}
	}
	i, c := with(contract.SignIn{Kinds: []string{contract.AuthBasic}})
	check("the user and the password", i, basic(c.Basic.User, c.Basic.Password), "", nil)
	check("an actor", i, basic(c.Basic.User, c.Actors["limited"]), "limited", nil)
	check("another password", i, basic(c.Basic.User, "emu_bad"), "", ErrBad)
	check("another user", i, basic("emu_bad", c.Basic.Password), "", ErrBad)
	check("an actor with another user", i, basic("emu_bad", c.Actors["limited"]), "", ErrBad)
	check("the password as the user", i, basic(c.Basic.Password, ""), "", ErrBad)
	check("nothing", i, http.Header{}, "", ErrMissing)
	check("the token of another kind", i, header("Bearer "+c.Token), "", ErrBad)

	i, c = with(contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{KeyAs: "user", Password: "X"}})
	check("a key as the user", i, basic(c.Basic.User, "X"), "", nil)
	check("an actor's", i, basic(c.Actors["limited"], "X"), "limited", nil)
	check("without what stands beside it", i, basic(c.Basic.User, ""), "", ErrBad)

	i, c = with(contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{User: "key", Password: "signed"}})
	check("a signature", i, basic(c.Basic.User, "0a1b2c"), "", nil)
	check("an actor's signature", i, basic(c.Actors["limited"], "0a1b2c"), "limited", nil)
	check("no signature", i, basic(c.Basic.User, ""), "", ErrBad)
	check("a signature of somebody else", i, basic("emu_bad", "0a1b2c"), "", ErrBad)

	i, c = with(contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{"X-Api-Key": "", "X-App-Key": "Key "}})
	keys := func(a, b string) http.Header { return http.Header{"X-Api-Key": {a}, "X-App-Key": {b}} }
	check("both keys", i, keys(c.Keys["X-Api-Key"], "Key "+c.Keys["X-App-Key"]), "", nil)
	check("an actor's in the place of one", i, keys(c.Actors["limited"], "Key "+c.Keys["X-App-Key"]), "limited", nil)
	check("without the word before it", i, keys(c.Keys["X-Api-Key"], c.Keys["X-App-Key"]), "", ErrBad)
	check("one in the place of the other", i, keys(c.Keys["X-App-Key"], "Key "+c.Keys["X-Api-Key"]), "", ErrBad)
	check("one alone", i, http.Header{"X-Api-Key": {c.Keys["X-Api-Key"]}}, "", ErrBad)
	check("none", i, header("Bearer "+c.Token), "", ErrMissing)

	i, c = with(contract.SignIn{Kinds: []string{contract.AuthPAT, contract.AuthAPIKey}, Keys: map[string]string{"X-Api-Key": ""}})
	check("the token, where keys are taken too", i, header("Bearer "+c.Token), "", nil)
	check("a bad key beside a good token", i, http.Header{"X-Api-Key": {"emu_bad"}, "Authorization": {"Bearer " + c.Token}}, "", ErrBad)
}

// A key that stands alone in Authorization is none behind a word, also where a token is taken there.
func TestAKeyBehindAWord(t *testing.T) {
	for alone, want := range map[bool]error{true: ErrBad, false: nil} {
		i, err := NewIssuer(contract.SignIn{Kinds: []string{contract.AuthAPIKey, contract.AuthBearer}, Keys: map[string]string{"Authorization": ""}, KeyAlone: alone})
		if err != nil {
			t.Fatal(err)
		}
		c := i.Creds()
		key := c.Keys["Authorization"]
		for name, tc := range map[string]struct {
			line string
			want error
		}{"the key": {key, nil}, "the token": {"Bearer " + c.Bearer, nil}, "the key as a token": {"Bearer " + key, want}, "the key after token=": {"Token token=" + key, want}} {
			if _, err := i.Authenticate(header(tc.line), "op", now); !errors.Is(err, tc.want) {
				t.Errorf("alone: %v, %s: %v", alone, name, err)
			}
		}
	}
}

// A way with several parts takes nobody who has one of them.
func TestAKeyAndATokenTogether(t *testing.T) {
	i, err := NewIssuer(contract.SignIn{Kinds: []string{contract.AuthAPIKey, contract.AuthBearer}, Keys: map[string]string{"X-Api-Key": ""}})
	if err != nil {
		t.Fatal(err)
	}
	i.SetActors([]contract.ScenarioActor{{Token: "limited"}})
	c := i.Creds()
	for name, tc := range map[string]struct {
		key, token, actor string
		want              error
	}{
		"both":                  {c.Keys["X-Api-Key"], c.Bearer, "", nil},
		"the key alone":         {c.Keys["X-Api-Key"], "", "", ErrMissing},
		"the token alone":       {"", c.Bearer, "", ErrMissing},
		"a bad token":           {c.Keys["X-Api-Key"], "emu_bad", "", ErrBad},
		"a bad key":             {"emu_bad", c.Bearer, "", ErrBad},
		"an actor by the token": {c.Keys["X-Api-Key"], c.Actors["limited"], "limited", nil},
		"an actor by the key":   {c.Actors["limited"], c.Bearer, "limited", nil},
	} {
		h := http.Header{}
		if tc.key != "" {
			h.Set("X-Api-Key", tc.key)
		}
		if tc.token != "" {
			h.Set("Authorization", "Bearer "+tc.token)
		}
		if who, err := i.by(contract.Way{Keys: []string{"X-Api-Key"}, Token: true}, h, now); !errors.Is(err, tc.want) || who.Name != tc.actor {
			t.Errorf("%s: got %q, %v", name, who.Name, err)
		}
	}
}

// A vendor that takes its key in a header or in the query has one key for both, when they have one name.
func TestKeysOfTheQuery(t *testing.T) {
	i, err := NewIssuer(contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{"Api-Key": "", contract.InQuery("api_key"): "", contract.InQuery("app"): ""}})
	if err != nil {
		t.Fatal(err)
	}
	c := i.Creds()
	if len(c.Keys) != 1 || len(c.Params) != 2 || c.Keys["Api-Key"] != c.Params["api_key"] || c.Params["app"] == c.Params["api_key"] || c.Key("Api-Key") != c.Keys["Api-Key"] || c.Key(contract.InQuery("app")) != c.Params["app"] {
		t.Error("the keys are not those of their names")
	}
}

// A reset writes the files again. What is right stays, and whatever became of them is put right.
func TestWriteAgain(t *testing.T) {
	i, dir := issuer(t), t.TempDir()
	name, key := filepath.Join(dir, "creds.json"), filepath.Join(dir, "app-key.pem")
	write := func() (creds, app os.FileInfo) {
		t.Helper()
		if err := i.Write(name); err != nil {
			t.Fatal(err)
		}
		var infos []os.FileInfo
		for _, file := range []string{name, key} {
			info, err := os.Lstat(file)
			if err != nil || info.Mode() != 0o600 {
				t.Fatalf("%s: %v, %v", file, info, err)
			}
			infos = append(infos, info)
		}
		return infos[0], infos[1]
	}
	creds, app := write()
	if c, a := write(); !os.SameFile(creds, c) || !os.SameFile(app, a) {
		t.Error("files that are right were written again")
	}
	right, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	for how, spoil := range map[string]func() error{
		"it is gone":         func() error { return os.Remove(key) },
		"it has another key": func() error { return os.WriteFile(key, []byte(files.Mark+"x"), 0o600) },
		"others can read it": func() error { return os.Chmod(key, 0o644) },
	} {
		if err := spoil(); err != nil {
			t.Fatal(err)
		}
		write()
		if data, err := os.ReadFile(key); err != nil || !bytes.Equal(data, right) {
			t.Errorf("%s: the key is not written again: %v", how, err)
		}
	}
	theirs := `{"token": "theirs", "bearer": "theirs", "app": {"id": 1, "installationId": 1, "keyFile": "app-key.pem"}}` // it can be read, and has no token of a kit
	other := filepath.Join(t.TempDir(), "creds.json")
	if err := os.WriteFile(other, []byte(theirs), 0o600); err != nil {
		t.Fatal(err)
	}
	err = i.Write(other)
	if _, foreign := errors.AsType[*files.ForeignError](err); !foreign {
		t.Errorf("credentials of somebody else: got %v", err)
	}
	if data, err := os.ReadFile(other); err != nil || string(data) != theirs {
		t.Errorf("credentials of somebody else are written over: %v", err)
	}
	i.SetActors([]contract.ScenarioActor{{Token: "reader"}})
	write()
	if data, err := os.ReadFile(name); err != nil || !strings.Contains(string(data), `"reader"`) {
		t.Errorf("a new actor is not in creds.json: %v", err)
	}
	elsewhere := filepath.Join(t.TempDir(), "key")
	if err := errors.Join(os.Rename(key, elsewhere), os.Symlink(elsewhere, key)); err != nil {
		t.Fatal(err)
	}
	if err := i.Write(name); err == nil || !strings.Contains(err.Error(), "is a symbolic link") {
		t.Errorf("a link to a file with the same content: %v", err)
	}
}

// Google has one key for both of its places, and other vendors have one for each name.
func TestTheKeyOfGoogle(t *testing.T) {
	const header = "X-Goog-Api-Key"
	i, err := NewIssuer(contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{header: "", contract.InQuery("key"): "", "X-Api-Key": ""}})
	if err != nil {
		t.Fatal(err)
	}
	c := i.Creds()
	if c.Keys[header] == "" || c.Keys[header] != c.Params["key"] || c.Keys["X-Api-Key"] == c.Params["key"] {
		t.Error("the two places of Google do not have one key, or another place has it too")
	}
	for _, name := range []string{header, contract.InQuery("key")} {
		if _, err := i.authenticateKeys(http.Header{name: {c.Params["key"]}}, []string{name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

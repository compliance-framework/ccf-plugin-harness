package auth

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/forged"
)

const (
	tokenURL = "https://auth.vendor.invalid/token"
	here     = "http://127.0.0.1:1234/token"
)

func signerOf(t *testing.T, form string, uses ...string) *Issuer {
	t.Helper()
	call := &contract.JWTCall{JWTBearer: contract.JWTBearer{Uses: uses, CredentialsFile: form}, Hosts: []string{"api.vendor.invalid"}}
	if call.Takes(contract.JWTForGrant) || call.Takes(contract.JWTForClient) {
		call.TokenURL, call.Op = tokenURL, contract.TokenOperation
	}
	i, err := NewIssuer(contract.SignIn{Kinds: []string{contract.AuthJWTBearer}, JWT: call})
	if err != nil {
		t.Fatal(err)
	}
	i.wall = func() time.Time { return now }
	return i
}

// The client's key stands in one file, in the form that harness.yaml says, and only the user can read it.
func TestTheFileOfAClient(t *testing.T) {
	for form, want := range map[string]struct{ file, id string }{
		"":                            {"client-key.pem", `^emu_[A-Z0-9]{32}$`},
		contract.GoogleServiceAccount: {"service-account.json", `^emu-[a-z0-9]{8}@example\.iam\.gserviceaccount\.com$`},
	} {
		i := signerOf(t, form, "bearer", "grant")
		dir := t.TempDir()
		if err := i.Write(filepath.Join(dir, "creds.json")); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "creds.json"))
		if err != nil {
			t.Fatal(err)
		}
		creds, err := contract.ParseCreds("creds.json", data)
		if err != nil {
			t.Fatal(err)
		}
		if c := creds.JWT; c.KeyFile+c.CredentialsFile != want.file || (c.CredentialsFile != "") != (form != "") || !regexp.MustCompile(want.id).MatchString(c.ClientID) || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(c.KeyID) {
			t.Errorf("%q: creds.json has %+v", form, c)
		}
		info, err := os.Stat(filepath.Join(dir, want.file))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", want.file, info, err)
		}
		text, err := os.ReadFile(filepath.Join(dir, want.file))
		if err != nil {
			t.Fatal(err)
		}
		if form != "" {
			var file map[string]string
			if err := json.Unmarshal(text, &file); err != nil {
				t.Fatal(err)
			}
			if file["type"] != "service_account" || file["client_email"] != creds.JWT.ClientID || file["private_key_id"] != creds.JWT.KeyID || file["token_uri"] != noTokenURL {
				t.Errorf("the file has another client: %s", file["client_email"])
			}
			text = []byte(file["private_key"])
		}
		block, rest := pem.Decode(text)
		if block == nil || len(rest) != 0 {
			t.Fatalf("%s has no key", want.file)
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil || !i.signer.key.Equal(key) || i.key.Equal(key) {
			t.Errorf("%s has another key, or the App's: %v", want.file, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 3 { // with the App's key
			t.Errorf("the folder has %v, %v", entries, err)
		}
		for _, entry := range entries {
			if data, err := os.ReadFile(filepath.Join(dir, entry.Name())); err != nil || entry.Name() != want.file && entry.Name() != keyFile && strings.Contains(string(data), "PRIVATE KEY") {
				t.Errorf("%s has a private key, %v", entry.Name(), err)
			}
		}
	}
	// A folder that has nothing yet has no client.
	empty, err := NewIssuer(contract.SignIn{Kinds: []string{contract.AuthJWTBearer}})
	if err != nil || empty.Creds().JWT != nil || empty.Write(filepath.Join(t.TempDir(), "creds.json")) != nil {
		t.Errorf("a folder without operations: %v", err)
	}
}

// A folder can have a person's real key by one of these names, and it may be the only copy.
func TestAKeyOfSomebodyElseStays(t *testing.T) {
	begin := "-----BEGIN PRIVATE" + " KEY-----"
	for name, tc := range map[string]struct{ form, file, text string }{
		"a service account":                  {contract.GoogleServiceAccount, serviceAccountFile, `{"type": "service_account", "client_email": "me@prod.iam.gserviceaccount.com", "token_uri": "https://oauth2.googleapis.com/token"}`},
		"one with an address like the kit's": {contract.GoogleServiceAccount, serviceAccountFile, `{"client_email": "emu-abcdefgh@example.iam.gserviceaccount.com", "token_uri": "https://oauth2.googleapis.com/token"}`},
		"one with the kit's token address":   {contract.GoogleServiceAccount, serviceAccountFile, `{"client_email": "me@prod.iam.gserviceaccount.com", "token_uri": "` + noTokenURL + `"}`},
		"something else by its name":         {contract.GoogleServiceAccount, serviceAccountFile, "theirs"},
		"a key":                              {"", clientKeyFile, begin + "\ntheirs\n"},
	} {
		i, dir := signerOf(t, tc.form, "bearer"), t.TempDir()
		path := filepath.Join(dir, tc.file)
		if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		err := i.Write(filepath.Join(dir, "creds.json"))
		if err == nil || !strings.Contains(err.Error(), tc.file+" is there already") || !strings.Contains(err.Error(), "--creds-out") || strings.Contains(err.Error(), "prod") {
			t.Errorf("%s: got %v", name, err)
		}
		entries, _ := os.ReadDir(dir)
		if got, err := os.ReadFile(path); err != nil || string(got) != tc.text || len(entries) != 1 {
			t.Errorf("%s: it has %d files, and the one is another: %v", name, len(entries), err)
		}
	}
	// Those of an emulator that ran before are replaced.
	for _, form := range []string{"", contract.GoogleServiceAccount} {
		dir := t.TempDir()
		for range 2 {
			i := signerOf(t, form, "bearer")
			if err := i.Write(filepath.Join(dir, "creds.json")); err != nil {
				t.Fatalf("%q: %v", form, err)
			}
			if data, err := os.ReadFile(filepath.Join(dir, i.signer.KeyFile+i.signer.CredentialsFile)); err != nil || form != "" && !strings.Contains(string(data), i.signer.ClientID) {
				t.Errorf("%q: the file is of another emulator, %v", form, err)
			}
		}
	}
}

func (i *Issuer) sign(t *testing.T, aud string, change forged.Claims) string {
	t.Helper()
	return forged.Sign(t, i.signer.key, i.signer.KeyID, forged.Good(i.signer.ClientID, aud, now), change)
}

func TestAuthenticateJWT(t *testing.T) {
	i := signerOf(t, contract.GoogleServiceAccount, "bearer", "grant")
	call := func(value string) error {
		_, err := i.Authenticate(header(value), "a", now)
		return err
	}
	for name, change := range map[string]forged.Claims{"with a scope": nil, "with the vendor's address": {"scope": nil, "aud": "https://api.vendor.invalid/"}, "a minute ahead": {"iat": now.Add(time.Minute).Unix()}} {
		if err := call("Bearer " + i.sign(t, "", change)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := call("Bearer " + forged.Sign(t, i.signer.key, "", forged.Good(i.signer.ClientID, "", now), nil)); err != nil {
		t.Errorf("without a key id: %v", err)
	}
	if err := call("token " + i.sign(t, "", nil)); !errors.Is(err, ErrBad) {
		t.Errorf("behind the word token: %v", err)
	}
	for name, one := range forged.JWTs(t, i.signer.key, i.signer.KeyID, forged.Good(i.signer.ClientID, "", now), now) {
		if err := call("Bearer " + one.Text); !errors.Is(err, ErrBad) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	for name, value := range map[string]string{"an assertion": i.sign(t, tokenURL, nil), "a fixed token": i.Creds().Token, "the client's id": i.signer.ClientID, "no JWT": "a.b.c"} {
		if err := call("Bearer " + value); !errors.Is(err, ErrBad) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := signerOf(t, "", "grant").callWith(t, ""); !errors.Is(err, ErrBad) {
		t.Errorf("where the vendor takes a JWT at its token address only: %v", err)
	}
	// Beside another kind, the JWT of nobody is still nobody's.
	plain := issuer(t)
	if _, err := plain.Authenticate(header("Bearer "+i.sign(t, "", nil)), "a", now); !errors.Is(err, ErrBad) {
		t.Errorf("a vendor without the kind: %v", err)
	}
}

func (i *Issuer) callWith(t *testing.T, aud string) error {
	t.Helper()
	_, err := i.Authenticate(header("Bearer "+i.sign(t, aud, nil)), "a", now)
	return err
}

// A client signs by its own clock. A test can move the one of the emulator on: a JWT from before has run out then, and a
// new one is good.
func TestAJWTRunsOut(t *testing.T) {
	i := signerOf(t, contract.GoogleServiceAccount, "bearer")
	old := header("Bearer " + i.sign(t, "", nil))
	at := func(h http.Header, moved time.Duration) error {
		_, err := i.Authenticate(h, "a", now.Add(moved))
		return err
	}
	if err := at(old, 0); err != nil {
		t.Fatal(err)
	}
	if err := at(old, time.Hour-time.Second); err != nil {
		t.Errorf("in its last second: %v", err)
	}
	if err := at(old, time.Hour); !errors.Is(err, ErrBad) {
		t.Errorf("after an hour: %v", err)
	}
	fresh := header("Bearer " + i.sign(t, "", forged.Claims{"jti": "2"}))
	if err := at(fresh, 2*time.Hour); err != nil {
		t.Errorf("a new one after the clock moved: %v", err)
	}
	if err := at(fresh, 3*time.Hour); !errors.Is(err, ErrBad) {
		t.Errorf("the new one, an hour later: %v", err)
	}
	i.wall = func() time.Time { return now.Add(time.Hour) }
	i.Forget()
	if err := at(old, 0); !errors.Is(err, ErrBad) {
		t.Errorf("an hour later by the real clock: %v", err)
	}
}

func TestExchange(t *testing.T) {
	i := signerOf(t, "", "grant", "client")
	why := func(text, use string) string {
		token, err := i.Exchange(text, use, here, time.Minute, now)
		if err == nil {
			if _, err := i.Authenticate(header("Bearer "+token), "a", now.Add(59*time.Second)); err != nil {
				t.Errorf("the token is refused: %v", err)
			}
			if _, err := i.Authenticate(header("Bearer "+token), "a", now.Add(time.Minute)); !errors.Is(err, ErrBad) {
				t.Errorf("the token does not run out: %v", err)
			}
			return ""
		}
		if bad, ok := errors.AsType[*BadJWT](err); token != "" || ok && strings.Contains(bad.Error(), "elsewhere") {
			t.Errorf("a token beside %v", err)
		}
		return err.Error()
	}
	for _, use := range []string{"grant", "client"} {
		for _, aud := range []string{tokenURL, here} {
			if got := why(i.sign(t, aud, nil), use); got != "" {
				t.Errorf("%s for %s: %s", use, aud, got)
			}
			for name, one := range forged.JWTs(t, i.signer.key, i.signer.KeyID, forged.Good(i.signer.ClientID, aud, now), now) {
				if got := why(one.Text, use); got == "" {
					t.Errorf("%s: %s for %s gives a token", name, use, aud)
				}
			}
		}
		if got := why(i.sign(t, "", nil), use); !strings.Contains(got, "has no aud") {
			t.Errorf("%s with a JWT for the API: %q", use, got)
		}
	}
	calls := signerOf(t, "", "bearer", "grant")
	if _, err := calls.Exchange(calls.sign(t, "", nil), "bearer", here, time.Minute, now); err == nil {
		t.Error("a JWT for a call is exchanged")
	}
	if _, err := issuer(t).Exchange(i.sign(t, tokenURL, nil), "grant", here, time.Minute, now); err == nil {
		t.Error("a vendor without the kind gives a token")
	}
	if got := i.Creds().JWT; got == &i.signer.CredsJWT {
		t.Error("whoever reads the credentials can change them")
	}
}

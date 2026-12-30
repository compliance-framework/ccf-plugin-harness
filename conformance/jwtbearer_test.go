package conformance_test

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/forged"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

func signingVendor(own string) madeup.Vendor {
	v := thing(`{}`, "")
	v.Auth = []string{contract.AuthJWTBearer}
	v.Config += "jwtBearer: " + own + "\n"
	return v
}

// signed makes the JWT of a client of a plugin, from what the suite gives it. Of a file it takes the address too.
func signed(a conformance.Auth, forToken bool) (text, address string, err error) {
	data, err := os.ReadFile(a.CredentialsFile + a.ClientKeyFile)
	if err != nil {
		return "", "", err
	}
	id, keyID, address := a.ClientID, a.ClientKeyID, a.TokenURL
	if a.CredentialsFile != "" {
		var of struct {
			ID      string `json:"client_email"`
			KeyID   string `json:"private_key_id"`
			Key     string `json:"private_key"`
			Address string `json:"token_uri"`
		}
		if err := json.Unmarshal(data, &of); err != nil {
			return "", "", err
		}
		id, keyID, address, data = of.ID, of.KeyID, of.Address, []byte(of.Key)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", "", errors.New("no key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", "", err
	}
	aud := ""
	if forToken {
		aud = address
	}
	text, err = jwt.SignClaims(key.(*rsa.PrivateKey), keyID, forged.Good(id, aud, time.Now()))
	return text, address, err
}

func TestSignedJWTs(t *testing.T) {
	const address = `tokenUrl: "https://auth.vendor.invalid/token"`
	bearer := func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		text, _, err := signed(c.Auth, false)
		if err != nil {
			return conformance.Output{}, err
		}
		c.Auth.Token = text
		_, err = c.get(ctx, "/things/"+in.Path("id"))
		return conformance.Output{}, err
	}
	exchange := func(form url.Values, name string) conformance.Call[caller] {
		return func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
			text, address, err := signed(c.Auth, true)
			if err != nil {
				return conformance.Output{}, err
			}
			form.Set(name, text)
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
			if err != nil {
				return conformance.Output{}, err
			}
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := c.Transport.RoundTrip(r)
			if err != nil {
				return conformance.Output{}, err
			}
			defer func() { _ = resp.Body.Close() }()
			var body struct {
				Token string `json:"access_token"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
				return conformance.Output{}, errors.New("no token")
			}
			c.Auth.Token = body.Token
			_, err = c.get(ctx, "/things/"+in.Path("id"))
			return conformance.Output{}, err
		}
	}
	grant := exchange(url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}}, "assertion")
	client := exchange(url.Values{"grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}}, "client_assertion")
	const alone = "the client signs its calls and asks for no token, so the exchange was made without it"
	for name, tc := range map[string]struct {
		own  string
		with conformance.Call[caller] // nil: without a library
		note bool
		more int // cases of the token address
	}{
		"a client that signs its calls":                    {"{ uses: [bearer] }", bearer, false, 0},
		"the same with a file":                             {"{ uses: [bearer], credentialsFile: google-service-account }", bearer, false, 0},
		"without a library":                                {"{ uses: [bearer] }", nil, false, 0},
		"one that signs its calls where a grant is needed": {"{ uses: [bearer, grant], " + address + ", credentialsFile: google-service-account }", bearer, true, 3},
		"without a library, by both":                       {"{ uses: [bearer, grant], " + address + " }", nil, true, 3},
		"one that asks for a token":                        {"{ uses: [bearer, grant], " + address + ", credentialsFile: google-service-account }", grant, false, 3},
		"a grant without a library":                        {"{ uses: [grant], " + address + " }", nil, false, 3},
		"one that signs in the place of its secret":        {"{ uses: [client], " + address + " }", client, false, 3},
		"the same without a library":                       {"{ uses: [client], " + address + " }", nil, false, 3},
	} {
		s := ofVendor(t, signingVendor(tc.own), thingCases, things, map[string]conformance.Call[caller]{"getThing": tc.with})
		result := isGreen(t, name, s)
		if result.Summary.Cases != 3+tc.more {
			t.Errorf("%s: %d cases", name, result.Summary.Cases)
		}
		if told := slices.ContainsFunc(result.Cases, func(c contract.CaseResult) bool { return strings.Contains(c.Reason, alone) }); told != tc.note {
			t.Errorf("%s: it says that nobody asked for a token: %v", name, told)
		}
	}
	// An operation that wants a key beside the JWT.
	both := thing(`{ key: { type: apiKey, in: header, name: X-Api-Key }, token: { type: http, scheme: bearer } }`, "security: [{ key: [], token: [] }]")
	both.Auth, both.Config = []string{contract.AuthJWTBearer, contract.AuthAPIKey}, both.Config+"jwtBearer: { uses: [bearer] }\n"
	isGreen(t, "a key beside it", ofVendor(t, both, thingCases, things, map[string]conformance.Call[caller]{"getThing": bearer}))
	isGreen(t, "a key beside it, without a library", ofVendor(t, both, thingCases, things, nil))
	// A client that makes an assertion and presents it to the API is found, and so is one that asks nobody and has nothing.
	wrong := func(ctx context.Context, c caller, in conformance.Input) (conformance.Output, error) {
		text, _, err := signed(c.Auth, true)
		if err != nil {
			return conformance.Output{}, err
		}
		c.Auth.Token = text
		_, err = c.get(ctx, "/things/"+in.Path("id"))
		return conformance.Output{}, err
	}
	fails, _, _ := failing(t, ofVendor(t, signingVendor("{ uses: [bearer, grant], "+address+" }"), thingCases, things, map[string]conformance.Call[caller]{"getThing": wrong}))
	if !strings.Contains(fails["getThing/valid/jwt-bearer"], "has the token address as its aud") || fails["oauth2/token/valid/jwt-bearer"] == "" {
		t.Errorf("an assertion for the API: %q", fails)
	}
}

// What the suite writes for its clients does not stand among its reports, and goes with it.
func TestTheSuiteLeavesNoKey(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	out := filepath.Join(t.TempDir(), "out")
	var file string
	s := ofVendor(t, signingVendor(`{ uses: [bearer], credentialsFile: google-service-account }`), thingCases, things, map[string]conformance.Call[caller]{"getThing": func(_ context.Context, c caller, _ conformance.Input) (conformance.Output, error) {
		file = c.Auth.CredentialsFile
		return conformance.Output{}, errors.New("no")
	}})
	if _, _, err := conformance.Execute(t.Context(), s, out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(file, temp) || strings.HasPrefix(file, out) {
		t.Errorf("the file is %s", file)
	}
	if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
		t.Errorf("there is still %v, %v", left, err)
	}
}

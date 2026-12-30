package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

// clientVendor is thing with a token address. oauth2 has more of what harness.yaml says of it.
func clientVendor(oauth2 string) madeup.Vendor {
	v := thing(`{}`, "")
	v.Auth = []string{contract.AuthOAuth2}
	v.Config += "oauth2: { tokenUrl: \"https://auth.vendor.invalid/oauth/token\"" + oauth2 + " }\n"
	return v
}

// session is a client that gets a token when it has none that is good by its own clock.
type session struct {
	caller
	token string
	ends  time.Time
}

func (s *session) signIn(form url.Values) error {
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", s.Auth.ClientID)
	form.Set("client_secret", s.Auth.ClientSecret)
	r, err := http.NewRequest(http.MethodPost, s.Auth.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.Transport.RoundTrip(r)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Token string `json:"access_token"`
		Life  int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
		return errors.New("no token")
	}
	s.token, s.ends = body.Token, time.Now().Add(time.Duration(body.Life)*time.Second)
	return nil
}

func sessions(t *testing.T, v madeup.Vendor, form url.Values, get func(ctx context.Context, s *session, id string) error) (map[string]string, []string) {
	t.Helper()
	plain := ofVendor(t, v, thingCases, things, nil)
	result, reasons, err := conformance.Execute(t.Context(), conformance.Suite[*session]{Contract: plain.Contract, Register: plain.Register, Cases: plain.Cases,
		NewClient: func(e conformance.Endpoint) (*session, error) { return &session{caller: caller{e}}, nil },
		Bindings: map[string]conformance.Call[*session]{"getThing": func(ctx context.Context, s *session, in conformance.Input) (conformance.Output, error) {
			if get != nil {
				return conformance.Output{}, get(ctx, s, in.Path("id"))
			}
			if s.token == "" || !time.Now().Before(s.ends) {
				if err := s.signIn(form); err != nil {
					return conformance.Output{}, err
				}
			}
			s.Auth.Token = s.token
			_, err := s.get(ctx, "/things/"+in.Path("id"))
			return conformance.Output{}, err
		}}}, t.TempDir()+"/out")
	if err != nil {
		t.Fatal(err)
	}
	fails := map[string]string{}
	for _, c := range result.Cases {
		if c.Result != "pass" {
			fails[c.ID] = c.Reason
		}
	}
	return fails, reasons
}

func TestClientCredentials(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		oauth2 string
		form   url.Values
	}{
		"the defaults":           {"", url.Values{}},
		"in the body only":       {", clientAuth: [body]", url.Values{}},
		"a scope and an address": {", scopes: [read, write], audience: api.vendor.invalid", url.Values{"scope": {"read"}, "audience": {"api.vendor.invalid"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if fails, reasons := sessions(t, clientVendor(tc.oauth2), tc.form, nil); len(fails)+len(reasons) != 0 {
				t.Errorf("%s: %q %q", name, fails, reasons)
			}
			result := isGreen(t, name+", without a library", ofVendor(t, clientVendor(tc.oauth2), thingCases, things, nil))
			ids := map[string]bool{}
			for _, c := range result.Cases {
				ids[c.ID] = true
			}
			for _, id := range []string{"oauth2/token/valid/oauth2-client-credentials", "oauth2/token/error/400", "oauth2/token/error/401", "oauth2/token/renewed", "getThing/error/401/expired", "getThing/error/401/unsigned", "getThing/valid/oauth2-client-credentials", "getThing/error/401"} {
				if !ids[id] {
					t.Errorf("%s: there is no case %s", name, id)
				}
			}
		})
	}
	isGreen(t, "in the header only, as JSON", ofVendor(t, clientVendor(", clientAuth: [header], bodies: [json]"), thingCases, things, nil))
}

// A plan can name an operation of the vendor's for the token, and an operation can want a key beside the token.
func TestClientCredentialsOfTheSpecification(t *testing.T) {
	t.Parallel()
	v := thing(`{ key: { type: apiKey, in: header, name: X-Api-Key }, token: { type: oauth2, flows: { clientCredentials: { tokenUrl: /login, scopes: {} } } } }`, "security: [{ key: [], token: [] }]")
	v.Spec = strings.Replace(v.Spec, "paths:\n", `paths:
  /login:
    post:
      operationId: login
      requestBody: { required: true, content: { application/json: { schema: { type: object, required: [grant_type], properties: { grant_type: { type: string }, client_id: { type: string }, client_secret: { type: string } } } } } }
      responses: { "200": { description: ok, content: { application/json: { schema: { type: object, required: [access_token], properties: { access_token: { type: string }, token_type: { type: string }, expires_in: { type: integer } } } } } }, "401": { description: no } }
`, 1)
	v.Auth = []string{contract.AuthOAuth2, contract.AuthAPIKey}
	v.Operations = append(v.Operations, contract.ScopeOperation{ID: "login", Use: contract.UseAuth})
	v.Exchange = map[string]string{contract.AuthOAuth2: "login"}
	isGreen(t, "without a library", ofVendor(t, v, thingCases, things, nil))
}

func TestClientsThatAreWrongAboutTheirToken(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		get        func(ctx context.Context, s *session, id string) error
		id, reason string
	}{
		"one that never gets another": {func(ctx context.Context, s *session, id string) error {
			if s.token == "" {
				if err := s.signIn(url.Values{}); err != nil {
					return err
				}
			}
			s.Auth.Token = s.token
			_, err := s.get(ctx, "/things/"+id)
			return err
		}, "oauth2/token/renewed", "goes on with a token that has run out"},
		"one that swallows a refused secret": {func(ctx context.Context, s *session, id string) error {
			if s.signIn(url.Values{}) != nil {
				return nil
			}
			s.Auth.Token = s.token
			_, err := s.get(ctx, "/things/"+id)
			return err
		}, "oauth2/token/error/401", "the client takes the status 401 for an answer"},
		"one whose first try is always wrong": {func(ctx context.Context, s *session, id string) error {
			secret := s.Auth.ClientSecret
			s.Auth.ClientSecret = ""
			_ = s.signIn(url.Values{})
			s.Auth.ClientSecret = secret
			if err := s.signIn(url.Values{}); err != nil {
				return err
			}
			s.Auth.Token = s.token
			_, err := s.get(ctx, "/things/"+id)
			return err
		}, "oauth2/token/renewed", "of oauth2/token: request-violation; req.auth-shape at /client_secret: is missing"},
		"one that fails with its second token": {func(ctx context.Context, s *session, id string) error {
			again := s.token != ""
			if err := s.signIn(url.Values{}); err != nil {
				return err
			}
			s.Auth.Token = s.token
			if _, err := s.get(ctx, "/things/"+id); err != nil || !again {
				return err
			}
			return errors.New("two tokens")
		}, "oauth2/token/renewed", "the client has an error after its token ran out: two tokens"},
		"one that has another address": {func(ctx context.Context, s *session, id string) error {
			s.Auth.TokenURL = s.URL + "token"
			return s.signIn(url.Values{})
		}, "oauth2/token/valid/oauth2-client-credentials", "unknown-operation"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fails, _ := sessions(t, clientVendor(""), url.Values{}, tc.get)
			if !strings.Contains(fails[tc.id], tc.reason) {
				t.Errorf("%s: got %q", name, fails)
			}
		})
	}
	// One that gets another token when a call ends with a 401 is right too, whatever it thinks of expires_in.
	fails, reasons := sessions(t, clientVendor(""), url.Values{}, func(ctx context.Context, s *session, id string) error {
		for range 2 {
			if s.token == "" {
				if err := s.signIn(url.Values{}); err != nil {
					return err
				}
			}
			s.Auth.Token = s.token
			_, err := s.get(ctx, "/things/"+id)
			if err == nil || err.Error() != "status 401" {
				return err
			}
			s.token = ""
		}
		return errors.New("refused twice")
	})
	if len(fails)+len(reasons) != 0 {
		t.Errorf("one that waits for a 401: %q %q", fails, reasons)
	}
}

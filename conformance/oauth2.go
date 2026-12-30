package conformance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const formType = "application/x-www-form-urlencoded"

// tokenRequest is a request for a token without a client library, in the first way that the vendor takes.
func (d *driver[C]) tokenRequest(ctx context.Context, auth Auth) (*http.Request, error) {
	call := d.folder.SignIn.Token
	op, _ := d.folder.Scope.Operation(call.Op)
	params := map[string]string{"grant_type": "client_credentials"}
	if len(call.Scopes) > 0 {
		params["scope"] = strings.Join(call.Scopes, " ")
	}
	if call.Audience != "" {
		params["audience"] = call.Audience
	}
	inBody := slices.Contains(call.ClientAuth, contract.InBody)
	if inBody {
		params["client_id"], params["client_secret"] = auth.ClientID, auth.ClientSecret
	}
	media := formType
	if !d.codecs[op.Spec].Takes(op.ID, formType) {
		media = "application/json"
	}
	body, err := json.Marshal(params)
	if media == formType {
		form := url.Values{}
		for name, value := range params {
			form.Set(name, value)
		}
		body = []byte(form.Encode())
	}
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, auth.TokenURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", media)
	if !inBody {
		req.SetBasicAuth(url.QueryEscape(auth.ClientID), url.QueryEscape(auth.ClientSecret))
	}
	return req, nil
}

// clientToken gets a token for a client's id and secret, or for its signed JWT. Every call gets one of its own, so none has run out.
func (d *driver[C]) clientToken(ctx context.Context, t *transport, auth Auth) (string, error) {
	request := d.tokenRequest
	if auth.signs() {
		request = d.assertionRequest
	}
	req, err := request(ctx, auth)
	if err != nil {
		return "", err
	}
	resp, err := t.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusBadRequest {
		return "", statusError(resp.StatusCode)
	}
	var body struct {
		Token string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Token == "" {
		return "", ownError("the answer has none")
	}
	return body.Token, nil
}

// spoilClient puts another secret into a request for a token, wherever the client has it.
func spoilClient(r *http.Request, bad string) error {
	if user, _, ok := r.BasicAuth(); ok {
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+bad)))
		return nil
	}
	data, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		return err
	}
	var asJSON map[string]any
	if form, err := url.ParseQuery(string(data)); err == nil && form.Has("client_secret") {
		form.Set("client_secret", bad)
		data = []byte(form.Encode())
	} else if json.Unmarshal(data, &asJSON) == nil && asJSON["client_secret"] != nil {
		asJSON["client_secret"] = bad
		if data, err = json.Marshal(asJSON); err != nil {
			return err
		}
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
	return nil
}

// shortLife is how long a token is good in the case that waits for its end.
const shortLife = time.Second

// clientCases try what an emulator and a client do with a token for client credentials: one for a wrong secret, one
// that has run out, and none at all. other is an operation that needs a token.
func (d *driver[C]) clientCases(token, other contract.ScopeOperation, params map[string]any) []testCase {
	kind := contract.AuthOAuth2
	call := func(ctx context.Context, c *caller) error { _, err := c.call(ctx, other.ID, params); return err }
	wrong := d.refused(token, token.ID+"/error/401", http.StatusUnauthorized, nil, nil, false)
	wrong.auth, wrong.run, wrong.badSecret = kind, call, true

	expired := d.refused(other, other.ID+"/error/401/expired", http.StatusUnauthorized, params, nil, false)
	expired.auth = kind
	expired.run = func(ctx context.Context, c *caller) error {
		old, err := c.token(ctx)
		if err != nil {
			return whyNot{"the emulator gives no token", err}
		}
		if err := d.Admin(ctx, http.MethodPost, "/_emu/clock", contract.ClockRequest{Advance: fmt.Sprintf("%ds", d.folder.SignIn.Token.ExpiresIn)}, nil); err != nil {
			return err
		}
		return c.with(ctx, other.ID, params, old)
	}

	unsigned := testCase{id: unsignedCase(other.ID), op: other.ID, auth: kind,
		run: func(ctx context.Context, c *caller) error { return c.with(ctx, other.ID, params, "") },
		judge: func(o *outcome) string {
			if _, calls := o.of(other.ID); len(calls) != 1 || calls[0].status != http.StatusUnauthorized {
				return fmt.Sprintf("the emulator answers a call without a token, and not with a 401: %s", errorText(o.err))
			}
			return ""
		}}

	renewed := testCase{id: token.ID + "/renewed", op: token.ID, auth: kind,
		seed: &contract.Scenario{APIVersion: "harness.ccf.dev/v1alpha1", Kind: "Scenario", Metadata: contract.ScenarioMetadata{Name: "conformance", Description: "Tokens that run out"},
			Extends: "baseline", State: map[string][]contract.StateEntry{}, TokenLife: shortLife.String()},
		run: func(ctx context.Context, c *caller) error {
			if err := call(ctx, c); err != nil {
				return err
			}
			select {
			case <-time.After(shortLife + 200*time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
			return call(ctx, c)
		},
		judge: func(o *outcome) string {
			if reason := allOK(o, token.ID); reason != "" {
				return reason
			}
			tokens, _ := o.of(token.ID)
			_, calls := o.of(other.ID)
			if n := len(calls); n == 0 || calls[n-1].status == http.StatusUnauthorized || len(tokens) < 2 {
				return fmt.Sprintf("the client goes on with a token that has run out: it has to look at expires_in, or get another one when a call ends with a 401. It asked for a token %d times", len(tokens))
			}
			if o.err != nil {
				return "the client has an error after its token ran out: " + errorText(o.err)
			}
			return ""
		}}
	return []testCase{wrong, expired, unsigned, renewed}
}

// unsignedCase is the case of a call without a credential. The finding for it is planned.
func unsignedCase(op string) string { return op + "/error/401/unsigned" }

package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signedBy(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	return signed(t, key, base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"1001","iat":1700000000,"exp":1700000120}`)))
}

func signed(t *testing.T, key *rsa.PrivateKey, claims string) string {
	t.Helper()
	text := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + claims
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// writeCreds writes what the kit does: creds.json and the App's key beside it.
func writeCreds(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"creds.json": fmt.Sprintf(`{"token": %q, "bearer": "emu_BearerBearerBearerBearer02", "app": {"id": 1001, "installationId": 2001, "keyFile": "key"}, "actors": {"limited": "emu_ActorActorActorActorAc03"}}`, token),
		"key":        string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "creds.json")
}

// Wherever the token of an actor stands, its call is one of the actor.
func TestWhichActorsSignedIn(t *testing.T) {
	const actor = "emu_ActorActorActorActorAc03"
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, tc := range map[string]struct {
		r    codec.Request
		want bool
	}{
		"a token":            {codec.Request{Header: http.Header{"Authorization": {"Bearer " + actor}}}, true},
		"a key":              {codec.Request{Header: http.Header{"X-Key": {actor}}}, true},
		"a key in the query": {codec.Request{RawQuery: "a=b&key=" + actor}, true},
		"a password":         {codec.Request{Header: http.Header{"Authorization": {basic("user:" + actor)}}}, true},
		"a user":             {codec.Request{Header: http.Header{"Authorization": {basic(actor + ":X")}}}, true},
		"a client's secret":  {codec.Request{Body: []byte("grant_type=client_credentials&client_secret=" + actor)}, true},
		"another token":      {codec.Request{Header: http.Header{"Authorization": {"Bearer " + token}}}, false},
		"nothing":            {codec.Request{}, false},
	} {
		creds, err := ReadCredentials(writeCreds(t, newKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		if creds.see(&report.Exchange{Request: &tc.r}, contract.SignIn{}); creds.Used("limited") != tc.want || creds.Used("other") {
			t.Errorf("%s: got %v", name, creds.used)
		}
	}
	var none *Credentials
	none.see(&report.Exchange{Request: &codec.Request{}}, contract.SignIn{})
}

// What counts as refused is what the emulator may not give to this credential, and not what a fault plays or what is not there.
func TestWhatIsRefusedToAnActor(t *testing.T) {
	const actor, issued = "emu_ActorActorActorActorAc03", "emu_IssuedIssuedIssuedIssued05"
	signIn := contract.SignIn{Token: &contract.TokenCall{Op: "oauth2/token"}}
	call := func(op, token string, status int, more ...string) *report.Exchange {
		e := &report.Exchange{Match: codec.Match{Op: op}, Verdict: contract.OK, Request: &codec.Request{Header: http.Header{"Authorization": {"Bearer " + token}}}, Response: &codec.Response{Status: status, Header: http.Header{}}}
		for _, kind := range more {
			e.Response.Header.Set(contract.FaultHeader, kind)
		}
		return e
	}
	withErrors := func(e *report.Exchange, n int) *report.Exchange { e.Shown = &codec.Shown{Errors: n}; return e }
	got := call("oauth2/token", actor, 200)
	got.Response.Body = []byte(`{"access_token": "` + issued + `"}`)
	wrong := withErrors(call("a", actor, 200), 1)
	wrong.Verdict = contract.RequestViolation
	inGRPC := call("a", actor, 200)
	inGRPC.Request.Header.Set("Content-Type", "application/grpc")
	inGRPC.Response.Header.Set("Grpc-Status", "7")
	for name, tc := range map[string]struct {
		calls []*report.Exchange
		want  bool
	}{
		"403":                            {[]*report.Exchange{call("a", actor, 200), call("a", actor, 403), call("a", actor, 200)}, true},
		"401":                            {[]*report.Exchange{call("a", actor, 401)}, true},
		"an error of GraphQL":            {[]*report.Exchange{withErrors(call("a", actor, 200), 1)}, true},
		"PERMISSION_DENIED":              {[]*report.Exchange{inGRPC}, true},
		"a token that the actor got":     {[]*report.Exchange{got, call("a", issued, 403)}, true},
		"the same without its exchange":  {[]*report.Exchange{call("a", actor, 200), call("a", issued, 403)}, false},
		"a good answer":                  {[]*report.Exchange{withErrors(call("a", actor, 200), 0)}, false},
		"404":                            {[]*report.Exchange{call("a", actor, 404)}, false},
		"a fault":                        {[]*report.Exchange{call("a", actor, 403, "status")}, false},
		"a query that is wrong":          {[]*report.Exchange{wrong}, false},
		"the one that may do everything": {[]*report.Exchange{call("a", actor, 200), call("a", token, 403)}, false},
		"no answer":                      {[]*report.Exchange{{Request: call("a", actor, 1).Request}}, false},
	} {
		creds, err := ReadCredentials(writeCreds(t, newKey(t)))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range tc.calls {
			creds.see(e, signIn)
		}
		if creds.Refused("limited") != tc.want || !creds.Used("limited") {
			t.Errorf("%s: refused %v, used %v", name, creds.refused, creds.used)
		}
	}
}

// A client can have two ways to sign in, and take the other one for some of its calls.
func TestCallsWithAnotherCredential(t *testing.T) {
	const actor, issued = "emu_ActorActorActorActorAc03", "emu_IssuedIssuedIssuedIssued05"
	key := newKey(t)
	s := start(t, func(o *Options) {
		creds, err := ReadCredentials(writeCreds(t, key))
		if err != nil {
			t.Fatal(err)
		}
		o.Credentials = creds
	})
	creds := s.options.Credentials
	const members = "GET /orgs/a/members"
	for _, tc := range []struct{ line, value, want string }{
		{members, "Bearer " + actor, ""},
		{members, "Bearer a-Token-From-Elsewhere-0123456789", ""},
		{members, "Bearer " + token, "orgs/list-members"},
		{members, "token emu_Issued", "orgs/list-members"},
		{"POST /app/installations/1/access_tokens", "Bearer " + signedBy(t, key), "apps/create-installation-access-token"},
	} {
		creds.full = nil
		creds.used = nil
		s.call(t, tc.line, "Authorization: "+tc.value)
		if got := strings.Join(creds.Unlimited(), " "); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.line, got, tc.want)
		}
	}
	// The key of an App beside the key of an actor may do everything all the same.
	creds.used, creds.full = nil, nil
	if s.call(t, members, "Authorization: token emu_Issued", "X-Key: "+actor); len(creds.Unlimited()) != 1 || !creds.Used("limited") {
		t.Errorf("got %q and %v", creds.Unlimited(), creds.used)
	}
	// A token that an actor got for its secret is not of the kind that may do everything.
	creds.used, creds.full = nil, nil
	signIn := contract.SignIn{Token: &contract.TokenCall{Op: "oauth2/token"}}
	for _, one := range []struct{ op, token string }{{"oauth2/token", actor}, {"a", issued}} {
		creds.see(&report.Exchange{Match: codec.Match{Op: one.op}, Auth: contract.RecordedAuth{Kind: contract.AuthOAuth2}, Request: &codec.Request{Header: http.Header{"Authorization": {"Bearer " + one.token}}},
			Response: &codec.Response{Status: 200, Header: http.Header{}, Body: []byte(`{"access_token": "` + issued + `"}`)}}, signIn)
	}
	if got := creds.Unlimited(); len(got) > 0 {
		t.Errorf("a token of an actor counts as one that may do everything: %q", got)
	}
}

// An emulator writes its actors anew when a scenario is loaded.
func TestActorsThatComeWithAScenario(t *testing.T) {
	file := writeCreds(t, newKey(t))
	creds, err := ReadCredentials(file)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	const later = "emu_LaterLaterLaterLaterLa04"
	if err := os.WriteFile(file, []byte(strings.Replace(string(data), `"limited": "emu_ActorActorActorActorAc03"`, `"later": "`+later+`"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := creds.Renew(file); err != nil {
		t.Fatal(err)
	}
	creds.see(&report.Exchange{Request: &codec.Request{Header: http.Header{"Authorization": {"Bearer " + later}}}}, contract.SignIn{})
	if !creds.Used("later") || creds.Actors["limited"] != "" {
		t.Errorf("got %v of %v", creds.used, creds.Actors)
	}
	if creds.Renew(file+".none") == nil {
		t.Error("a file that is not there is no error")
	}
}

func TestCredentials(t *testing.T) {
	key := newKey(t)
	creds, err := ReadCredentials(writeCreds(t, key))
	if err != nil {
		t.Fatal(err)
	}
	s := start(t, func(o *Options) { o.Credentials = creds })
	const members, exchange, sso = "GET /orgs/a/members", "POST /app/installations/1/access_tokens", "GET /orgs/a/sso"
	foreign := "a-Token-From-Elsewhere-0123456789"
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	fromElsewhere := signedBy(t, newKey(t))
	for _, tc := range []struct {
		name, line, value string
		kind              string // of the credential, as it is recorded
		findings          string // that are about the credential
		sentOn            bool
	}{
		{"the token", members, "Bearer " + token, "pat", "", true},
		{"the token with the other scheme", members, "token " + token, "pat", "", true},
		{"the bearer", members, "Bearer emu_BearerBearerBearerBearer02", "bearer", "", true},
		{"an actor's token", members, "Bearer emu_ActorActorActorActorAc03", "pat", "", true},
		{"a token that the emulator issued", members, "token emu_Issued", "github-app", "", true},
		{"a token that a conformance case makes up", members, "token emu_bad_1", "", "", true},
		{"a token from elsewhere", members, "Bearer " + foreign, "", "req.foreign-credential", false},
		{"the same, on an unknown operation", sso, "Bearer " + foreign, "", "req.foreign-credential", false},
		{"the same, on the admin API", "GET /_emu/state", "Bearer " + foreign, "", "req.foreign-credential", false},
		{"no scheme", members, foreign, "", "req.auth-shape req.foreign-credential", false},
		{"no scheme, and the emulator's", members, token, "", "req.auth-shape", true},
		{"after a tab", members, "Bearer\t" + foreign, "", "req.auth-shape req.foreign-credential", false},
		{"a second word", members, "Bearer " + token + " " + foreign, "", "req.auth-shape req.foreign-credential", false},
		{"another scheme", members, "ApiKey " + foreign, "", "req.auth-shape req.foreign-credential", false},
		{"a password", members, basic("user:" + foreign), "", "req.auth-shape req.foreign-credential", false},
		{"a user that is a token", members, basic(foreign + ":x-oauth-basic"), "", "req.auth-shape req.foreign-credential", false},
		{"a password of the emulator's", members, basic("user:" + token), "", "req.auth-shape", true},
		{"the App's JWT", exchange, "Bearer " + signedBy(t, key), "github-app", "", true},
		{"a JWT that another key signed", exchange, "Bearer " + fromElsewhere, "", "req.foreign-credential", false},
		{"no JWT on the exchange", exchange, "Bearer " + foreign, "", "req.auth-shape", true},
		{"a JWT from elsewhere on another operation", members, "Bearer " + fromElsewhere, "", "req.foreign-credential", false},
	} {
		before := s.stub.count()
		status, body, _ := s.call(t, tc.line, "Authorization: "+tc.value)
		r := s.lastRecord(t)
		var about []string
		for _, f := range r.Findings {
			if f.Kind == contract.ReqAuthShape || f.Kind == contract.ReqForeignCredential {
				about = append(about, f.Kind)
			}
		}
		if got := strings.Join(about, " "); got != tc.findings || r.Request.Auth.Kind != tc.kind {
			t.Errorf("%s: got %q for the kind %q, want %q for %q", tc.name, got, r.Request.Auth.Kind, tc.findings, tc.kind)
		}
		if sent := s.stub.count() > before; sent != tc.sentOn || !sent && (status != 401 || !strings.Contains(body, "message")) {
			t.Errorf("%s: sent on: %v, and the client got %d %s", tc.name, sent, status, body)
		}
	}
	files, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(s.dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{foreign, fromElsewhere, token} {
			if strings.Contains(string(data), secret) {
				t.Errorf("%s holds a credential", f.Name())
			}
		}
	}
	if got := s.judge(t, "none").Reasons; len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), "req.foreign-credential") {
		t.Errorf("a gate that records only passes foreign credentials: %q", got)
	}
}

func TestWithoutCredentialsNoJWTIsAccepted(t *testing.T) {
	s := start(t)
	s.call(t, "POST /app/installations/1/access_tokens", "Authorization: Bearer "+signedBy(t, newKey(t)))
	if r := s.lastRecord(t); !strings.Contains(kinds(r), contract.ReqForeignCredential) || s.stub.count() != 0 {
		t.Errorf("got %q", kinds(r))
	}
}

func TestReadCredentialsRefuses(t *testing.T) {
	const secret = "Planted-Value"
	for name, tc := range map[string]struct{ file, text, want string }{
		"no key":          {"key", "", "no such file"},
		"a damaged key":   {"key", secret, "is not the PEM of an RSA private key"},
		"another PEM":     {"key", "-----BEGIN X-----\nUGxhbnRlZC1WYWx1ZQ==\n-----END X-----\n", "is not the PEM of an RSA private key"},
		"a damaged file":  {"creds.json", `{"token": "` + secret, "not JSON"},
		"a foreign token": {"creds.json", `{"token": "` + secret + `", "bearer": "` + secret + `", "app": {"id": 1, "installationId": 1, "keyFile": "key"}}`, "must be a token that starts with emu_"},
	} {
		file := filepath.Join(filepath.Dir(writeCreds(t, newKey(t))), tc.file)
		var err error
		if tc.text == "" {
			err = os.Remove(file)
		} else {
			err = os.WriteFile(file, []byte(tc.text), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadCredentials(filepath.Join(filepath.Dir(file), "creds.json"))
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

// Every Authorization header counts, not only the first.
func TestASecondCredential(t *testing.T) {
	s := start(t)
	req, err := http.NewRequest(http.MethodGet, s.URL()+"/orgs/a/members", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header["Authorization"] = []string{"Bearer " + token, "Bearer Token-From-Elsewhere"}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if r := s.lastRecord(t); !strings.Contains(kinds(r), contract.ReqForeignCredential) || resp.StatusCode != 401 || s.stub.count() != 0 {
		t.Errorf("got %d with %q", resp.StatusCode, kinds(r))
	}
}

// Whose a credential is decides, and not where it stands.
func TestCredentialsInOtherPlaces(t *testing.T) {
	real := "gh" + "p_" + strings.Repeat("aB3", 12) // made here, so that no scanner takes this file for a leak
	key := newKey(t)
	creds, err := ReadCredentials(writeCreds(t, key))
	if err != nil {
		t.Fatal(err)
	}
	s := start(t, func(o *Options) { o.Credentials = creds })
	good := "Authorization: Bearer " + token
	for _, tc := range []struct {
		name, line string
		headers    []string
		at         string // of the finding; empty: accepted
	}{
		{"a minted value in another header", "GET /orgs/a/members", []string{good, "X-Api-Key: " + token}, ""},
		{"the App's JWT in another header", "GET /orgs/a/members", []string{good, "X-Jwt: " + signedBy(t, key)}, ""},
		{"an opaque value in another header", "GET /orgs/a/members", []string{good, "X-Api-Key: some-opaque-value-0123456789"}, ""},
		{"an opaque value in a cookie", "GET /orgs/a/members", []string{good, "Cookie: session=0123456789abcdef0123456789abcdef"}, ""},
		{"a real token in another header", "GET /orgs/a/members", []string{good, "X-Api-Key: " + real}, "header/x-api-key"},
		{"a key of Google", "GET /orgs/a/members", []string{good, "X-Goog-Api-Key: AI" + "za" + strings.Repeat("aB3", 12)[:35]}, "header/x-goog-api-key"},
		{"a real token in a cookie", "GET /orgs/a/members", []string{good, "Cookie: a=b; session=" + real}, "header/cookie"},
		{"a real token in the query", "GET /orgs/a/members?access_token=" + real, []string{good}, "query/access_token"},
		{"as a name in the query", "GET /orgs/a/members?" + real, []string{good}, "query/[redacted]"},
		{"in a query that cannot be read", "GET /orgs/a/members?a=%zz" + real, []string{good}, "query"},
		{"in the path", "GET /orgs/" + real + "/members", []string{good}, "path"},
		{"in the path, escaped", "GET /orgs/" + strings.Replace(real, "p", "%70", 1) + "/members", []string{good}, "path"},
		{"in a path that nobody knows", "GET /nothing/" + real, []string{good}, "path"},
		{"as the user beside the emulator's password", "GET /orgs/a/members", []string{"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(real+":"+token))}, "header/authorization"},
		{"on the exchange", "POST /app/installations/1/access_tokens", []string{"Authorization: Bearer " + real}, "header/authorization"},
	} {
		before := s.stub.count()
		status, _, _ := s.call(t, tc.line, tc.headers...)
		var at []string
		for _, f := range s.lastRecord(t).Findings {
			if f.Kind == contract.ReqForeignCredential {
				at = append(at, f.At)
			}
		}
		if sent := s.stub.count() > before; strings.Join(at, " ") != tc.at || sent != (tc.at == "") || !sent && status != 401 {
			t.Errorf("%s: got %q with %d, sent on: %v, want %q", tc.name, at, status, sent, tc.at)
		}
	}
	files, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if data, err := os.ReadFile(filepath.Join(s.dir, f.Name())); err != nil || strings.Contains(string(data), real) {
			t.Errorf("%s holds a real token, or cannot be read: %v", f.Name(), err)
		}
	}
}

// One in some thousand signatures has the shape of a token in it. Here it is the claims, which can be chosen,
// and at the start of the third part it would even be a word of its own.
func TestAnOwnJWTThatLooksLikeAToken(t *testing.T) {
	key := newKey(t)
	creds, err := ReadCredentials(writeCreds(t, key))
	if err != nil {
		t.Fatal(err)
	}
	const head = `{"iss":"1001","iat":1700000000,"exp":1700000120,"xy":"` // a multiple of three bytes, so that what follows stands alone
	inside := "Zigh" + "p_" + strings.Repeat("Zm9v", 5) + "Zm"
	claims := base64.RawURLEncoding.EncodeToString([]byte(head)) + inside + base64.RawURLEncoding.EncodeToString([]byte(`"}`))
	own, other := signed(t, key, claims), signed(t, newKey(t), claims)
	if len(head)%3 != 0 || !secret.Anywhere(own) || !creds.own(own) || creds.own(other) {
		t.Fatalf("%d, %v, %v", len(head), creds.own(own), creds.own(other))
	}
	real := "gh" + "p_" + strings.Repeat("aB3", 12)
	for _, r := range []*codec.Request{
		{Header: http.Header{"Authorization": {"Bearer " + own}}}, {Header: http.Header{"X-Other": {own}}}, {Header: http.Header{"Cookie": {"a=" + own}}}, {RawQuery: "a=" + own}, {RawQuery: "a=%zz," + own},
		{Path: "/a/" + own}, {Body: []byte(`{"a": "` + own + `"}`)}, {Body: []byte("a=" + own)},
	} {
		if got := creds.foreign(r, contract.SignIn{}, []string{"Authorization"}); len(got) != 0 {
			t.Errorf("the emulator's own JWT is foreign: %v", got)
		}
	}
	// A real one beside it is foreign all the same.
	for _, r := range []*codec.Request{
		{Header: http.Header{"Authorization": {"Bearer " + other}}}, {Header: http.Header{"X-Other": {own + " " + real}}}, {RawQuery: "a=" + own + "&b=" + real}, {RawQuery: "a=%zz," + own + "," + real},
		{Path: "/" + own + "/" + real}, {Body: []byte(`{"a": "` + own + `", "b": "` + real + `"}`)},
	} {
		if got := creds.foreign(r, contract.SignIn{}, []string{"Authorization"}); len(got) != 1 {
			t.Errorf("%+v: got %v", r, got)
		}
	}
}

// The signature of this JWT begins like a token of GitHub. One in four million does, so the primes of its key and
// its claims were searched for; the key was made for this test, and nothing else uses it.
func TestAnOwnSignatureThatBeginsLikeAToken(t *testing.T) {
	const p, q = "cc03f9cf70ced0df00199e2387240a3bb0ab7e66c0fd020318ccbc0dad653c7f514558d184711ffc6e28c2b958f0bb32d6ab9fb854314bfd027553151f45840f",
		"fe0d8354066b18527a93168f2116ffeda38feee70e1e5042f1d21306a72840cd92b1e3ebbf3fb0980a0ce3385d209caa54903d9591d87703eee379a272779b2f"
	one := big.NewInt(1)
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{E: 65537}}
	for _, text := range []string{p, q} {
		prime, ok := new(big.Int).SetString(text, 16)
		if !ok {
			t.Fatal(text)
		}
		key.Primes = append(key.Primes, prime)
	}
	key.N = new(big.Int).Mul(key.Primes[0], key.Primes[1])
	phi := new(big.Int).Mul(new(big.Int).Sub(key.Primes[0], one), new(big.Int).Sub(key.Primes[1], one))
	key.D = new(big.Int).ModInverse(big.NewInt(int64(key.E)), phi)
	key.Precompute()
	own := signed(t, key, base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"1001","iat":1700000000,"exp":1700000120,"n":3824083}`)))
	creds := &Credentials{key: &key.PublicKey}
	if !secret.Found(own) || !creds.own(own) {
		t.Fatalf("found %v, own %v", secret.Found(own), creds.own(own))
	}
	for _, r := range []*codec.Request{{Header: http.Header{"Authorization": {"Bearer " + own}}}, {Header: http.Header{"X-Other": {own}}}, {RawQuery: "a=" + own}, {Path: "/" + own}, {Body: []byte(`{"a": "` + own + `"}`)}, {Body: []byte(base64.StdEncoding.EncodeToString([]byte(own)))}} {
		if got := creds.foreign(r, contract.SignIn{}, []string{"Authorization"}); len(got) != 0 {
			t.Errorf("the emulator's own JWT is foreign: %v", got)
		}
		if got := (&Credentials{key: &newKey(t).PublicKey}).foreign(r, contract.SignIn{}, []string{"Authorization"}); len(got) != 1 {
			t.Errorf("that of another emulator: %v", got)
		}
	}
}

func TestARealTokenInABody(t *testing.T) {
	real := "gh" + "p_" + strings.Repeat("aB3", 12)
	s := start(t)
	zip := func(text string) string {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		if _, err := w.Write([]byte(strings.Repeat("a line of a file ", 40) + text)); err != nil || w.Close() != nil { // what is short is not compressed
			t.Fatal(err)
		}
		if secret.Anywhere(out.String()) {
			t.Fatal("the token stands in the compressed text as it is")
		}
		return out.String()
	}
	for name, tc := range map[string]struct {
		body    string
		foreign bool
	}{
		"in gzip":             {zip(`{"a": "` + real + `"}`), true},
		"in base64 in gzip":   {zip(`{"a": "` + base64.StdEncoding.EncodeToString([]byte("user:"+real)) + `"}`), true},
		"in gzip that is cut": {zip(real + " ")[:len(zip(real+" "))-8], true},
		"own in gzip":         {zip(`{"a": "` + token + `"}`), false},
		"in a field":          {`{"a": ["` + real + `"]}`, true},
		"as a name":           {`{"` + real + `": 1}`, true},
		"with escapes":        {`{"a": "` + strings.Replace(real, "_", `\u005f`, 1) + `"}`, true},
		"in a form":           {"a=b&c=" + strings.Replace(real, "_", "%5F", 1), true},
		"in text":             {"see " + real, true},
		"in base64":           {`{"a": "` + base64.StdEncoding.EncodeToString([]byte("user:"+real)) + `"}`, true},
		"own in base64":       {`{"a": "` + base64.StdEncoding.EncodeToString([]byte("user:"+token)) + `"}`, false},
		"an unknown value":    {`{"password": "some-opaque-value-0123456789"}`, false},
		"the emulator's":      {`{"a": "` + token + `"}`, false},
		"the start of a name": {`{"a": "gh` + `p_"}`, false},
	} {
		before := s.stub.count()
		req, err := http.NewRequest(http.MethodPost, s.URL()+"/orgs/a/teams", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		r := s.lastRecord(t)
		found := slices.ContainsFunc(r.Findings, func(f contract.Finding) bool { return f.Kind == contract.ReqForeignCredential && f.At == "body" })
		if sent := s.stub.count() > before; found != tc.foreign || sent == tc.foreign {
			t.Errorf("%s: found %v, sent on %v", name, found, sent)
		}
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "*"))
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	for _, name := range files {
		if data, err := os.ReadFile(name); err != nil || strings.Contains(string(data), real) {
			t.Errorf("%s holds the token, or cannot be read: %v", name, err)
		}
	}
}

// For every kind of auth a token of a known shape is found in base64 too, and what the emulator made is not foreign there.
func TestARealTokenInBase64(t *testing.T) {
	key := newKey(t)
	creds, err := ReadCredentials(writeCreds(t, key))
	if err != nil {
		t.Fatal(err)
	}
	for text, foreign := range map[string]bool{"gh" + "p_" + strings.Repeat("aB3", 12): true, token: false, signedBy(t, key): false} {
		for name, encoded := range map[string]string{
			"standard": base64.StdEncoding.EncodeToString([]byte("~~~???" + text)), "for addresses": base64.RawURLEncoding.EncodeToString([]byte("~~~???:" + text)),
		} {
			for at, r := range map[string]*codec.Request{
				"header/x-auth": {Header: http.Header{"X-Auth": {encoded}}},
				"query/a":       {RawQuery: "a=" + url.QueryEscape(encoded)}, "query": {RawQuery: "a=%zz," + encoded}, "path": {Path: "/a/things/" + encoded}, "body": {Body: []byte("a=" + url.QueryEscape(encoded))},
			} {
				want := []string{at}
				if !foreign {
					want = nil
				}
				if got := creds.foreign(r, contract.SignIn{}, []string{"Authorization"}); !slices.Equal(got, want) {
					t.Errorf("%s, %s: got %q, want %q", at, name, got, want)
				}
			}
		}
	}
}

// A kind of auth with a header of its own: the emulator's key passes there, and nothing else does. What
// Authorization has is then judged like any other header.
func TestAuthInAnotherHeader(t *testing.T) {
	const opaque = "some-opaque-value-0123456789"
	var c *Credentials
	for _, tc := range []struct {
		h    http.Header
		want string
	}{
		{http.Header{"X-Api-Key": {token}}, ""},
		{http.Header{"X-Api-Key": {opaque}}, "header/x-api-key"},
		{http.Header{"X-Api-Key": {token, opaque}}, "header/x-api-key"},
		{http.Header{"X-Api-Key": {token}, "Authorization": {"Bearer " + opaque}}, ""},
		{http.Header{"X-Api-Key": {token}, "Authorization": {"Bearer gh" + "p_" + strings.Repeat("a", 36)}}, "header/authorization"},
	} {
		if got := strings.Join(c.foreign(&codec.Request{Header: tc.h}, contract.SignIn{}, []string{"X-Api-Key"}), " "); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.h, got, tc.want)
		}
	}
}

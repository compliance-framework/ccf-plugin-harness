package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/forged"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

const (
	jwtTokenURL  = "https://auth.vendor.invalid/token"
	jwtTokenPath = "http://127.0.0.1:1234"
	account      = "emu-abcdefgh@example.iam.gserviceaccount.com"
)

func jwtFolder(t *testing.T, own string) *contract.Folder {
	t.Helper()
	folder, err := contract.Open(os.DirFS(madeup.Folder(t, madeup.Vendor{Auth: []string{contract.AuthJWTBearer}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\njwtBearer: " + own + "\n"})))
	if err != nil {
		t.Fatal(err)
	}
	return folder
}

// withClient writes what the kit does for jwt-bearer, and gives the path of creds.json. Of files each is written in the
// place of the one that belongs there.
func withClient(t *testing.T, app, key *rsa.PrivateKey, google bool, files map[string]string) string {
	t.Helper()
	name := writeCreds(t, app)
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	client, file := `{"clientId": "emu_ClientClientClientClient04", "keyId": "k", "keyFile": "client-key.pem"}`, "client-key.pem"
	if google {
		client, file = `{"clientId": "`+account+`", "keyId": "k", "credentialsFile": "service-account.json"}`, "service-account.json"
		whole, err := json.Marshal(map[string]string{"type": "service_account", "client_email": account, "private_key_id": "k", "private_key": text, "token_uri": jwtTokenURL})
		if err != nil {
			t.Fatal(err)
		}
		text = string(whole)
	}
	all := map[string]string{"creds.json": strings.TrimSuffix(strings.TrimSpace(string(data)), "}") + `, "jwtBearer": ` + client + "}", file: text}
	for name, text := range files {
		all[name] = text
	}
	for one, text := range all {
		if err := os.WriteFile(filepath.Join(filepath.Dir(name), one), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return name
}

func TestReadTheClientsKey(t *testing.T) {
	app, key := newKey(t), newKey(t)
	for _, google := range []bool{false, true} {
		c, err := ReadCredentials(withClient(t, app, key, google, nil))
		if err != nil {
			t.Fatal(err)
		}
		if !key.PublicKey.Equal(c.client) || !app.PublicKey.Equal(c.key) {
			t.Error("the keys are not those of the files")
		}
	}
	const marker = "planted-value"
	other := `{"client_email": "` + marker + `", "private_key_id": "k", "private_key": "` + marker + `"}`
	for name, tc := range map[string]struct {
		google bool
		files  map[string]string
		want   string
	}{
		"no key":                 {false, map[string]string{"client-key.pem": marker}, "client-key.pem: is not the PEM of an RSA private key"},
		"the file of another":    {true, map[string]string{"service-account.json": other}, "is not the file of the client in creds.json"},
		"another key id":         {true, map[string]string{"service-account.json": `{"client_email": "` + account + `", "private_key_id": "` + marker + `"}`}, "is not the file of the client in creds.json"},
		"a file that is no JSON": {true, map[string]string{"service-account.json": marker}, "is not the file of the client in creds.json"},
		"a file without a key":   {true, map[string]string{"service-account.json": `{"client_email": "` + account + `", "private_key_id": "k", "private_key": "` + marker + `"}`}, "service-account.json: is not the PEM"},
	} {
		if _, err := ReadCredentials(withClient(t, app, key, tc.google, tc.files)); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), marker) {
			t.Errorf("%s: got %v, want %s", name, err, tc.want)
		}
	}
	gone := withClient(t, app, key, true, nil)
	if err := os.Remove(filepath.Join(filepath.Dir(gone), "service-account.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCredentials(gone); err == nil {
		t.Error("the file is not there, and nobody says so")
	}
}

// A proxy that could not tell whose a JWT is does not start.
func TestAProxyNeedsTheClient(t *testing.T) {
	app, key := newKey(t), newKey(t)
	plain, err := ReadCredentials(writeCreds(t, app))
	if err != nil {
		t.Fatal(err)
	}
	pemFile, err := ReadCredentials(withClient(t, app, key, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	google, err := ReadCredentials(withClient(t, app, key, true, nil))
	if err != nil {
		t.Fatal(err)
	}
	keyAlone, inFile := jwtFolder(t, "{ uses: [bearer] }"), jwtFolder(t, "{ uses: [bearer], credentialsFile: google-service-account }")
	for name, tc := range map[string]struct {
		folder *contract.Folder
		creds  *Credentials
		want   string
	}{
		"no credentials":       {keyAlone, nil, "name the file with --creds"},
		"no client":            {keyAlone, plain, "creds.json has no client"},
		"a client with a file": {keyAlone, google, "creds.json has no client"},
		"a client without one": {inFile, pemFile, "creds.json has no client"},
		"a key alone":          {keyAlone, pemFile, ""},
		"a file":               {inFile, google, ""},
	} {
		if err := tc.creds.readyForJWT(tc.folder.SignIn); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	if _, err := Start(t.Context(), Options{Folder: keyAlone, Listen: "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "--creds") {
		t.Errorf("Start: %v", err)
	}
	if err := (*Credentials)(nil).readyForJWT(contract.SignIn{Kinds: []string{contract.AuthJWTBearer}}); err != nil {
		t.Errorf("a folder that has nothing yet: %v", err)
	}
}

func TestWriteClientFile(t *testing.T) {
	app, key := newKey(t), newKey(t)
	const here = "http://127.0.0.1:1234/token"
	name := withClient(t, app, key, true, nil)
	c, err := ReadCredentials(name)
	if err != nil {
		t.Fatal(err)
	}
	beside := filepath.Join(filepath.Dir(name), "service-account.json")
	before, err := os.ReadFile(beside)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file, err := c.WriteClientFile(dir, here)
	if err != nil || filepath.Dir(file) != dir {
		t.Fatalf("got %s, %v", file, err)
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("got %v, %v", info, err)
	}
	var was, is map[string]string
	data, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(data, &is) != nil || json.Unmarshal(before, &was) != nil {
		t.Fatal(err)
	}
	if is["token_uri"] != here || was["token_uri"] != jwtTokenURL {
		t.Errorf("the token addresses are %s and %s", is["token_uri"], was["token_uri"])
	}
	for name := range was {
		if name != "token_uri" && is[name] != was[name] {
			t.Errorf("the copy has another %s", name)
		}
	}
	if after, err := os.ReadFile(beside); err != nil || string(after) != string(before) {
		t.Errorf("the file of the emulator is another now, %v", err)
	}
	name = withClient(t, app, key, false, nil)
	if c, err = ReadCredentials(name); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	if file, err := c.WriteClientFile(empty, here); err != nil || file != filepath.Join(filepath.Dir(name), "client-key.pem") {
		t.Errorf("a key alone: %s, %v", file, err)
	}
	if left, err := os.ReadDir(empty); err != nil || len(left) != 0 {
		t.Errorf("there is a second copy of the key: %v, %v", left, err)
	}
	for _, c := range []*Credentials{nil, {}} {
		if _, err := c.WriteClientFile(empty, here); err == nil {
			t.Error("a file for nobody")
		}
	}
}

// What only the emulator's credentials tell of a JWT, and where one stands that belongs elsewhere.
func TestWhatIsWrongWithAClientsJWT(t *testing.T) {
	app, key, now := newKey(t), newKey(t), time.Now()
	c, err := ReadCredentials(withClient(t, app, key, true, nil))
	if err != nil {
		t.Fatal(err)
	}
	folder := jwtFolder(t, `{ uses: [bearer, grant], tokenUrl: "`+jwtTokenURL+`", credentialsFile: google-service-account }`)
	api := forged.Good(account, "", now)
	good := forged.Sign(t, key, "k", api, nil)
	call := func(token string, change func(*codec.Request)) *codec.Request {
		r := &codec.Request{Method: "GET", Base: jwtTokenPath, Path: "/things", Header: http.Header{"Authorization": {"Bearer " + token}}}
		if change != nil {
			change(r)
		}
		return r
	}
	grant := func(assertion string, change func(*codec.Request)) *codec.Request {
		r := &codec.Request{Method: "POST", Base: jwtTokenPath, Path: "/token", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			Body: []byte("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion)}
		if change != nil {
			change(r)
		}
		return r
	}
	assertion := func(change forged.Claims) string {
		return forged.Sign(t, key, "k", forged.Good(account, jwtTokenURL, now), change)
	}
	const inHeader, wrongPlace = "header/authorization", "has a JWT that the client signed, which belongs into Authorization"
	past := forged.Claims{"iat": now.Add(-time.Hour).Unix(), "exp": now.Add(-time.Second).Unix()}
	for name, tc := range map[string]struct {
		req      *codec.Request
		at, rule string // empty: nothing
		client   bool   // the request is of the client
	}{
		"a call":                         {call(good, nil), "", "", true},
		"a call with a token":            {call("emu_given", nil), "", "", true},
		"a call with a fixed token":      {call(c.Token, nil), inHeader, "is a fixed token", false},
		"a call with the other one":      {call(c.Bearer, nil), inHeader, "is a fixed token", false},
		"a call with an actor's token":   {call("emu_ActorActorActorActorAc03", nil), "", "", false},
		"a call with a bad token":        {call("emu_bad_token", nil), "", "", false},
		"a call that ran out":            {call(forged.Sign(t, key, "k", api, past), nil), inHeader, "has run out", true},
		"a call with another kid":        {call(forged.Sign(t, key, "x", api, nil), nil), inHeader, "has a kid that is not", true},
		"a call of another client":       {call(forged.Sign(t, key, "k", forged.Good("other", "", now), nil), nil), inHeader, "has an iss that is not", true},
		"a call dated ahead":             {call(forged.Sign(t, key, "k", api, forged.Claims{"iat": now.Add(5 * time.Minute).Unix()}), nil), inHeader, "more than a minute ahead", true},
		"a call with the App's key":      {call(forged.Sign(t, app, "k", api, nil), nil), inHeader, "is not signed with the client's key", false},
		"a grant":                        {grant(assertion(nil), nil), "", "", true},
		"a grant for this run":           {grant(assertion(forged.Claims{"aud": jwtTokenPath + "/token"}), nil), "", "", true},
		"a grant that ran out":           {grant(assertion(past), nil), "/assertion", "has run out", true},
		"a grant with the App's key":     {grant(forged.Sign(t, app, "k", forged.Good(account, jwtTokenURL, now), nil), nil), "/assertion", "is not signed with the client's key", false},
		"a grant with it in a header":    {grant(assertion(nil), func(r *codec.Request) { r.Header.Set("X-Jwt", good) }), "header/x-jwt", wrongPlace, true},
		"one in another header":          {call(good, func(r *codec.Request) { r.Header.Set("X-Jwt", "a "+good) }), "header/x-jwt", wrongPlace, true},
		"one in the query":               {call(good, func(r *codec.Request) { r.RawQuery = "a=" + good }), "query", wrongPlace, true},
		"one in the path":                {call(good, func(r *codec.Request) { r.Path = "/things/" + good }), "path", wrongPlace, true},
		"one in the body":                {call(good, func(r *codec.Request) { r.Body = []byte(`{"a":"` + good + `"}`) }), "body", wrongPlace, true},
		"another's JWT in another place": {call(good, func(r *codec.Request) { r.Header.Set("X-Jwt", signedBy(t, newKey(t))) }), "", "", true},
	} {
		op := "listThings"
		if tc.req.Path == "/token" {
			op = contract.TokenOperation
		}
		got := c.astray(tc.req, op, folder.SignIn)
		if tc.rule == "" && len(got) != 0 || tc.rule != "" && (len(got) != 1 || got[0].Kind != contract.ReqAuthShape || got[0].At != tc.at || !strings.Contains(got[0].Rule, tc.rule)) {
			t.Errorf("%s: got %v, want %q at %s", name, got, tc.rule, tc.at)
		}
		if client := c.isJWTClient(tc.req, op, folder.SignIn); client != tc.client {
			t.Errorf("%s: it is of the client: %v", name, client)
		}
	}
	var nobody *Credentials
	if nobody.isJWTClient(call(good, nil), "listThings", folder.SignIn) || nobody.astray(call(good, nil), "listThings", folder.SignIn) != nil || nobody.own(good) {
		t.Error("without credentials a JWT is the client's")
	}
	if !c.own(good) || !c.own(account) || c.own("emu-other@example.iam.gserviceaccount.com") {
		t.Error("what the emulator made")
	}
}

// A client with a secret beside one that signs its calls: neither rule takes the other's place.
func TestASecretBesideASignedJWT(t *testing.T) {
	app, key := newKey(t), newKey(t)
	c, err := ReadCredentials(withClient(t, app, key, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	const secret = "emu_SecretSecretSecretSecret05"
	c.OAuth2 = &contract.CredsOAuth2{ClientID: "emu_id", ClientSecret: secret}
	signIn := contract.SignIn{Kinds: []string{contract.AuthOAuth2, contract.AuthJWTBearer}, Token: &contract.TokenCall{Op: contract.TokenOperation},
		JWT: &contract.JWTCall{JWTBearer: contract.JWTBearer{Uses: []string{contract.JWTAsToken}}}}
	good := forged.Sign(t, key, "k", forged.Good("emu_ClientClientClientClient04", "", time.Now()), nil)
	req := &codec.Request{Path: "/things", Header: http.Header{"Authorization": {"Bearer " + good}, "X-Secret": {secret}, "X-Jwt": {good}}}
	if got := c.astray(req, "listThings", signIn); len(got) != 2 || got[0].At != "header/x-jwt" || got[1].At != "header/x-secret" {
		t.Errorf("got %v", got)
	}
	req.Header = http.Header{"Authorization": {"Bearer " + c.Token}}
	if got := c.astray(req, "listThings", signIn); len(got) != 1 || !strings.HasPrefix(got[0].Rule, "is a fixed token") {
		t.Errorf("a fixed token: %v", got)
	}
}

// Where clients sign a JWT, one that the emulator's keys did not sign is foreign wherever it stands.
func TestAJWTOfAnotherKeyIsForeignEverywhere(t *testing.T) {
	app, key, now := newKey(t), newKey(t), time.Now()
	c, err := ReadCredentials(withClient(t, app, key, true, nil))
	if err != nil {
		t.Fatal(err)
	}
	signIn := jwtFolder(t, `{ uses: [bearer, grant], tokenUrl: "`+jwtTokenURL+`", credentialsFile: google-service-account }`).SignIn
	good := forged.Sign(t, key, "k", forged.Good(account, "", now), nil)
	zip := func(text string) []byte {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		if _, err := w.Write([]byte(text)); err != nil || w.Close() != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	form := "grant_type=x&subject_token="
	places := map[string]struct {
		at  string
		put func(r *codec.Request, text string)
	}{
		"a header":          {"header/x-jwt", func(r *codec.Request, text string) { r.Header.Set("X-Jwt", "Bearer "+text) }},
		"a cookie":          {"header/cookie", func(r *codec.Request, text string) { r.Header.Set("Cookie", "a=b; s="+text+"; c=d") }},
		"an escaped cookie": {"header/cookie", func(r *codec.Request, text string) { r.Header.Set("Cookie", "s="+strings.ReplaceAll(text, ".", "%2E")) }},
		"binary metadata": {"header/x-jwt-bin", func(r *codec.Request, text string) {
			r.Header.Set("X-Jwt-Bin", base64.RawStdEncoding.EncodeToString([]byte("\x0a\x05"+text)))
		}},
		"padded metadata": {"header/x-jwt-bin", func(r *codec.Request, text string) {
			r.Header.Set("X-Jwt-Bin", "AAAA, "+base64.StdEncoding.EncodeToString([]byte(text+" ")))
		}},
		"plain in metadata":   {"header/x-jwt-bin", func(r *codec.Request, text string) { r.Header.Set("X-Jwt-Bin", text) }},
		"the query":           {"query/a", func(r *codec.Request, text string) { r.RawQuery = "a=" + text }},
		"a name in the query": {"query/" + "NAME", func(r *codec.Request, text string) { r.RawQuery = text + "=a" }},
		"a query that breaks": {"query", func(r *codec.Request, text string) { r.RawQuery = "a=%zz" + text }},
		"the path":            {"path", func(r *codec.Request, text string) { r.Path = "/things/" + text }},
		"an escaped path":     {"path", func(r *codec.Request, text string) { r.Path = "/things/" + strings.ReplaceAll(text, "e", "%65") }},
		"JSON":                {"body", func(r *codec.Request, text string) { r.Body = []byte(`{"a":["` + text + `"]}`) }},
		"escaped JSON": {"body", func(r *codec.Request, text string) {
			r.Body = []byte(`{"a":"` + strings.ReplaceAll(text, "e", `\u0065`) + `"}`)
		}},
		"a form":            {"body", func(r *codec.Request, text string) { r.Body = []byte(form + text) }},
		"an escaped form":   {"body", func(r *codec.Request, text string) { r.Body = []byte(form + strings.ReplaceAll(text, "e", "%65")) }},
		"a compressed body": {"body", func(r *codec.Request, text string) { r.Body = zip(form + text) }},
		"base64 in a header": {"header/x-registry-auth", func(r *codec.Request, text string) {
			r.Header.Set("X-Registry-Auth", base64.URLEncoding.EncodeToString([]byte(`{"username":"oauth2accesstoken","password":"`+text+`"}`)))
		}},
		"base64 in metadata": {"header/x-thing", func(r *codec.Request, text string) {
			r.Header.Set("X-Thing", base64.RawStdEncoding.EncodeToString([]byte(text)))
		}},
		"base64 in binary metadata": {"header/x-thing-bin", func(r *codec.Request, text string) {
			r.Header.Set("X-Thing-Bin", base64.StdEncoding.EncodeToString([]byte("a "+base64.StdEncoding.EncodeToString([]byte(text)))))
		}},
		"base64 in the query": {"query/a", func(r *codec.Request, text string) {
			r.RawQuery = "a=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("~~~"+text)))
		}},
		"base64 in the path": {"path", func(r *codec.Request, text string) {
			r.Path = "/things/" + base64.RawURLEncoding.EncodeToString([]byte(text))
		}},
		"base64 in JSON": {"body", func(r *codec.Request, text string) {
			r.Body = []byte(`{"a":"` + base64.StdEncoding.EncodeToString([]byte("\x00\xff "+text+"\x00")) + `"}`)
		}},
		"base64 in JSON with escapes": {"body", func(r *codec.Request, text string) {
			r.Body = []byte(`{"a":"` + strings.ReplaceAll(base64.StdEncoding.EncodeToString([]byte(text)), "a", `\u0061`) + `"}`)
		}},
		"base64 in a form": {"body", func(r *codec.Request, text string) {
			r.Body = []byte(form + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("???"+text))))
		}},
		"base64 in a compressed body": {"body", func(r *codec.Request, text string) {
			r.Body = zip(`{"a":"` + base64.StdEncoding.EncodeToString([]byte(text)) + `"}`)
		}},
		"a message": {"body", func(r *codec.Request, text string) {
			r.Body = []byte("\x00\x00\x00\x05\x00\x0a\x80\x41" + text + "\x10\x01")
		}},
	}
	other := forged.JWTs(t, key, "k", forged.Good(account, "", now), now)
	for name, place := range places {
		found := func(signIn contract.SignIn, text string) string {
			r := &codec.Request{Method: "POST", Path: "/things", Header: http.Header{"Authorization": {"Bearer " + good}}}
			place.put(r, text)
			return strings.ReplaceAll(strings.Join(c.foreign(r, signIn, codec.AuthHeaders(signIn)), " "), text, "NAME")
		}
		for kind, one := range other {
			want := ""
			if one.Foreign {
				want = place.at
			}
			if strings.HasSuffix(one.Text, ".") && name == "a name in the query" { // a dot at the end
				continue
			}
			if got := found(signIn, one.Text); got != want {
				t.Errorf("%s in %s: got %q, want %q", kind, name, got, want)
			}
		}
		for kind, text := range map[string]string{"the client's JWT": good, "the App's JWT": signedBy(t, app), "a file": "key-review.things.json"} {
			if got := found(signIn, text); got != "" {
				t.Errorf("%s in %s: got %q", kind, name, got)
			}
		}
		// For other kinds of auth a JWT stays what it was: something that nobody can tell anything of.
		if got := found(contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{"X-Key": ""}}, other["another key"].Text); got != "" {
			t.Errorf("another kind of auth, in %s: got %q", name, got)
		}
	}
	// What the emulator gave comes back, such as the token of a page. It is no credential for that.
	page := other["another key"].Text
	in := base64.StdEncoding.EncodeToString([]byte(`{"next":"` + page + `"}`))
	for name, resp := range map[string]*codec.Response{
		"JSON": {Body: []byte(`{"nextPageToken":"` + page + `"}`)}, "base64": {Body: []byte(`{"nextPageToken":"` + in + `"}`)}, "a compressed body": {Body: zip(page)},
		"a header": {Header: http.Header{"X-Next": {page}}}, "binary metadata": {Trailer: http.Header{"X-Next-Bin": {base64.RawStdEncoding.EncodeToString([]byte(page))}}},
		"base64 in binary metadata": {Trailer: http.Header{"X-Next-Bin": {base64.RawStdEncoding.EncodeToString([]byte("a " + in))}}},
	} {
		c, err := ReadCredentials(withClient(t, app, key, true, nil))
		if err != nil {
			t.Fatal(err)
		}
		back := &codec.Request{RawQuery: "pageToken=" + url.QueryEscape(page) + "&b=" + url.QueryEscape(in)}
		if got := c.foreign(back, signIn, nil); len(got) != 2 {
			t.Errorf("%s: before it was given: %q", name, got)
		}
		c.remember(&report.Exchange{Request: &codec.Request{}}, resp, contract.SignIn{})
		if got := c.foreign(back, signIn, nil); len(got) != 2 {
			t.Errorf("%s: for another kind of auth: %q", name, got)
		}
		c.remember(&report.Exchange{Request: &codec.Request{}}, resp, signIn)
		if got := c.foreign(back, signIn, nil); len(got) != 0 {
			t.Errorf("%s: after it was given: %q", name, got)
		}
		with := &codec.Request{Header: http.Header{"Authorization": {"Bearer " + page}}, RawQuery: "a=" + other["no signature"].Text}
		if got := c.foreign(with, signIn, codec.AuthHeaders(signIn)); len(got) != 2 {
			t.Errorf("%s: nobody signs in with it, and another is foreign: %q", name, got)
		}
	}
	view := &report.Exchange{Request: &codec.Request{}, Viewer: viewOf(page)}
	if c.remember(view, &codec.Response{Body: []byte("a message")}, signIn); !c.gave(page) || c.gave(good) {
		t.Error("a JWT that only the view of a message has is not kept")
	}
	var nobody *Credentials
	nobody.remember(&report.Exchange{}, &codec.Response{}, signIn)
	if got := nobody.foreign(&codec.Request{Header: http.Header{"X-Jwt": {good}}}, signIn, nil); len(got) != 1 {
		t.Errorf("without credentials: got %q", got)
	}
}

// viewOf is a codec whose messages have a text.
type viewOf string

func (v viewOf) View(_ string, req *codec.Request, _ *codec.Response) (*codec.Request, *codec.Response) {
	return req, &codec.Response{Body: []byte(v)}
}

// A client that asks for the next page with the token that the emulator gave is right, also when that is a JWT.
func TestAPageWhoseTokenIsAJWT(t *testing.T) {
	app, key := newKey(t), newKey(t)
	c, err := ReadCredentials(withClient(t, app, key, true, nil))
	if err != nil {
		t.Fatal(err)
	}
	folder := jwtFolder(t, `{ uses: [bearer], credentialsFile: google-service-account }`)
	page := forged.Sign(t, newKey(t), "k", forged.Good("another", "", time.Now()), nil)
	asked := 0
	emulator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"next":"`+page+`"}`)
	}))
	defer emulator.Close()
	w, err := report.New(filepath.Join(t.TempDir(), "out"), report.Options{Scope: folder.Scope, Config: folder.Config, SignIn: folder.SignIn, FailOn: "none"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Start(t.Context(), Options{Folder: folder, Report: w, Upstream: emulator.URL, Listen: "127.0.0.1:0", Credentials: c})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{http.StatusUnauthorized, http.StatusOK, http.StatusOK} { // nobody gave it the first time
		query := "?page=" + page
		if i == 1 {
			query = ""
		}
		req, err := http.NewRequest(http.MethodGet, p.URL()+"/things"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+forged.Sign(t, key, "k", forged.Good(account, "", time.Now()), nil))
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("call %d: got %d, want %d", i+1, resp.StatusCode, want)
		}
	}
	if err := errors.Join(p.Close(t.Context()), w.Close()); err != nil || asked != 2 {
		t.Errorf("the emulator got %d requests, %v", asked, err)
	}
}

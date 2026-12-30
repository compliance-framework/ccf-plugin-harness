package report

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// place puts a secret in one part of an exchange.
var places = map[string]func(e *Exchange, secret string){
	"authorization":           func(e *Exchange, s string) { e.Request.Header.Set("Authorization", "Bearer "+s) },
	"a kept request header":   func(e *Exchange, s string) { e.Request.Header.Set("User-Agent", "client/"+s) },
	"another request header":  func(e *Exchange, s string) { e.Request.Header.Set("X-Api-Key", s) },
	"cookie":                  func(e *Exchange, s string) { e.Request.Header.Set("Cookie", "session="+s) },
	"path":                    func(e *Exchange, s string) { e.Request.Path = "/things/" + url.PathEscape(s) + "/x" },
	"path, escaped otherwise": func(e *Exchange, s string) { e.Request.Path = "/things/" + escapeAll(s) },
	"a query value":           func(e *Exchange, s string) { e.Request.RawQuery = url.Values{"q": {"a " + s}}.Encode() },
	"a query name":            func(e *Exchange, s string) { e.Request.RawQuery = url.Values{s: {"a"}}.Encode() },
	"a request body value":    func(e *Exchange, s string) { e.Request.Body = object("name", []any{"x" + s + "y"}) },
	"a request body name":     func(e *Exchange, s string) { e.Request.Body = object(s, 1) },
	"a request body, no JSON": func(e *Exchange, s string) { e.Request.Body = []byte("name=" + s) },
	"a kept answer header": func(e *Exchange, s string) {
		e.Response.Header.Set("Location", "https://example.com/?t="+url.QueryEscape(s))
	},
	"another answer header": func(e *Exchange, s string) { e.Response.Header.Set("Set-Cookie", s) },
	"an answer body value":  func(e *Exchange, s string) { e.Response.Body = object("deep", map[string]any{"list": []any{s}}) },
	"at the cut of a body":  func(e *Exchange, s string) { e.Response.Body = object("a", strings.Repeat("x", maxBody-10)+s) },
	"the case":              func(e *Exchange, s string) { e.Case = s },
	"the place of a finding": func(e *Exchange, s string) {
		e.Findings = []contract.Finding{{Kind: "req.param-undeclared", Level: "fail", At: "query/" + s, Rule: "is not declared"}}
	},
	"the method": func(e *Exchange, s string) { e.Request.Method = s },
}

func object(name string, value any) []byte {
	data, err := json.Marshal(map[string]any{name: value})
	if err != nil {
		panic(err)
	}
	return data
}

func escapeAll(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		b.WriteString("%" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
	}
	return b.String()
}

// secrets are the credentials of the kit, and others that a client can come with.
func secrets(t *testing.T) map[string]string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	signed := part(`{"alg":"RS256"}`) + "." + part(`{"iss":"1"}`) + "." + part("signature")
	return map[string]string{
		"a token in base64": part("~~~user:" + token), "a JWT in base64": base64.StdEncoding.EncodeToString([]byte("~~~???" + signed)),
		"a vendor's token in base64": base64.StdEncoding.EncodeToString([]byte("???/gh" + "p_" + strings.Repeat("aB3", 12))),
		"token":                      token, "bearer": bearer, "actor": actor,
		"a token that the emulator issued": "emu_IssuedIssuedIssuedIssued04",
		"a JWT":                            signed,
		"the App's key":                    string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
	}
}

// checkNoSecret looks for a secret in every file of a run, in the forms that text can have there.
func checkNoSecret(t *testing.T, name, dir, secret string) {
	t.Helper()
	quoted, _ := json.Marshal(secret)
	forms := []string{secret, strings.Trim(string(quoted), `"`), url.QueryEscape(secret), url.PathEscape(secret), escapeAll(secret)}
	if long := strings.Fields(secret); len(long) > 1 { // a line of the key is enough
		forms = append(forms, long[len(long)/2])
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) < 5 {
		t.Fatalf("%d files, %v", len(entries), err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, form := range forms {
			if strings.Contains(string(data), form) {
				t.Errorf("%s: %s holds it as %.40q", name, entry.Name(), form)
			}
		}
	}
}

func at(level Level) func(*Options) { return func(o *Options) { o.Level, o.Cases = level, true } }

func TestNoCredentialInAnyFile(t *testing.T) {
	for kind, secret := range secrets(t) {
		for level := range levelNames {
			w, dir := newWriter(t, at(level))
			for _, verdict := range []contract.Verdict{contract.OK, contract.UnknownOperation, contract.RequestViolation} {
				for name, place := range places {
					if strings.Contains(secret, "\n") && strings.Contains(name, "header") || name == "authorization" && strings.Contains(secret, "\n") {
						continue // a header cannot hold a line break
					}
					add(t, w, exchange("orgs/get", verdict, func(e *Exchange) { place(e, secret) }))
				}
			}
			if err := w.Escape("CONNECT", secret+":443", start, true); err != nil {
				t.Fatal(err)
			}
			checkNoSecret(t, kind+", "+level.String(), dir, secret)
		}
	}
}

// valued are the places of an exchange that hold a value, and whether debug shows it. A name that is not declared is a
// value too, because an object can have data as its names.
var valued = map[string]struct {
	shown bool
	put   func(e *Exchange, value string)
}{
	"the query":              {true, func(e *Exchange, v string) { e.Request.RawQuery = "a=1&q=x" + v }},
	"the path":               {true, func(e *Exchange, v string) { e.Request.Path, e.Match.Params = "/things/"+v, map[string]string{"id": v} }},
	"a header":               {true, func(e *Exchange, v string) { e.Request.Header.Set("X-Anything", v) }},
	"the user agent":         {true, func(e *Exchange, v string) { e.Request.Header.Set("User-Agent", "client/"+v) }},
	"a body":                 {true, func(e *Exchange, v string) { e.Request.Body = object("name", []any{map[string]any{"login": v}}) }},
	"a name in a body":       {true, func(e *Exchange, v string) { e.Request.Body = object("name", map[string]any{v: 1}) }},
	"a form":                 {true, func(e *Exchange, v string) { e.Request.Body = []byte("a=b&name=" + v) }},
	"a text":                 {true, func(e *Exchange, v string) { e.Request.Body = []byte("<x>" + v + "</x>") }},
	"a header of the answer": {true, func(e *Exchange, v string) { e.Response.Header.Set("Location", "/new/"+v) }},
	"the answer":             {true, func(e *Exchange, v string) { e.Response.Body = object("teams", map[string]any{"name": "it was " + v}) }},
	"a name in the answer":   {true, func(e *Exchange, v string) { e.Response.Body = object(v, "x") }},
	"an answer that is text": {true, func(e *Exchange, v string) { e.Response.Body = []byte("no " + v) }},
	"the place of a finding": {true, func(e *Exchange, v string) {
		e.Findings = []contract.Finding{{Kind: contract.ResFieldUndeclared, Level: "fail", At: "/teams/3/" + v, Rule: "is not declared"}}
	}},
	"a gap": {true, func(e *Exchange, v string) {
		e.Verdict, e.Gap = contract.NotImplemented, &contract.Gap{Op: v, Fields: []string{v, "Team.name"}}
	}},
	"Authorization": {false, func(e *Exchange, v string) { e.Request.Header.Set("Authorization", "Bearer "+v) }},
	"Basic": {false, func(e *Exchange, v string) {
		e.Request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("me:"+v)))
	}},
	"a cookie":     {false, func(e *Exchange, v string) { e.Request.Header.Set("Cookie", "a="+v) }},
	"a new cookie": {false, func(e *Exchange, v string) { e.Response.Header.Set("Set-Cookie", "a="+v) }},
	"the token request": {false, func(e *Exchange, v string) {
		e.Match.Op, e.Request.Body = "tokens/create", []byte("client_id=a&client_secret="+v)
	}},
	"the same as JSON":       {false, func(e *Exchange, v string) { e.Match.Op, e.Request.Body = "tokens/create", object("client_secret", v) }},
	"the same, in the query": {false, func(e *Exchange, v string) { e.Match.Op, e.Request.RawQuery = "tokens/create", "client_secret="+v }},
	"a token that is given":  {false, func(e *Exchange, v string) { e.Match.Op, e.Response.Body = "tokens/create", object("access_token", v) }},
	"a token request that cannot be read": {false, func(e *Exchange, v string) {
		e.Match.Op, e.Request.Body = "tokens/create", []byte("grant_type=client_credentials&client_id=a&client_secret=b;"+v)
	}},
	"a token request in parts": {false, func(e *Exchange, v string) {
		e.Match.Op, e.Request.Body = "tokens/create", []byte("--b\r\nContent-Disposition: form-data; name=\"client_secret\"\r\n\r\n"+v+"\r\n--b--")
	}},
	"a token request that falls apart, in the query": {false, func(e *Exchange, v string) {
		e.Match.Op, e.Request.RawQuery = "tokens/create", "client_secret=b&"+v+"=c"
	}},
	"a token request to a wrong address": {false, func(e *Exchange, v string) {
		e.Match.Op, e.Verdict, e.Request.Body = "", contract.UnknownOperation, []byte("grant_type=client_credentials&client_secret="+v)
	}},
	// Nobody finds what is said here but at debug.
	"the case of another client": {false, func(e *Exchange, v string) { e.Case = v }},
}

// Below debug a value is in no file, wherever it stands and whatever it is. At debug it is there, but for the places that
// hold a credential for certain.
func TestValuesAreWrittenAtDebugOnly(t *testing.T) {
	for level := range levelNames {
		for name, tc := range valued {
			w, dir := newWriter(t, func(o *Options) { o.Level = level })
			value := "zq" + rand.Text()
			add(t, w, exchange("orgs/get", contract.RequestViolation, func(e *Exchange) { tc.put(e, value) }))
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			found := false
			for file, text := range filesOf(t, dir) {
				if !strings.Contains(text, value) {
					continue
				}
				if found = true; level != Debug || !tc.shown {
					t.Errorf("%s, %s: %s has it: %s", level, name, file, text)
				}
			}
			if level == Debug && tc.shown && !found {
				t.Errorf("%s: debug does not show it", name)
			}
		}
	}
}

func filesOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[entry.Name()] = string(data)
	}
	return out
}

// Without the values, and with the names that nothing declares left out, debug says what info does.
func TestTheLevelsSayTheSame(t *testing.T) {
	files := map[Level]map[string]string{}
	for level := range levelNames {
		w, dir := newWriter(t, at(level))
		mixedRun(t, w)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		files[level] = filesOf(t, dir)
		if warning := files[level][warningFile]; strings.Contains(warning, "not for sharing") != (level == Debug) {
			t.Errorf("%s: beside the reports stands %q", level, warning)
		}
		delete(files[level], warningFile)
		var lines strings.Builder
		for line := range strings.Lines(files[level][contract.TranscriptFile]) {
			r, err := contract.ParseRecord("record.json", []byte(line))
			if err != nil {
				t.Fatal(err)
			}
			if (r.Request.Values != nil) != (level == Debug) || r.Response != nil && (r.Response.Values != nil) != (level == Debug) {
				t.Errorf("%s: the values of record %d", level, r.Seq)
			}
			lines.Write(object("record", byName(r, exchange(r.Op, r.Verdict))))
		}
		files[level][contract.TranscriptFile] = lines.String()
		if level == Debug {
			files[level][contract.ViolationsFile] = strings.Replace(files[level][contract.ViolationsFile], `"/x"`, `"/*"`, 1)
		}
	}
	if !maps.Equal(files[Info], files[Warn]) || !maps.Equal(files[Info], files[Debug]) {
		t.Errorf("info:\n%v\nwarn:\n%v\ndebug:\n%v", files[Info], files[Warn], files[Debug])
	}
}

// The path of a call that no operation has is there at every level, and what has the shape of a token in it is not.
func TestThePathOfAnUnknownCall(t *testing.T) {
	real := "gh" + "p_" + strings.Repeat("aB3", 12)
	for level := range levelNames {
		w, dir := newWriter(t, at(level))
		add(t, w, exchange("", contract.UnknownOperation, func(e *Exchange) { e.Request.Path = "/hooks/%67" + real[1:] + "/x/" + token + "/y" }))
		for name, text := range filesOf(t, dir) {
			if strings.Contains(text, real[1:]) || strings.Contains(text, token) {
				t.Errorf("%s: %s has a token: %s", level, name, text)
			}
			if name == contract.TranscriptFile && !strings.Contains(text, `"path":"/hooks/[redacted]/x/[redacted]/y"`) {
				t.Errorf("%s: %s", level, text)
			}
		}
	}
}

// A vendor's real token is in no file, wherever it stands. That changes nothing of what is judged.
func TestRealTokensAreInNoFile(t *testing.T) {
	body := strings.Repeat("aB3", 12) // made here, so that no scanner takes this file for a leak
	for kind, real := range map[string]string{"GitHub": "gh" + "p_" + body, "GitLab": "gl" + "pat-" + body, "AWS": "AK" + "IA" + strings.Repeat("Q7", 8), "Atlassian": "ATA" + "TT3xFf" + body,
		"Google, API key": "AI" + "za" + body[:35], "Google, access token": "ya" + "29.a0" + body, "Google, client secret": "GOC" + "SPX-" + body, "Azure": "abc" + "8Q" + "~" + body[:34]} {
		w, dir := newWriter(t)
		for name, place := range places {
			with := func(secret string) *contract.Record {
				e := exchange("orgs/get", contract.RequestViolation, finding(contract.ReqBodyInvalid, "fail", "/note", "type"), func(e *Exchange) { place(e, secret) })
				add(t, w, e)
				return w.record(e)
			}
			if masked, plain := with(real), with("harmless"); masked.Verdict != plain.Verdict || len(masked.Findings) != len(plain.Findings) || masked.Findings[0].Rule != plain.Findings[0].Rule || masked.Request.Auth != plain.Request.Auth {
				t.Errorf("%s, %s: it is judged in another way", kind, name)
			}
		}
		if err := w.Escape("GET", real+".example.com:443", start, true); err != nil {
			t.Fatal(err)
		}
		checkNoSecret(t, kind, dir, real)
	}
	if got := Mask("Get https://example.com/?a=gh" + "p_" + body + ": refused for " + token); got != "Get https://example.com/?a=[redacted]: refused for [redacted]" {
		t.Errorf("got %q", got)
	}
}

func FuzzNoCredentialInReports(f *testing.F) {
	f.Add("/orgs/a", "q=1", `{"a": "b"}`, "text")
	f.Add("/%zz", "%zz", `{"a": `, "\x00")
	f.Fuzz(func(t *testing.T, path, query, body, header string) {
		w, dir := newWriter(t)
		middle := func(s string) string { return s[:len(s)/2] + token + s[len(s)/2:] }
		add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) {
			e.Request = &codec.Request{Method: "POST", Path: middle(path), RawQuery: middle(query), Body: []byte(middle(body)), Header: http.Header{"User-Agent": {middle(header)}}}
			e.Response.Body = []byte(middle(body))
		}))
		checkNoSecret(t, "fuzz", dir, token)
	})
}

func TestTheRecordOfDebug(t *testing.T) {
	w, _ := newWriter(t)
	r := w.record(exchange("orgs/get", contract.OK, func(e *Exchange) {
		e.Request.RawQuery, e.Request.Path = "per_page=2&scanning=on", "/orgs/a%20b"
		e.Response.Body = object("text", strings.Repeat("é", maxBody))
	}))
	if v := r.Request.Values; fmt.Sprint(v.Query)+v.Path != "map[per_page:[2] scanning:[on]]/orgs/a%20b" || r.Request.Path != "/orgs/get/{id}" || !slices.Equal(r.Request.Query, []string{"per_page", "scanning"}) {
		t.Errorf("the request is %+v with %+v", r.Request, v)
	}
	if h := r.Request.Values.Headers; fmt.Sprint(h) != "map[accept:[*/*] authorization:[[redacted]] cookie:[[redacted]]]" {
		t.Errorf("the request's headers are %v", h)
	}
	if text, ok := r.Response.Values.Body.(string); !ok || !r.Response.Values.Truncated || len(text) > maxBody || !strings.HasPrefix(text, `{"text":"éé`) || r.Response.OtherFields != 1 {
		t.Errorf("a long body is not cut: %+v", r.Response)
	}
}

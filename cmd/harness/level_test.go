package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// call is one request of the client that sendAll is. $NAME in it is a variable of the run.
type call struct {
	Method, Path, Body string
	Header             map[string]string
	OwnAuth            bool // or else it signs in as it should
}

// sendAll sends the calls of a file. What comes back is not looked at.
func sendAll(file, signIn string) int {
	data, err := os.ReadFile(file)
	if err != nil {
		return 9
	}
	var calls []call
	if err := json.Unmarshal(data, &calls); err != nil {
		return 9
	}
	token := ""
	if signIn == contract.AuthOAuth2 {
		resp, err := http.PostForm(os.Getenv("EMU_TOKEN_URL"), url.Values{"grant_type": {"client_credentials"}, "client_id": {os.Getenv("EMU_CLIENT_ID")}, "client_secret": {os.Getenv("EMU_CLIENT_SECRET")}})
		if err != nil {
			return 7
		}
		var answer struct {
			Token string `json:"access_token"`
		}
		err = json.NewDecoder(resp.Body).Decode(&answer)
		_ = resp.Body.Close()
		if token = answer.Token; err != nil || token == "" {
			return 7
		}
	}
	for _, c := range calls {
		req, err := http.NewRequest(c.Method, strings.TrimSuffix(os.Getenv("EMU_URL"), "/")+os.ExpandEnv(c.Path), strings.NewReader(c.Body))
		if err != nil {
			return 9
		}
		if c.Body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for name, value := range c.Header {
			req.Header.Set(name, os.ExpandEnv(value))
		}
		switch {
		case c.OwnAuth:
		case token != "":
			req.Header.Set("Authorization", "Bearer "+token)
		default:
			query := "q=" + os.Getenv("EMU_KEY_Q")
			if req.URL.RawQuery != "" {
				query += "&" + req.URL.RawQuery
			}
			req.URL.RawQuery = query
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println("no answer")
			return 7
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	return 0
}

// place is one of an exchange in which a value can stand.
type place struct {
	call   call // $V in it is the value
	hidden bool // at debug too
	kept   bool // at every level: the path of a call that matches no operation
}

func places(kind string) map[string]place {
	post := func(body string) call { return call{Method: http.MethodPost, Path: "/things", Body: body} }
	header := func(name, value string) call { return call{Path: "/things/a", Header: map[string]string{name: value}} }
	signed := func(c call) call { c.OwnAuth = true; return c }
	out := map[string]place{
		"the query":                       {call: call{Path: "/things/a?access_token=$V"}},
		"the query, twice":                {call: call{Path: "/things/a?note=b&note=x$V"}},
		"the path":                        {call: call{Path: "/things/$V"}},
		"a path with a slash too much":    {call: call{Path: "/things/$V/"}},
		"a path that is no operation's":   {call: call{Path: "/nowhere/$V"}, kept: true},
		"its query":                       {call: call{Path: "/nowhere?x=$V"}},
		"a header":                        {call: header("X-Token", "$V")},
		"the user agent":                  {call: header("User-Agent", "client/$V")},
		"a header that says it is a case": {call: header(contract.CaseHeader, "$V")},
		"a cookie":                        {call: header("Cookie", "a=b; sid=$V"), hidden: true},
		"a body":                          {call: post(`{"text": "$V"}`)},
		"deep in a body":                  {call: post(`{"text": "a", "more": [{"b": {"c": "it was $V"}}]}`)},
		"a name in a body":                {call: post(`{"text": "a", "$V": 1}`)},
		"a body that is not JSON":         {call: post(`{"text": $V`)},
		"a value that is refused":         {call: post(`{"text": "a", "size": "$V"}`)},
		"a parameter that is refused":     {call: call{Path: "/things/a?size=$V"}},
		"another bearer token":            {call: signed(header("Authorization", "Bearer $V")), hidden: true},
		"another scheme":                  {call: signed(header("Authorization", "$V")), hidden: true},
	}
	if kind == contract.AuthAPIKey {
		out["the key"] = place{call: signed(call{Path: "/things/a?q=$V"}), hidden: true}
	} else {
		to := func(path, mediaType, body string) call {
			return signed(call{Method: http.MethodPost, Path: path, Header: map[string]string{"Content-Type": mediaType}, Body: body})
		}
		const address, form = "/oauth/token", "application/x-www-form-urlencoded"
		ask := func(body string) call { return to(address, form, body) }
		out["the secret"] = place{call: ask("grant_type=client_credentials&client_id=me&client_secret=$V"), hidden: true}
		out["a refresh token"] = place{call: ask("grant_type=refresh_token&refresh_token=$V"), hidden: true}
		out["the client's id"] = place{call: ask("grant_type=client_credentials&client_secret=x&client_id=$V"), hidden: true}
		// A client that forgets to encode its secret, or sends it in another way, still sends it.
		out["a secret with a semicolon"] = place{call: ask("grant_type=client_credentials&client_id=me&client_secret=a;$V"), hidden: true}
		out["a secret with a percent sign"] = place{call: ask("grant_type=client_credentials&client_id=me&client_secret=$V%zz"), hidden: true}
		out["a secret beside something broken"] = place{call: ask("grant_type=client_credentials;x&client_id=me&client_secret=$V"), hidden: true}
		out["a secret in parts"] = place{call: to(address, "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"client_secret\"\r\n\r\n$V\r\n--b--\r\n"), hidden: true}
		out["a secret in broken JSON"] = place{call: to(address, "application/json", `{"client_secret":"$V",}`), hidden: true}
		out["a secret for a wrong address"] = place{call: to("/oauth2/token", form, "grant_type=client_credentials&client_secret=$V"), hidden: true}
		out["the grant"] = place{call: ask("grant_type=$V")}
	}
	return out
}

// echoing makes an emulator that repeats whatever it gets, wherever an answer has room. What debug hides for certain is
// not repeated at debug: nothing knows it again in another place.
func echoing(t *testing.T, kind, creds string, hidden map[string]bool) (dir, address string) {
	t.Helper()
	v := thing(kind)
	security := "security: [{ q: [] }]"
	if kind == contract.AuthOAuth2 {
		security = "security: [{ o: [] }]"
		v.Config += "oauth2: { tokenUrl: \"https://api.vendor.invalid/oauth/token\" }\n"
	}
	v.Spec = strings.NewReplacer("security: [{ api: [], app: [] }]", security,
		"securitySchemes: {", "securitySchemes: { q: { type: apiKey, in: query, name: q }, o: { type: oauth2, flows: { clientCredentials: { tokenUrl: \"https://api.vendor.invalid/oauth/token\", scopes: {} } } },",
		"parameters: [", "parameters: [{ name: size, in: query, schema: { type: integer } }, ",
		"paths: {", `paths: {
  /things: { post: { operationId: putThing, requestBody: { content: { application/json: { schema: { type: object, properties: { text: { type: string }, size: { type: integer } } } } } }, responses: { "200": { description: ok, content: { application/json: { schema: { type: object } } } } } } },`).Replace(v.Spec)
	v.Operations = append(v.Operations, contract.ScopeOperation{ID: "putThing"})
	dir = madeup.Folder(t, v)
	s, err := kit.New(os.DirFS(dir), kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range v.Operations {
		s.Handle(op.ID, func(r *kit.Request) (*kit.Response, error) {
			var got []string
			for _, value := range marked.FindAllString(fmt.Sprint(r.Query, r.Path, r.Header, r.Body), -1) {
				if !hidden[value] {
					got = append(got, value)
				}
			}
			all := strings.Join(got, " and ")
			answer := kit.JSON(200, kit.Object{"id": all, "x" + all: 1, "deep": []kit.Object{{"message": "got " + all}}})
			answer.Header.Set("Location", "/new/"+url.PathEscape(all))
			answer.Header.Set("Link", "</things?after="+url.QueryEscape(all)+">; rel=\"next\"")
			answer.Header.Set("Set-Cookie", "sid="+all)
			return answer, nil
		})
	}
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	return dir, server.URL
}

// marked is a value that nothing can tell from any other.
var marked = regexp.MustCompile(`Zq[A-Z2-7]{12}w`)

// A value in every place of a request, repeated in every place of an answer. Below debug no file and no line of the
// harness has it. At debug it is there, but for the places that hold a credential for certain. The rest of the run is
// the same at every level.
func TestTheLogLevels(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{contract.AuthAPIKey, contract.AuthOAuth2} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			all := places(kind)
			order := slices.Sorted(maps.Keys(all))
			first := ""
			for _, level := range []string{"info", "warn", "debug"} {
				t.Run(level, func(t *testing.T) {
					var calls []call
					values, hidden := map[string]string{}, map[string]bool{}
					for _, name := range order {
						value := "Zq" + rand.Text()[:12] + "w"
						values[name], hidden[value] = value, all[name].hidden && level == "debug"
						c := all[name].call
						in := strings.NewReplacer("$V", value)
						c.Path, c.Body, c.Header = in.Replace(c.Path), in.Replace(c.Body), maps.Clone(c.Header)
						for header, text := range c.Header {
							c.Header[header] = in.Replace(text)
						}
						calls = append(calls, c)
					}
					data, err := json.Marshal(calls)
					if err != nil {
						t.Fatal(err)
					}
					file, creds, out := filepath.Join(t.TempDir(), "calls.json"), filepath.Join(t.TempDir(), "creds.json"), filepath.Join(t.TempDir(), "out")
					if err := os.WriteFile(file, data, 0o600); err != nil {
						t.Fatal(err)
					}
					dir, address := echoing(t, kind, creds, hidden)
					args := []string{"run", "--contract", dir, "--upstream", address, "--creds", creds, "--out", out}
					if level != "info" { // which is the default
						args = append(args, "--log-level", level)
					}
					var stdout, stderr output
					err = run(append(append(args, "--"), client(t, "send-all", file, kind)...),
						env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
					files := contents(t, out)
					text := strings.Join(slices.Collect(maps.Values(files)), "\n") + stdout.String() + stderr.String() + fmt.Sprint(err)

					plain := unfolded(text)
					for _, name := range order {
						if has, want := strings.Contains(plain, values[name]), all[name].kept || level == "debug" && !all[name].hidden; has != want {
							t.Errorf("%s: the value is there: %v, want %v: %s", name, has, want, around(text, values[name]))
						}
					}
					if strings.Contains(text, contract.TokenPrefix) {
						t.Errorf("there is a credential of the emulator: %s", around(text, contract.TokenPrefix))
					}
					if says := strings.Count(stderr.String(), "the log level is debug"); says != strings.Count(level, "debug") {
						t.Errorf("the run says %d times that its reports are not for sharing", says)
					}
					if quiet := !strings.Contains(stderr.String(), "exchanges, and"); quiet != (level == "warn") {
						t.Errorf("the run says how much it did: %v", !quiet)
					}

					verdicts, lines := "", 0
					for line := range strings.Lines(files[contract.TranscriptFile]) {
						r, err := contract.ParseRecord("record", []byte(line))
						if err != nil {
							t.Fatal(err)
						}
						lines++
						verdicts += fmt.Sprintln(r.Op, r.Verdict, r.Error, r.Request.Query, r.Request.Headers, r.Request.Fields, r.Request.OtherFields)
						for _, f := range r.Findings {
							verdicts += f.Kind + " " + f.Rule + "\n"
						}
					}
					if lines < len(calls) {
						t.Errorf("%d of %d calls are in the transcript", lines, len(calls))
					}
					again := run([]string{"report", "gate", "--out", out}, env{stdout: &stdout, stderr: &stderr})
					if verdicts += fmt.Sprintf("exit code %d, gate %d", exitCode(err), exitCode(again)); first == "" {
						first = verdicts
					}
					if verdicts != first {
						t.Errorf("got\n%s\nand at info\n%s", verdicts, first)
					}
				})
			}
		})
	}
}

// unfolded is a text with everything of it that is base64 behind it, as it reads.
func unfolded(text string) string {
	var out strings.Builder
	out.WriteString(text)
	for _, part := range regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}`).FindAllString(text, -1) {
		if plain, err := base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_").Replace(part)); err == nil {
			out.WriteString("\n")
			out.Write(plain)
		}
	}
	return out.String()
}

func around(text, value string) string {
	at := max(strings.Index(text, value), 0)
	return text[max(at-150, 0):min(at+80, len(text))]
}

package report

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
)

func TestParseLevel(t *testing.T) {
	for text, want := range map[string]Level{"": Info, "info": Info, "warn": Warn, "debug": Debug} {
		if got, err := ParseLevel(text); err != nil || got != want {
			t.Errorf("%q: %v, %v", text, got, err)
		}
	}
	if _, err := ParseLevel("trace"); err == nil || !strings.Contains(err.Error(), "there are debug, info and warn") {
		t.Errorf("another one: %v", err)
	}
}

func TestForDebug(t *testing.T) {
	if got := ForDebug("out"); !strings.Contains(got, "its reports in out, hold") {
		t.Errorf("with a folder: %s", got)
	}
	if got := ForDebug(""); strings.Contains(got, "reports") || !strings.Contains(got, "not for sharing") {
		t.Errorf("without: %s", got)
	}
}

// What holds a credential for certain is hidden, and nothing else is but what has the shape of one.
func TestCredentials(t *testing.T) {
	c := credentials{headers: map[string]bool{"Authorization": true}}
	h := http.Header{"Authorization": {"Bearer mine"}, "X-Token": {"kept", "eyJhbGciOiJub25lIn0.e30."}}
	if got := fmt.Sprint(c.header(h)); got != "map[authorization:[[redacted]] x-token:[kept [redacted]]]" {
		t.Errorf("the headers are %s", got)
	}
	form, asJSON := "client_id=me&client_secret=mine", `{"access_token": "mine", "expires_in": 3600, "more": [{"password": "mine"}]}`
	for isToken, want := range map[bool]string{
		false: "map[client_secret:[mine]] client_id=me&client_secret=mine map[access_token:mine expires_in:3600 more:[map[password:mine]]]",
		true:  "map[client_secret:[[redacted]]] client_id=%5Bredacted%5D&client_secret=%5Bredacted%5D map[[redacted]:[redacted] access_token:[redacted] expires_in:3600]",
	} {
		c.fields = isToken
		sent, _ := c.body([]byte(form))
		answered, _ := c.body([]byte(asJSON))
		if got := fmt.Sprint(c.query("client_secret=mine"), " ", sent, " ", answered); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	if got := path("/a/%65mu_abc/b"); got != "/a/[redacted]/b" {
		t.Errorf("the path is %s", got)
	}
	c.fields = false
	if v, cut := c.body([]byte(strings.Repeat("é", maxBody))); !cut || len(v.(string)) > maxBody {
		t.Errorf("a long body is not cut")
	}
}

// A client that forgets to encode a secret, or that sends it in another form, must not bring it into a file.
func TestASecretInABodyThatCannotBeRead(t *testing.T) {
	const s = "SeCrEt"
	bodies := map[string]string{
		"a semicolon":             "grant_type=client_credentials&client_id=me&client_secret=a;" + s,
		"a percent sign":          "grant_type=client_credentials&client_id=me&client_secret=" + s + "%zz",
		"another place is broken": "grant_type=client_credentials;x&client_id=me&client_secret=" + s,
		"parts":                   "--b\r\nContent-Disposition: form-data; name=\"client_secret\"\r\n\r\n" + s + "\r\n--b--",
		"broken JSON":             `{"client_secret":"` + s + `",}`,
		"an ampersand":            "grant_type=client_credentials&client_secret=a&" + s + "=b",
		"JSON that is a list":     `["client_secret", "` + s + `"]`,
		"JSON that is a text":     `"client_secret=` + s + `"`,
		"a name that is one":      `{"client_secret": "a", "` + s + `": "b"}`,
		"both swapped":            "grant_type=client_credentials&client_id=" + s + "&client_secret=me",
	}
	for name, body := range bodies {
		for _, c := range []credentials{{fields: true}, {unknown: true}} {
			if v, _ := c.body([]byte(body)); strings.Contains(fmt.Sprint(v), s) {
				t.Errorf("%s, unknown %t: %v", name, c.unknown, v)
			}
			if v := c.query(body); strings.Contains(fmt.Sprint(v), s) {
				t.Errorf("%s in the query, unknown %t: %v", name, c.unknown, v)
			}
		}
	}
	c := credentials{unknown: true}
	for _, body := range []string{"refresh_token=" + s, "client_assertion=" + s, "client%5Fsecret=" + s} {
		if v, _ := c.body([]byte(body)); v != secret.Redacted {
			t.Errorf("%s: %v", body, v)
		}
	}
	if v, _ := c.body([]byte("name=kept")); v != "name=kept" {
		t.Errorf("a body that has none of it is %v", v)
	}
}

package contract

import (
	"net/url"
	"strings"
	"testing"
)

func TestAddresses(t *testing.T) {
	const secret = "hunter2"
	for address, ok := range map[string]bool{
		"https://example.com/spec.json":                                    true,
		"https://example.com/spec.json?version=2":                          true,
		"https://bob:" + secret + "@example.com/spec.json":                 false,
		"https://" + secret + "@example.com/spec.json":                     false,
		"https://raw.githubusercontent.com/o/r/c/a?token=" + secret:        false,
		"https://raw.githubusercontent.com/o/r/c/a?x=" + secret:            false,
		"https://example.com/a?access_token=" + secret:                     false,
		"https://example.com/a?X-Amz-Signature=" + secret:                  false,
		"https://example.com/%zz" + secret:                                 false,
		"https://gitlab.example.com/g/p/-/raw/c/a?private_token=" + secret: false,
		"https://example.com/a?ref=main&client_secret=" + secret:           false,
		"https://example.com/a?" + secret:                                  false,
		"https://example.com/a?ref=%zz" + secret:                           false,
		"https://example.com/a#" + secret:                                  false,
		"https://RAW.githubusercontent.com:443/o/r/c/a?ref=" + secret:      false,
		"https:/bob:" + secret + "@example.com/spec.json":                  false,
		"https:bob:" + secret + "@example.com/spec.json":                   false,
		"bob:" + secret + "@example.com/spec.json":                         false,
		"//bob:" + secret + "@example.com/spec.json":                       false,
		"https://example.com/a?ref=v1&raw=true":                            true,
		"https://example.com/a?API-Version=2&path=x&per_page=1":            true,
	} {
		err := CheckAddress(address)
		if (err == nil) != ok {
			t.Errorf("%s: %v", address, err)
		}
		if shown := ShowAddress(address); strings.Contains(shown, secret) || err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("the credential is shown: %s, %v", shown, err)
		}
	}
	for source, ok := range map[string]bool{"": true, "plugins/plugin-x/contract/api.yaml": true, "../a.json": true, "https://example.com/a": true,
		secret + "@example.com/a": false, "example.com/a?token=" + secret: false, "example.com/a#" + secret: false, "https://" + secret + "@example.com/a": false} {
		err := CheckSource(source)
		if (err == nil) != ok {
			t.Errorf("%s: %v", source, err)
		}
		if shown := ShowAddress(source); strings.Contains(shown, secret) || err != nil && strings.Contains(err.Error(), secret) || ok && shown != source && source != "" {
			t.Errorf("%s is shown as %s, %v", source, shown, err)
		}
	}
	if got := ShowAddress("https://example.com/a?b=c"); got != "https://example.com/a?..." {
		t.Errorf("got %s", got)
	}
}

func TestHostOf(t *testing.T) {
	for address, want := range map[string]string{
		"https://github.com/a": "github.com", "https://WWW.GitHub.com:443/a": "github.com", "https://github.com./a": "github.com", "https://raw.githubusercontent.com:8443": "raw.githubusercontent.com",
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if got := HostOf(u); got != want {
			t.Errorf("%s: got %s", address, got)
		}
	}
}

package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The example that AWS's documentation takes a signature apart with, with the keys that it has there.
func TestTheExampleOfAWS(t *testing.T) {
	const signature = "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	r := Request{Method: "GET", Host: "iam.amazonaws.com", Path: "/", RawQuery: "Version=2010-05-08&Action=ListUsers", Header: http.Header{
		"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}, "X-Amz-Date": {"20150830T123600Z"},
		"Authorization": {"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=" + signature},
	}}
	s, err := Parse(r.Header)
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID != "AKIDEXAMPLE" || s.Region != "us-east-1" || s.Service != "iam" {
		t.Errorf("got %+v", s)
	}
	secret := "wJalrXUtnFEMI/K7MDENG+" + "bPxRfiCYEXAMPLEKEY"
	if !s.Fits(r, secret) {
		t.Error("the signature of the example is refused")
	}
	if s.Fits(r, secret+"x") {
		t.Error("another key made the same signature")
	}
}

func TestSignAndFits(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	signed := func() Request {
		r := Request{Method: "POST", Host: "127.0.0.1:18080", Path: "/a%20b/c", RawQuery: "b=2&a=x%2By&a=1", Header: http.Header{"Content-Type": {"application/x-amz-json-1.1"}, "X-Amz-Target": {"A.B"}, "User-Agent": {"x"}}, Body: []byte("{}")}
		Sign(r, "id", "secret", "eu-west-1", "locker", now)
		return r
	}
	for name, change := range map[string]func(*Request){
		"":                 func(*Request) {},
		"an unsigned word": func(r *Request) { r.Header.Set("User-Agent", "y") },
		"! another body":   func(r *Request) { r.Body = []byte("{ }") },
		"! another query":  func(r *Request) { r.RawQuery = "a=1" },
		"! another path":   func(r *Request) { r.Path = "/" },
		"! another host":   func(r *Request) { r.Host = "example.com" },
		"! another target": func(r *Request) { r.Header.Set("X-Amz-Target", "A.C") },
		"! another date":   func(r *Request) { r.Header.Set(DateHeader, "20260115T120001Z") },
	} {
		r := signed()
		change(&r)
		s, err := Parse(r.Header)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := s.Fits(r, "secret"); got == strings.HasPrefix(name, "!") {
			t.Errorf("%q: %v", name, got)
		}
	}
	h := signed().Header
	if !Current(h, now.Add(4*time.Minute)) || !Current(h, now.Add(-4*time.Minute)) || Current(h, now.Add(6*time.Minute)) {
		t.Error("the date of a signature is good for five minutes")
	}
}

func TestParse(t *testing.T) {
	const good = "AWS4-HMAC-SHA256 Credential=id/20260115/eu-west-1/locker/aws4_request, SignedHeaders=host;x-amz-date, Signature="
	signature := strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		lines []string
		more  string
		want  string
	}{
		"good":              {[]string{good + signature}, "", ""},
		"none":              {nil, "", "is missing"},
		"two":               {[]string{good + signature, good + signature}, "", "is there more than once"},
		"a token":           {[]string{"Bearer abc"}, "", "does not begin with AWS4-HMAC-SHA256"},
		"no signature":      {[]string{good}, "", "does not have Credential, SignedHeaders and Signature"},
		"no region":         {[]string{strings.Replace(good, "/eu-west-1", "", 1) + signature}, "", "has a Credential without"},
		"no host":           {[]string{strings.Replace(good, "host;", "", 1) + signature}, "", "does not sign the header host"},
		"another date":      {[]string{strings.Replace(good, "20260115", "20260116", 1) + signature}, "", "has another date"},
		"an unsigned token": {[]string{good + signature}, TokenHeader, "does not sign the header x-amz-security-token"},
	} {
		h := http.Header{"Authorization": tc.lines, DateHeader: {"20260115T120000Z"}}
		if tc.more != "" {
			h.Set(tc.more, "x")
		}
		_, err := Parse(h)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for value, want := range map[string]string{good + signature: "id", "Credential=a": "a", "Credential=a, b": "a", "x": "", "": ""} {
		if got := KeyID(value); got != want {
			t.Errorf("%q: got %q", value, got)
		}
	}
}

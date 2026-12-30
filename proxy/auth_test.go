package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestRecordedAuth(t *testing.T) {
	for header, want := range map[string]contract.RecordedAuth{
		"":               {},
		"Bearer abc":     {Scheme: "bearer", WellFormed: true},
		"token abc":      {Scheme: "token", WellFormed: true},
		"Basic abc":      {Scheme: "basic"},
		"a-token-itself": {Scheme: "other"}, // a credential without a scheme is not written as one
	} {
		if got := recordedAuth(&codec.Request{Header: http.Header{"Authorization": {header}}}, "", nil, &contract.Folder{Scope: &contract.Scope{}}); got != want {
			t.Errorf("%q: got %+v, want %+v", header, got, want)
		}
	}
}

func TestRecordedAuthOfTheOtherKinds(t *testing.T) {
	c := &Credentials{Creds: contract.Creds{Token: "emu_token", Basic: &contract.CredsBasic{User: "emu_user@example.com", Password: "emu_password"}, Keys: map[string]string{"X-Api-Key": "emu_key", "X-App-Key": "emu_app"}}}
	folder := &contract.Folder{Scope: &contract.Scope{}, SignIn: contract.SignIn{Kinds: []string{contract.AuthBasic, contract.AuthAPIKey}, Keys: map[string]string{"X-Api-Key": "", "X-App-Key": ""}}}
	basic := func(user, password string) http.Header {
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(user, password)
		return r.Header
	}
	for name, tc := range map[string]struct {
		h    http.Header
		want contract.RecordedAuth
	}{
		"basic":                {basic("emu_user@example.com", "emu_password"), contract.RecordedAuth{Kind: contract.AuthBasic, Scheme: "basic", WellFormed: true}},
		"basic of somebody":    {basic("me@example.com", "emu_password"), contract.RecordedAuth{Scheme: "basic", WellFormed: true}},
		"a bad password":       {basic("emu_user@example.com", "emu_bad_x"), contract.RecordedAuth{Scheme: "basic", WellFormed: true}},
		"both keys":            {http.Header{"X-Api-Key": {"emu_key"}, "X-App-Key": {"emu_app"}}, contract.RecordedAuth{Kind: contract.AuthAPIKey, WellFormed: true}},
		"one key":              {http.Header{"X-Api-Key": {"emu_key"}}, contract.RecordedAuth{}},
		"a key of somebody":    {http.Header{"X-Api-Key": {"0123456789"}, "X-App-Key": {"emu_app"}}, contract.RecordedAuth{WellFormed: true}},
		"both keys, exchanged": {http.Header{"X-Api-Key": {"emu_app"}, "X-App-Key": {"emu_key"}}, contract.RecordedAuth{WellFormed: true}},
	} {
		if got := recordedAuth(&codec.Request{Header: tc.h}, "", c, folder); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
}

// In a header of the scope's auth any value that the emulator did not make is somebody's real one.
func TestForeignKeysAndPasswords(t *testing.T) {
	c := &Credentials{}
	basic := contract.SignIn{Kinds: []string{contract.AuthBasic}}
	keys := contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{"X-Api-Key": "", "X-App-Key": "Key "}}
	request := func(user, password string) http.Header {
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(user, password)
		return r.Header
	}
	for name, tc := range map[string]struct {
		signIn contract.SignIn
		h      http.Header
		want   string
	}{
		"the emulator's":            {basic, request("emu_a@example.com", "emu_b"), ""},
		"a person beside it":        {basic, request("me@example.com", "emu_b"), "header/authorization"},
		"a real password":           {basic, request("emu_a@example.com", "hunter2"), "header/authorization"},
		"a key as the user":         {contract.SignIn{Kinds: basic.Kinds, Basic: contract.BasicAuth{KeyAs: "user", Password: "X"}}, request("emu_a", "X"), ""},
		"a real key as the user":    {contract.SignIn{Kinds: basic.Kinds, Basic: contract.BasicAuth{KeyAs: "user", Password: "X"}}, request("0123456789abcdef", "X"), "header/authorization"},
		"a signature":               {contract.SignIn{Kinds: basic.Kinds, Basic: contract.BasicAuth{User: "key", Password: "signed"}}, request("emu_a", "0a1b2c"), ""},
		"a signature of somebody":   {contract.SignIn{Kinds: basic.Kinds, Basic: contract.BasicAuth{User: "key", Password: "signed"}}, request("0123456789abcdef", "0a1b2c"), "header/authorization"},
		"a real token in its place": {contract.SignIn{Kinds: basic.Kinds, Basic: contract.BasicAuth{User: "key", Password: "signed"}}, request("emu_a", "gh"+"p_"+strings.Repeat("aB3", 12)), "header/authorization"},
		"the emulator's keys":       {keys, http.Header{"X-Api-Key": {"emu_a"}, "X-App-Key": {"Key emu_b"}}, ""},
		"a real key":                {keys, http.Header{"X-Api-Key": {"0123456789abcdef"}, "X-App-Key": {"Key emu_b"}}, "header/x-api-key"},
		"both real":                 {keys, http.Header{"X-Api-Key": {"0123456789abcdef"}, "X-App-Key": {"Key 0123"}}, "header/x-api-key header/x-app-key"},
		"a real token beside keys":  {keys, http.Header{"X-Api-Key": {"emu_a"}, "Authorization": {"Bearer 0123456789abcdef"}}, "header/authorization"},
		"an unknown header's value": {keys, http.Header{"X-Other": {"0123456789abcdef"}}, ""},
	} {
		if got := strings.Join(c.foreign(&codec.Request{Header: tc.h}, tc.signIn, codec.AuthHeaders(tc.signIn)), " "); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

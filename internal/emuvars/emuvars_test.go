package emuvars

import (
	"errors"
	"maps"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// The addresses and the places of the files are those that the client sees. Which variables there are is tested with
// `harness run`.
func TestOf(t *testing.T) {
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	creds := &contract.Creds{Token: "emu_token", App: contract.CredsApp{ID: 7, InstallationID: 8, KeyFile: "app-key.pem"}}
	got, err := Of(folder, creds, Client{URL: "http://proxy:18080", Address: "proxy:18080", Folder: "/work/emu/creds"})
	want := map[string]string{"EMU_URL": "http://proxy:18080/", "EMU_GRAPHQL_URL": "http://proxy:18080/graphql", "EMU_TOKEN": "emu_token",
		"EMU_APP_ID": "7", "EMU_INSTALLATION_ID": "8", "EMU_APP_KEY_FILE": "/work/emu/creds/app-key.pem"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err = Of(folder, nil, Client{URL: "http://127.0.0.1:1"}); err != nil || len(got) != 2 {
		t.Errorf("without credentials: %v, %v", got, err)
	}
}

func TestAClientThatSignsAJWT(t *testing.T) {
	c := Client{URL: "http://proxy:18080", Folder: "/creds", CredentialsFile: func() (string, error) { return "/creds/agent/a.json", nil }}
	call := &contract.JWTCall{Path: "/token", Op: "token"}
	for name, tc := range map[string]struct {
		client *contract.CredsJWT
		have   map[string]string
		want   map[string]string
		fails  bool
	}{
		"a file":      {&contract.CredsJWT{CredentialsFile: "a.json"}, map[string]string{}, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "/creds/agent/a.json", "EMU_CREDENTIALS_FILE": "/creds/agent/a.json"}, false},
		"a key":       {&contract.CredsJWT{ClientID: "id", KeyID: "k", KeyFile: "client-key.pem"}, map[string]string{}, map[string]string{"EMU_CLIENT_ID": "id", "EMU_CLIENT_KEY_ID": "k", "EMU_CLIENT_KEY_FILE": "/creds/client-key.pem", "EMU_TOKEN_URL": "http://proxy:18080/token"}, false},
		"two clients": {&contract.CredsJWT{ClientID: "id"}, map[string]string{"EMU_CLIENT_ID": "other"}, nil, true},
		"nothing yet": {nil, map[string]string{}, map[string]string{}, false},
	} {
		err := c.signedJWT(call, tc.client, tc.have)
		if (err != nil) != tc.fails || err == nil && !maps.Equal(tc.have, tc.want) {
			t.Errorf("%s: %v, %v", name, tc.have, err)
		}
	}
	c.CredentialsFile = func() (string, error) { return "", errors.New("no") }
	if err := c.signedJWT(call, &contract.CredsJWT{CredentialsFile: "a.json"}, map[string]string{}); err == nil {
		t.Error("a file that cannot be written is no error")
	}
}

func TestAClientOfAWS(t *testing.T) {
	folder, err := contract.Open(refaws.Contract)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Of(folder, &contract.Creds{AWS: &contract.CredsAWS{AccessKeyID: "id", SecretAccessKey: "secret"}}, Client{URL: "http://proxy:18080"})
	want := map[string]string{"EMU_URL": "http://proxy:18080/", "EMU_GRAPHQL_URL": "http://proxy:18080/graphql", "AWS_ENDPOINT_URL": "http://proxy:18080", "AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret",
		"AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
}

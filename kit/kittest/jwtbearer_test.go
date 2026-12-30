package kittest

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// A test gets the file that a client signs in with, with the address of its own emulator in it.
func TestTheFileOfASignedJWT(t *testing.T) {
	start := func(t *testing.T, own string) *Env {
		folder := madeup.Folder(t, madeup.Vendor{Auth: []string{contract.AuthJWTBearer}, Operations: []contract.ScopeOperation{{ID: "listThings"}}, Spec: `
openapi: 3.0.3
info: { title: t, version: "1" }
paths: { /things: { get: { operationId: listThings, responses: { "200": { description: ok, content: { application/json: { schema: { type: array, items: { type: object } } } } } } } } }
`, Config: "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\njwtBearer: " + own + "\n"})
		return Start(t, os.DirFS(folder), func(s *kit.Server) {
			s.Handle("listThings", func(*kit.Request) (*kit.Response, error) { return kit.JSON(http.StatusOK, []any{}), nil })
		})
	}
	var file string
	t.Run("in a file", func(t *testing.T) {
		e := start(t, `{ uses: [bearer, grant], tokenUrl: "https://auth.vendor.invalid/token", credentialsFile: google-service-account }`)
		file = e.CredentialsFile
		var account struct {
			Email   string `json:"client_email"`
			Address string `json:"token_uri"`
		}
		data, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(data, &account) != nil || account.Address != e.URL+"token" || account.Email != e.Creds.JWT.ClientID {
			t.Errorf("%v: the file leads to %s", err, account.Address)
		}
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("got %v, %v", info, err)
		}
	})
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the file outlives its test: %v", err)
	}
	t.Run("the key alone", func(t *testing.T) {
		e := start(t, "{ uses: [bearer] }")
		file = e.CredentialsFile
		if data, err := os.ReadFile(file); err != nil || filepath.Base(file) != "client-key.pem" || !strings.Contains(string(data), "\n-----BEGIN PRIVATE KEY") {
			t.Errorf("got %s, %v", file, err)
		}
	})
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the key outlives its test: %v", err)
	}
}

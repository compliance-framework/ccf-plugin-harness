package specs

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestOtherFlowsThanClientCredentials(t *testing.T) {
	for key, want := range map[string]string{
		"client_id": "", "client_secret": "", "clientPassword": "", "token_url": "", "scopes": "", "cloud_id": "",
		"client-secret": "", "refresh-token": "refresh tokens", "redirect-uri": "the authorization code flow", "private-key-file": "a client that signs an assertion", // as existing plugins write them
		"refresh_token": "refresh tokens", "oauthRefreshToken": "refresh tokens",
		"redirect_uri": "the authorization code flow", "auth_code": "the authorization code flow",
		"private_key_file": "a client that signs an assertion", "client-assertion": "a client that signs an assertion",
		"username": "the password grant", "password": "the password grant",
	} {
		plan := restPart(t)
		plan.Emulator.Operations = slices.DeleteFunc(plan.Emulator.Operations, func(op contract.ManifestOperation) bool { return op.Use == contract.UseAuth })
		plan.Vendor.Auth = []contract.ManifestAuth{{Kind: contract.AuthOAuth2, ConfigKeys: []string{"client_id", key}}}
		_, err := Project(plan, nil, nil)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), key+" is a setting of "+want) {
			t.Errorf("%s: got %v", key, err)
		}
		plan.Vendor.Auth[0].Kind = contract.AuthBearer // whose settings can have any name
		if _, err := Project(plan, nil, nil); err != nil {
			t.Errorf("%s of a bearer token: %v", key, err)
		}
	}
}

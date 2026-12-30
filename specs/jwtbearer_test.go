package specs

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestAPlanWithJWTBearer(t *testing.T) {
	const none = "which the harness does not have"
	for name, tc := range map[string]struct {
		key, limits string
		want        string // empty: the plan is good
	}{
		"nothing more":                {"", "", ""},
		"a file":                      {"credentials_file", "", ""},
		"a key and its id":            {"private_key", "The key is a PEM file, and the id is optional.", ""},
		"a scope and an issuer":       {"scopes", "Read-only scope of the cloud platform", ""},
		"what looks like it":          {"substitute", "", ""},
		"limits that do without":      {"", "No impersonation, not on a metadata server; works without workload identity.", ""},
		"impersonation":               {"impersonate_service_account", "", "impersonate_service_account is a setting of the impersonation of a service account, " + none},
		"another user":                {"subject", "", "subject is a setting of delegation to another user, who stands in sub, " + none},
		"an administrator":            {"admin-email", "", "delegation to another user"},
		"workload identity":           {"workloadIdentityProvider", "", "workload identity federation, " + none},
		"an external account":         {"external_account_file", "", "an external account, " + none},
		"a refresh token":             {"refreshToken", "", "the credentials of a user, " + none},
		"a setting with a hyphen":     {"refresh-token", "", "the credentials of a user, " + none},
		"a client certificate":        {"client_certificate", "", "a token that is bound to a certificate, " + none},
		"another algorithm":           {"es256_key", "", "another algorithm than RS256, " + none},
		"a token":                     {"access_token", "", "that is the kind bearer"},
		"limits with impersonation":   {"", "Needs service account impersonation in most tenants", "limits says that jwt-bearer needs the impersonation of a service account, " + none},
		"limits with delegation":      {"", "Not in every tenant, but domain-wide delegation is needed", "delegation to another user"},
		"limits with the metadata":    {"", "On a machine of the cloud: the metadata server", "the metadata server, " + none},
		"limits with workload":        {"", "Uses Workload Identity Federation.", "workload identity federation"},
		"limits with an algorithm":    {"", "The JWT is signed with ES256", "another algorithm than RS256"},
		"limits with a bound token":   {"", "Tokens are certificate-bound", "a token that is bound to a certificate"},
		"limits with one of two done": {"", "no metadata server, impersonation only", "the impersonation of a service account"},
	} {
		p := restPart(t)
		p.Emulator.Operations = slices.DeleteFunc(p.Emulator.Operations, func(op contract.ManifestOperation) bool { return op.Use == contract.UseAuth })
		auth := contract.ManifestAuth{Kind: contract.AuthJWTBearer, ConfigKeys: []string{"client_id"}, Limits: tc.limits}
		if tc.key != "" {
			auth.ConfigKeys = append(auth.ConfigKeys, tc.key)
		}
		p.Vendor.Auth = []contract.ManifestAuth{auth}
		scope, err := Project(p, nil, nil)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
		if err == nil && !slices.Equal(scope.Auth, []string{contract.AuthJWTBearer}) {
			t.Errorf("%s: the scope has %q", name, scope.Auth)
		}
		p.Vendor.Auth[0].Kind = contract.AuthBearer // whose settings and limits can say anything
		if _, err := Project(p, nil, nil); err != nil {
			t.Errorf("%s, for a bearer token: %v", name, err)
		}
	}
	p := restPart(t)
	p.Vendor.Auth = []contract.ManifestAuth{{Kind: contract.AuthOAuth2, ConfigKeys: []string{"private_key"}}}
	if _, err := Project(p, nil, nil); err == nil || !strings.Contains(err.Error(), "that is the kind jwt-bearer") {
		t.Errorf("a client with a key that is said to have a secret: %v", err)
	}
	p.Vendor.Auth = []contract.ManifestAuth{{Kind: contract.AuthJWTBearer, Exchange: p.Emulator.Operations[0].ID}}
	if _, err := Project(p, nil, nil); err == nil || !strings.Contains(err.Error(), "have a token exchange") {
		t.Errorf("an exchange by an operation of the vendor: %v", err)
	}
}

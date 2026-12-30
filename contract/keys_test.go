package contract

import (
	"os"
	"strings"
	"testing"
)

// A plugin that is there already has its own keys, and many have a hyphen in them.
func TestConfigKeysOfAPlugin(t *testing.T) {
	const org, app = "{ key: organization, work: none", "configKeys: [app_id, installation_id, private_key]"
	const policies = "subject: organization, create: false }]"
	for name, tc := range map[string]struct {
		changes []string
		want    string // empty: accepted
	}{
		"with hyphens":              {[]string{org, "{ key: included-repositories, work: none"}, ""},
		"with both":                 {[]string{org, "{ key: included-repo_names, work: none"}, ""},
		"in auth":                   {[]string{app, "configKeys: [app-id, installation-id, private-key]", "{ key: app_id", "{ key: app-id", "{ key: installation_id", "{ key: installation-id", "{ key: private_key", "{ key: private-key"}, ""},
		"for a policy repo":         {[]string{org, "{ key: org-name, work: none", policies, "subject: organization, create: false, config: { org-name: x } }]"}, ""},
		"in upper case":             {[]string{org, "{ key: Organization, work: none"}, "config[1].key: must be lower-case words joined by _ or -"},
		"with a hyphen at its end":  {[]string{org, "{ key: organization-, work: none"}, "config[1].key: must be lower-case words joined by _ or -"},
		"with two of them":          {[]string{org, "{ key: my--organization, work: none"}, "config[1].key: must be lower-case words joined by _ or -"},
		"too alike":                 {[]string{org, "{ key: base-url, work: none"}, "config[1].key: base_url and base-url differ only in - and _, which is too alike"},
		"twice":                     {[]string{org, "{ key: base_url, work: none"}, "config[1].key: base_url is there twice"},
		"another one in auth":       {[]string{app, "configKeys: [app-id, installation_id, private_key]"}, "vendor.auth[1].configKeys: app-id is not in config, which has app_id"},
		"another one for a policy":  {[]string{policies, "subject: organization, create: false, config: { base-url: x } }]"}, "repos.policies[0].config: base-url is not in config, which has base_url"},
		"a parameter with a hyphen": {[]string{"parameters: [{ key: ", "parameters: [{ key: a-"}, "must be lower-case words joined by _\n"}, // Rego reads it as data.<key>
		"a label with a hyphen":     {[]string{"identityLabels: [", "identityLabels: [a-b, "}, "identityLabels[0]: must be lower-case words joined by _\n"},
	} {
		data, err := os.ReadFile("testdata/good/github-settings.scope.yaml")
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for i := 0; i < len(tc.changes); i += 2 {
			if !strings.Contains(text, tc.changes[i]) {
				t.Fatalf("%s: the plan has no %q", name, tc.changes[i])
			}
			text = strings.Replace(text, tc.changes[i], tc.changes[i+1], 1)
		}
		_, err = ParseManifest("scope.yaml", []byte(text))
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error()+"\n", tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestConfigKeysOfAnEndToEndRun(t *testing.T) {
	const run = "apiVersion: harness.ccf.dev/v1alpha1\nkind: PluginE2E\nruns: [{ name: a, config: { security-team-name: x, "
	for more, want := range map[string]string{
		"base_url: \"${EMU_URL}\"": "",
		"security_team_name: x":    "runs[0].config: security-team-name and security_team_name differ only in - and _, which is too alike",
		"Base: x":                  "runs[0].config.Base: the key must be lower-case words joined by _ or -",
	} {
		_, err := ParsePluginE2E("plugin.yaml", []byte(run+more+" } }]\n"))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", more, err, want)
		}
	}
}

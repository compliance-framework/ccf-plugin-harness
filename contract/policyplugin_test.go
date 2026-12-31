package contract

import (
	"strings"
	"testing"
)

func TestPolicyPluginConfig(t *testing.T) {
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: PolicyPlugin\nversion: v1.2.0\n"
	for config, want := range map[string]string{
		"": "", `config: { policy_input: '{"min_zones": 2}' }`: "",
		`config: { token: "${EMU_TOKEN}" }`:                  "config.token: nothing is filled in here",
		`config: { policy_input: "{}", policy-input: "{}" }`: "differ only in - and _",
		`config: { policy_input: { min_zones: 2 } }`:         "config.policy_input",
	} {
		_, err := ParsePolicyPlugin(PolicyPluginFile, []byte(head+config))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s gives %v, want %q", config, err, want)
		}
	}
}

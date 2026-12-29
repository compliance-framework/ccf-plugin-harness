package secret

import (
	"strings"
	"testing"
)

// samples are made here, so that no scanner takes this file for a leak.
func samples() map[string]string {
	body := strings.Repeat("aB3", 12)
	return map[string]string{
		"GitHub, personal": "gh" + "p_" + body, "GitHub, OAuth": "gh" + "o_" + body, "GitHub, user": "gh" + "u_" + body, "GitHub, server": "gh" + "s_" + body, "GitHub, refresh": "gh" + "r_" + body,
		"GitHub, fine-grained": "github" + "_pat_" + body, "GitLab": "gl" + "pat-" + body[:20], "AWS": "AK" + "IA" + strings.Repeat("Q7", 8), "AWS, for a session": "AS" + "IA" + strings.Repeat("Q7", 8),
		"Slack, bot": "xo" + "xb-1234567890-" + body, "Slack, user": "xo" + "xp-1234567890-" + body, "Atlassian": "ATA" + "TT3xFf" + body + "=1A2B",
		"a private key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + body + "\n-----END RSA " + "PRIVATE KEY-----", "a private key that is cut": "-----BEGIN " + "PRIVATE KEY-----\n" + body,
	}
}

func TestKnownShapes(t *testing.T) {
	for name, token := range samples() {
		for _, text := range []string{token, "z" + token + "y", `{"a": "` + token + `"}`, "Bearer " + token, "https://example.com/" + token + "/x?y", "a%3D" + token, `a\n` + token, `\u003d` + token, "a," + token} {
			glued := strings.HasPrefix(text, "z") && !strings.Contains(name, "private key")
			if Found(text) == glued || !Anywhere(text) {
				t.Errorf("%s: found in %.20q: %v", name, text, glued)
			}
			if got := Mask(text); strings.Contains(got, "aB3aB3") || strings.Contains(got, "Q7Q7") || !strings.Contains(got, Redacted) || Found(got) {
				t.Errorf("%s: masked as %q", name, got)
			}
		}
	}
	for _, text := range []string{"", "ghp_", "a token such as ghp_xxx", "emu_" + strings.Repeat("a", 32), "xoxo-", "AKIA", "github_pattern", strings.Repeat("a", 40), "-----BEGIN CERTIFICATE-----"} {
		if Found(text) || Mask(text) != text {
			t.Errorf("%q is taken for a secret", text)
		}
	}
	if got := Mask("before " + samples()["GitLab"] + " after"); got != "before "+Redacted+" after" {
		t.Errorf("got %q", got)
	}
}

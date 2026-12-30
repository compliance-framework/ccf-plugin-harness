package secret

import (
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"slices"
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
		"Google, API key": "AI" + "za" + body[:35], "Google, access token": "ya" + "29.a0" + body + ".x-1", "Google, client secret": "GOC" + "SPX-" + body[:28],
		"GitLab, deploy": "gl" + "dt-" + body[:20], "GitLab, job": "gl" + "cbt-64_" + body[:20], "GitLab, runner": "gl" + "rtr-" + body[:20], "GitLab, application": "gl" + "oas-" + body, "GitLab, trigger": "gl" + "ptt-" + strings.Repeat("0a1b", 10), "GitLab, feed": "gl" + "ft-" + strings.Repeat("0a1b", 16) + "-12", "GitLab, runner with a route": "gl" + "rt-t3_" + body + ".01.0w1abcdef",
		"GitLab, one capital": "gl" + "soat-abcdefgh_1234567890Z",
		"Slack, workspace":    "xo" + "xa-2-" + body, "Slack, app": "xa" + "pp-1-A0123456789-1234567890123-" + body, "Slack, workflow": "xw" + "fp-1234567890-" + body,
		"Atlassian, access token": "ATC" + "TT3xFf" + body + "=1A2B", "Atlassian, app password": "AT" + "BB" + body[:32], "Azure": "abc" + "8Q" + "~" + body[:34],
		"a private key in JSON": "-----BEGIN " + "PRIVATE KEY-----\\n" + body + "\\n-----END " + "PRIVATE KEY-----\\n",
		"a private key":         "-----BEGIN RSA " + "PRIVATE KEY-----\n" + body + "\n-----END RSA " + "PRIVATE KEY-----", "a private key that is cut": "-----BEGIN " + "PRIVATE KEY-----\n" + body,
	}
}

// Every way in which a shape can begin has its piece among starts, or nobody would look for it.
func TestStarts(t *testing.T) {
	anything := regexp.MustCompile("")
	maybe := func(text string) bool { return near(text, anything, anything) }
	for _, shape := range shapes {
		tree, err := syntax.Parse(shape, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range texts(tree.Simplify()) {
			if !maybe(text) {
				t.Errorf("%s matches %q, which has no start", shape, text)
			}
		}
	}
	if maybe("a text about gh_, AKI and x-ray") {
		t.Error("any text can have a credential")
	}
}

// A look near the beginnings finds what the whole expression does, wherever something stands.
func TestNear(t *testing.T) {
	pieces := []string{" ", "a", "-", "_", "%41", `\n`, `\u0041`, "Q~", "xox", "ya29.", "glpat-", "aB3", strings.Repeat("x", before), strings.Repeat("z9", behind)}
	for _, token := range samples() {
		pieces = append(pieces, token, token[:len(token)/2], token[len(token)/2:])
	}
	slices.Sort(pieces)
	random := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		text := ""
		for range random.IntN(6) {
			text += pieces[random.IntN(len(pieces))]
		}
		if Found(text) != word.MatchString(text) || Anywhere(text) != anywhere.MatchString(text) {
			t.Fatalf("%q: found %v, anywhere %v", text, Found(text), Anywhere(text))
		}
	}
}

// texts gives one text for each of the alternatives of an expression, and for each letter of a class of a few.
func texts(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCharClass:
		var out []string
		for i := 0; i < len(re.Rune) && len(out) < 10; i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1] && len(out) < 10; r++ {
				out = append(out, string(r))
			}
		}
		if len(out) == 10 { // any of many
			return out[:1]
		}
		return out
	case syntax.OpAlternate:
		var out []string
		for _, one := range re.Sub {
			out = append(out, texts(one)...)
		}
		return out
	case syntax.OpConcat:
		out := []string{""}
		for _, one := range re.Sub {
			var longer []string
			for _, end := range texts(one) {
				for _, start := range out {
					longer = append(longer, start+end)
				}
			}
			out = longer
		}
		return out
	case syntax.OpCapture, syntax.OpPlus:
		return texts(re.Sub[0])
	case syntax.OpQuest:
		return append(texts(re.Sub[0]), "")
	}
	return []string{""}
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
	for _, text := range []string{"", "ghp_", "a token such as ghp_xxx", "emu_" + strings.Repeat("a", 32), "xoxo-", "AIza", "AIzaSy and " + strings.Repeat("a", 40), "ya29.", "ya29.example", "GOCSPX-", "GOCSPX-secret", "glrt-", "xapp-1", "xapp-symbolic-icons-and-more", "ATCTTGCATGCCTGCAGGTCGACTCTAGAGG", "ATBB", "SELECT * FROM q WHERE Q~7", "7Q~", "AKIA", "github_pattern", strings.Repeat("a", 40), "-----BEGIN CERTIFICATE-----"} {
		if Found(text) || Mask(text) != text {
			t.Errorf("%q is taken for a secret", text)
		}
	}
	// Names of things that begin as a token does.
	for _, name := range []string{"gl" + "rt-instance-runner-prod-01", "gl" + "ft-production-cluster-eu", "gl" + "dt-warehouse-loader-service", "gl" + "wt-workspace-of-the-team-2026", "gl" + "pat-rotation-job-for-ci-runners", "gl" + "agent-for-kubernetes-in-production.eu-west-1", "gl" + "ptt-0123456789abcdef",
		"xoxo-gift-shop-production-01", "xoxo-2026-spring-campaign", "xwfp-worker-pool-production", "GOCSPX-name-of-the-client-secret", "ya29.internal.of-the-example.com", "ATATTAGCTTGGCACTGGCCGTCGTTTTAC"} {
		if Found(name) || Found("depots/north/crates/"+name) || Mask(name) != name {
			t.Errorf("%s is taken for a secret", name)
		}
	}
	if !Found("xo" + "xe.xo" + "xp-1-" + strings.Repeat("aB3", 12)) { // Slack, one that is renewed
		t.Error("a prefix before a prefix hides it")
	}
	if got := Mask("before " + samples()["GitLab"] + " after"); got != "before "+Redacted+" after" {
		t.Errorf("got %q", got)
	}
}

// kinds has the form of every credential that a shape is for, as far as it is public: documentation of the vendor, or what
// scanners such as gitleaks look for. None of these is a real one, and the pieces are apart, so that no scanner stops here.
func kinds(r *rand.Rand) map[string]string {
	const digits, hex, lower, letters = "0123456789", "0123456789abcdef", "0123456789abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const all = lower + letters // base62
	const url = all + "-_"      // base64url
	draw := func(from string, n int) string {
		out := make([]byte, n)
		for i := range out {
			out[i] = from[r.IntN(len(from))]
		}
		return string(out)
	}
	number := func() string { return "1" + draw(digits, 9+r.IntN(4)) }
	const pem = "PRIVATE KEY-----\n"
	return map[string]string{
		"GitHub, personal": "gh" + "p_" + draw(all, 36), "GitHub, OAuth": "gh" + "o_" + draw(all, 36), "GitHub, user": "gh" + "u_" + draw(all, 36), "GitHub, refresh": "gh" + "r_" + draw(all, 76),
		"GitHub, fine-grained": "github" + "_pat_" + draw(all, 22) + "_" + draw(all, 59), "GitHub, installation": "gh" + "s_" + draw(all, 36),
		"GitHub, installation since 2026": "gh" + "s_" + draw(digits, 6) + "_eyJhbGciOiJSUzI1NiIs" + draw(all, 20) + "." + draw(url, 200) + "." + draw(url, 86),
		// GitLab: 20 characters of base64url, or longer ones with a route behind points
		"GitLab, personal": "gl" + "pat-" + draw(url, 20), "GitLab, personal with a route": "gl" + "pat-" + draw(url, 27+r.IntN(40)) + ".01." + draw(lower, 9), "GitLab, application": "gl" + "oas-" + draw(hex, 64), "GitLab, deploy": "gl" + "dt-" + draw(url, 20),
		"GitLab, runner": "gl" + "rt-" + draw(url, 20), "GitLab, runner with a type": "gl" + "rt-t" + draw("123", 1) + "_" + draw(url, 20), "GitLab, runner by registration": "gl" + "rtr-" + draw(url, 20), "GitLab, runner of a job": "gl" + "jsrt-" + draw(url, 20),
		"GitLab, job": "gl" + "cbt-" + draw(hex, 1+r.IntN(5)) + "_" + draw(url, 20), "GitLab, job as a JWT": "gl" + "cbt-eyJ" + draw(url, 60) + "." + draw(url, 200) + "." + draw(url, 86), "GitLab, trigger": "gl" + "ptt-" + draw(hex, 40),
		"GitLab, feed": "gl" + "ft-" + draw(url, 20), "GitLab, feed of a path": "gl" + "ft-" + draw(hex, 64) + "-" + draw(digits, 5), "GitLab, mail": "gl" + "imt-" + draw(lower, 23+r.IntN(3)), "GitLab, agent": "gl" + "agent-" + draw(url, 50),
		"GitLab, workspace": "gl" + "wt-" + draw(url, 20), "GitLab, SCIM": "gl" + "soat-" + draw(url, 20), "GitLab, feature flags": "gl" + "ffct-" + draw(url, 20), "GitLab, health check": "gl" + "hcat-" + draw(url, 20),
		"AWS": "AK" + "IA" + draw(letters+"234567", 16), "AWS, for a session": "AS" + "IA" + draw(letters+"234567", 16),
		"Google, API key": "AI" + "za" + draw(url, 35), "Google, access token": "ya" + "29.a0" + draw(url, 180), "Google, access token of a service": "ya" + "29.c.b0A" + draw(url, 180), "Google, client secret": "GOC" + "SPX-" + draw(url, 28),
		"Azure":      draw(all+"_~.", 3) + draw(digits, 1) + "Q" + "~" + draw(url+"~.", 31+r.IntN(4)),
		"Slack, bot": "xo" + "xb-" + number() + "-" + number() + "-" + draw(all, 24), "Slack, bot of old": "xo" + "xb-" + number() + "-" + draw(all, 24), "Slack, user": "xo" + "xp-" + number() + "-" + number() + "-" + number() + "-" + draw(hex, 32),
		"Slack, one that is renewed": "xo" + "xe.xo" + "xp-1-" + draw(all, 163+r.IntN(4)), "Slack, refresh": "xo" + "xe-1-" + draw(all, 146), "Slack, refresh of old": "xo" + "xr-" + number() + "-" + draw(lower, 40),
		"Slack, workspace": "xo" + "xa-2-" + number() + "-" + number() + "-" + number() + "-" + draw(hex, 32), "Slack, workspace of old": "xo" + "xa-" + number() + "-" + draw(hex, 32), "Slack, browser": "xo" + "xc-" + number() + "-" + number() + "-" + number() + "-" + draw(hex, 64), "Slack, session": "xo" + "xs-" + number() + "-" + number() + "-" + number() + "-" + draw(hex, 10),
		"Slack, cookie": "xo" + "xd-" + strings.NewReplacer("+", "%2B", "/", "%2F").Replace(draw(all+"+/", 126)) + "%3D%3D", "Slack, cookie without escapes": "xo" + "xd-" + draw(all+"+/", 126) + "==",
		"Slack, app": "xa" + "pp-1-A0" + draw(digits+letters, 9) + "-" + number() + "-" + draw(hex, 64), "Slack, app that is renewed": "xo" + "xe.xa" + "pp-1-" + draw(all, 160), "Slack, workflow": "xw" + "fp-" + number() + "-" + number() + "-" + draw(all, 24),
		"Atlassian, API": "ATA" + "TT3" + draw(url, 180) + "=" + draw(hex, 8), "Atlassian, access token": "ATC" + "TT3" + draw(url, 180) + "=" + draw(hex, 8), "Atlassian, app password": "AT" + "BB" + draw(all, 32),
		"a private key": "-----BEGIN " + pem + draw(all+"+/", 64) + "\n" + draw(all+"+/", 62) + "==\n-----END " + strings.TrimSpace(pem), "a private key of SSH": "-----BEGIN OPENSSH " + pem + draw(all+"+/", 70) + "\n-----END OPENSSH " + strings.TrimSpace(pem),
		"a private key with a password": "-----BEGIN RSA " + pem + "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC," + strings.ToUpper(draw(hex, 32)) + "\n\n" + draw(all+"+/", 64) + "\n-----END RSA " + strings.TrimSpace(pem),
	}
}

// Every kind is found, however chance draws it, and nothing of it is left. A capital letter is missing now and then where a
// shape wants one, so the draws are always the same.
func TestEveryKindIsFound(t *testing.T) {
	random, missed := rand.New(rand.NewPCG(5, 4)), map[string]string{}
	for range 1000 {
		for name, token := range kinds(random) {
			whole := strings.TrimPrefix(Mask(token), "xoxe.") == Redacted // what is renewed has a prefix before its prefix
			if !Found(token) || !Found(`{"a": "`+token+`"}`) || !whole {
				missed[name] = token
			}
		}
	}
	for name, token := range missed {
		t.Errorf("%s: %q is masked as %q", name, token, Mask(token))
	}
	for _, token := range []string{"gl" + "cbt-64_abcdefgh-1234567890Z", "xo" + "xd-" + strings.Repeat("a1", 15)} { // what chance does once in ten thousand times
		if !Found(token) || Mask(token) != Redacted {
			t.Errorf("%s is not found", token)
		}
	}
	for _, name := range []string{"gl" + "imt-mail-of-the-support-desk", "gl" + "imt-production", "gl" + "cbt-64_job-of-the-nightly-pipeline", "gl" + "rt-t1_runner-for-the-release", "gl" + "hcat-health-of-the-cluster-eu",
		"xoxa-2-name-of-the-workspace", "xoxa-2-2026-01-01-release-of-the-app", "xoxb-1-bot-for-the-release-notes", "xoxd-session-cookie-of-the-browser", "xoxd-name%2FOther-Name-Of-It", "xapp-1-name-of-the-application",
		"ghs_short.of.it", "ya29.of.the-example-in-the-docs", "ATATT3-of-the-docs"} {
		if Found(name) || Mask(name) != name {
			t.Errorf("%s is taken for a secret", name)
		}
	}
}

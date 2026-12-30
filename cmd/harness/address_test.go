package main

import (
	"bytes"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// watching tells whether any request had a text in it.
type watching struct {
	next http.RoundTripper
	seen bool
}

func (w *watching) RoundTrip(r *http.Request) (*http.Response, error) {
	user := ""
	if r.URL.User != nil {
		user = r.URL.User.String()
	}
	w.seen = w.seen || strings.Contains(r.URL.String()+user+r.Header.Get("Authorization"), secretInAddress)
	return w.next.RoundTrip(r)
}

const secretInAddress = "hunter2"

// Whatever takes the address of a specification, of its next version or of its licence refuses one that holds a login, in
// all its spellings, and says nothing of it: an error ends in the log of a CI that everybody can read.
func TestAnAddressWithALoginIsRefused(t *testing.T) {
	const good = "https://raw.githubusercontent.com/example/api/3333333333333333333333333333333333333333/"
	online := web{good + "1.json": exampleSpec, good + "LICENSE": exampleLicence, "https://example.com/1.json": exampleSpec, "https://example.com/licence": exampleLicence}
	dir, lock := specFolder(t), ""
	pin := func(more ...string) []string {
		return append([]string{"spec", "pin", "--dir", dir, "--spec", "rest", "--version", "1", "--licence", "MIT"}, more...)
	}
	try := func(args []string) (code int, said string, sent bool) {
		var out bytes.Buffer
		w := &watching{next: online}
		err := run(args, env{ctx: t.Context(), stdout: &out, stderr: &out, transport: w, tidy: tidyOffline, environ: offline()})
		if err != nil {
			out.WriteString(err.Error())
		}
		return exitCode(err), out.String(), w.seen
	}
	if code, said, _ := try(pin("--url", good+"1.json", "--licence-source", "https://example.com/licence", "--licence-text", good+"LICENSE", "--upstream", good+"moves.json")); code != 0 {
		t.Fatal(said)
	}
	lock = contents(t, dir)["spec.lock"]

	inLock := func(old string, args ...string) func(string) []string {
		return func(address string) []string {
			with := specFolder(t)
			text := strings.Replace(lock, ": "+old+"\n", `: "`+address+"\"\n", 1)
			if text == lock {
				t.Fatalf("the lock has no %s", old)
			}
			for name, content := range contents(t, dir) {
				if name == contract.LockFile {
					content = text
				}
				if err := os.MkdirAll(filepath.Dir(filepath.Join(with, name)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(with, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out := []string{}
			for _, arg := range args {
				out = append(out, strings.ReplaceAll(arg, "DIR", with))
			}
			return out
		}
	}
	plan, more := smallPlan(t, smallSpec)
	maps.Copy(online, more)
	inPlan := func(args ...string) func(string) []string {
		return func(address string) []string {
			with, _ := smallPlan(t, smallSpec, vendorRepo+"things.yaml", address)
			return append(append([]string{}, args...), "--manifest", with)
		}
	}
	flags := func(args ...string) func(string) []string {
		return func(address string) []string { return append(append([]string{}, args...), address) }
	}
	places := map[string]func(address string) []string{
		"latest":                   flags("spec", "latest", "--url"),
		"latest, without the flag": flags("spec", "latest"),
		"fetch, which takes none":  flags("spec", "fetch", "--dir", dir),
		"latest, misspelt":         flags("spec", "lates", "--url"),
		"no command":               flags("spec"),
		"diff, the older":          flags("spec", "diff", "--to", good+"1.json", "--from"),
		"diff, the newer":          flags("spec", "diff", "--from", good+"1.json", "--to"),
		"pin":                      flags(pin("--url")...),
		"pin, the newest":          flags(pin("--url", good+"1.json", "--upstream")...),
		"pin, the licence's page":  flags(pin("--url", good+"1.json", "--licence-source")...),
		"pin, the licence's text":  flags(pin("--url", good+"1.json", "--licence-text")...),
		"pin by a plan":            inPlan("spec", "pin", "--dir", dir),
		"scope project, a plan":    inPlan("scope", "project", "--commit", strings.Repeat("1", 40), "--out", filepath.Join(t.TempDir(), "scope.json")),
		"scope check, a plan":      inPlan("scope", "check"),
		"scope check, no id":       flags("scope", "check", "--manifest", plan, "--licence-text"),
		"scope check, text": func(a string) []string {
			return []string{"scope", "check", "--manifest", plan, "--licence-text", "rest=" + a}
		},
		"init emulator, a plan": inPlan("init", "emulator", "--root", t.TempDir(), "--plugin", "plugin-things", "--commit", strings.Repeat("1", 40)),
		"init emulator, no id":  flags("init", "emulator", "--root", t.TempDir(), "--plugin", "plugin-things", "--commit", strings.Repeat("1", 40), "--manifest", plan, "--licence-text"),
		"init emulator, text": func(a string) []string {
			return []string{"init", "emulator", "--root", t.TempDir(), "--plugin", "plugin-things", "--commit", strings.Repeat("1", 40), "--manifest", plan, "--licence-text", "rest=" + a}
		},
	}
	for field, old := range map[string]string{"url": good + "1.json", "upstream": good + "moves.json", "licence": "https://example.com/licence", "text": good + "LICENSE"} {
		places["diff of a lock, "+field] = inLock(old, "spec", "diff", "--from", "DIR/spec.lock", "--to", good+"1.json")
		places["pin again, "+field] = inLock(old, "spec", "pin", "--dir", "DIR")
		places["verify, "+field] = inLock(old, "spec", "verify", "--dir", "DIR")
		places["verify the newest, "+field] = inLock(old, "spec", "verify", "--dir", "DIR", "--upstream")
		places["fetch, "+field] = inLock(old, "spec", "fetch", "--dir", "DIR")
	}
	const host = "raw.githubusercontent.com/example/api/3333333333333333333333333333333333333333/1.json"
	addresses := []string{
		"https://bob:" + secretInAddress + "@" + host, "https://" + secretInAddress + "@" + host, "https://" + secretInAddress + ":x-oauth-basic@example.com/1.json",
		"HTTPS://bob:" + secretInAddress + "@" + host, "http://bob:" + secretInAddress + "@" + host, "https:/bob:" + secretInAddress + "@" + host, "https:bob:" + secretInAddress + "@" + host,
		"//bob:" + secretInAddress + "@" + host, "bob:" + secretInAddress + "@" + host, secretInAddress + "@" + host, " https://bob:" + secretInAddress + "@" + host,
		"https://bob:%zz" + secretInAddress + "@" + host, "https://" + host + "?token=" + secretInAddress, "https://" + host + "#" + secretInAddress,
		"https://example.com/1.json?access_token=" + secretInAddress, host + "?token=" + secretInAddress,
	}
	before := contents(t, dir)
	for place, args := range places {
		for _, address := range addresses {
			code, said, sent := try(args(address))
			if code != 2 || sent || strings.Contains(said, secretInAddress) || strings.Contains(said, "bob") {
				t.Errorf("%s, %s: exit code %d, sent is %v, it says %q", place, address, code, sent, said)
			}
		}
	}
	for name, text := range contents(t, dir) {
		if before[name] != text {
			t.Errorf("%s was written", name)
		}
	}
	// The same without a login is taken, and so is a lock whose path only looks like it.
	at := filepath.Join(t.TempDir(), "me@home#1")
	if err := os.WriteFile(at, []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"spec", "latest", "--url", "https://example.com/1.json"}, {"spec", "diff", "--from", good + "1.json", "--to", filepath.Join(dir, "spec.lock")}, {"spec", "diff", "--from", at, "--to", good + "1.json"}} {
		if code, said, _ := try(args); code != 0 {
			t.Errorf("%v: exit code %d, %s", args, code, said)
		}
	}
}

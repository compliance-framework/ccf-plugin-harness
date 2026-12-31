package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// A client of AWS signs in with the emulator's key, and one with the key of an account is found out. curl signs here, so what
// the harness reads is not what it wrote.
func TestRunWithAWS(t *testing.T) {
	t.Parallel()
	creds := filepath.Join(t.TempDir(), "creds.json")
	s, err := kit.New(refaws.Contract, kit.WithCredsFile(creds))
	if err != nil {
		t.Fatal(err)
	}
	handlers.Register(s)
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	dir := t.TempDir()
	if err := os.CopyFS(dir, refaws.Contract); err != nil {
		t.Fatal(err)
	}
	flags := []string{"--contract", dir, "--upstream", server.URL, "--creds", creds}
	const curl = `curl -sS "$AWS_ENDPOINT_URL" -H 'Content-Type: application/x-amz-json-1.1' -H 'X-Amz-Target: Lockers_V20260101.ListLockers' -d '{}' --aws-sigv4 `
	const key = `--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY"`
	const account = "AKIA" + "IOSFODNN7ABCDEFG"
	for name, tc := range map[string]struct {
		command string
		code    int
		stdout  string
		stderr  string
	}{
		"the emulator's key":  {curl + `"aws:amz:$AWS_REGION:locker" ` + key, 0, "locker/open", "1 exchanges,"},
		"another region":      {curl + `aws:amz:eu-west-1:locker ` + key, 0, "locker/far", "1 exchanges,"},
		"another secret":      {curl + `aws:amz:eu-west-1:locker --user "$AWS_ACCESS_KEY_ID:x"`, 1, "InvalidSignatureException", "credential: the last call of ListLockers was refused"},
		"another service":     {curl + `aws:amz:eu-west-1:acm ` + key, 1, "InvalidSignatureException", "req.auth-shape at header/authorization: is signed for another service than locker"},
		"a key of an account": {curl + `aws:amz:eu-west-1:locker --user "` + account + `:x"`, 1, "", "req.foreign-credential at header/authorization"},
		"no profile":          {`echo "$AWS_CONFIG_FILE $AWS_SHARED_CREDENTIALS_FILE $AWS_PROFILE."; ` + curl + `aws:amz:eu-west-1:locker ` + key, 0, "/dev/null /dev/null .", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := harnessRun(t, flags, "sh", "-c", tc.command)
			if got.code != tc.code || !strings.Contains(got.stdout, tc.stdout) || !strings.Contains(got.stderr, tc.stderr) || strings.Contains(got.stderr, account) {
				t.Errorf("got %+v", got)
			}
		})
	}
}

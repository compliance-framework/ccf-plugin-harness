package bench

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
)

// Go reads the proxy variables once in a process, so each case has a process of its own.
// The host resolves nowhere: should the trap ever fail, this test reaches nobody.
func TestEnclose(t *testing.T) {
	for how, want := range map[string]string{
		"in time":  "Forbidden 403, run.escape: vendor.invalid:443, once, run.escape: vendor.invalid, once",
		"too late": "this process made a request before the emulator started",
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInAnotherProcess$", "-test.v")
		cmd.Env = append(os.Environ(), "BENCH_CHILD="+how)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v, want %q in\n%s", how, err, want, out)
		}
	}
}

func TestInAnotherProcess(t *testing.T) {
	how := os.Getenv("BENCH_CHILD")
	if how == "" {
		t.Skip("TestEnclose starts it")
	}
	// TestMain has set these for every process of the package, and somebody can have the vendor in them.
	t.Setenv("NO_PROXY", "vendor.invalid,localhost")
	t.Setenv("no_proxy", "vendor.invalid")
	if how == "too late" {
		if resp, err := http.Get("http://localhost.invalid/"); err == nil { // whatever comes of it, Go has read the variables
			_ = resp.Body.Close()
		}
	}
	dir := filepath.Join(t.TempDir(), "out")
	b, err := Start(t.Context(), Options{Contract: refemu.Contract, Register: handlers.Register, Reports: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enclose(); err != nil {
		fmt.Println(err)
		_ = b.Stop()
		return
	}
	get := func(c *http.Client, address string) string {
		resp, err := c.Get(address)
		if err != nil {
			return err.Error()
		}
		_ = resp.Body.Close()
		return strconv.Itoa(resp.StatusCode)
	}
	own := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	first := get(own, "https://vendor.invalid/orgs/a")                // the trap refuses the tunnel
	second := get(http.DefaultClient, "http://vendor.invalid/orgs/a") // and answers a plain request
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%s %s, %s\n", first[strings.LastIndex(first, " ")+1:], second, strings.Join(short(judge(t, dir).Reasons), ", "))
	// After its end a bench is told of nothing, and the vendor is still out of reach.
	if got := get(own, "https://vendor.invalid/orgs/a"); !strings.HasSuffix(got, "Forbidden") {
		t.Errorf("the vendor answers %s", got)
	}
}

// short leaves out what every reason of an escape ends with.
func short(reasons []string) []string {
	out := make([]string, len(reasons))
	for i, r := range reasons {
		out[i], _, _ = strings.Cut(r, ": the call")
	}
	return out
}

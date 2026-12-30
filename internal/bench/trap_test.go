package bench

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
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

// A client of gRPC would go to the emulator of somebody else past the trap, so Enclose closes that way out too. For another
// folder the variable is none of its business.
func TestEncloseForgetsOtherEmulators(t *testing.T) {
	for name, want := range map[string]string{"gRPC": "it is gone", "REST": "it is 127.0.0.1:1"} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEmulatorsInAnotherProcess$", "-test.v")
		cmd.Env = append(os.Environ(), "BENCH_FOLDER="+name, "DEPOT_EMULATOR_HOST=127.0.0.1:1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v, want %q in\n%s", name, err, want, out)
		}
	}
}

func TestEmulatorsInAnotherProcess(t *testing.T) {
	name := os.Getenv("BENCH_FOLDER")
	if name == "" {
		t.Skip("TestEncloseForgetsOtherEmulators starts it")
	}
	folder, err := contract.Open(map[string]fs.FS{"gRPC": refgrpc.Contract, "REST": refemu.Contract}[name])
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Bench{Folder: folder}).Enclose(); err != nil {
		t.Fatal(err)
	}
	if value, there := os.LookupEnv("DEPOT_EMULATOR_HOST"); there {
		fmt.Println("it is " + value)
	} else {
		fmt.Println("it is gone")
	}
}

func TestForgetOtherEmulators(t *testing.T) {
	t.Setenv("DEPOT_EMULATOR_HOST", "127.0.0.1:1")
	t.Setenv("DEPOT_HOST", "x")
	if err := forgetOtherEmulators(); err != nil {
		t.Fatal(err)
	}
	if _, there := os.LookupEnv("DEPOT_EMULATOR_HOST"); there || os.Getenv("DEPOT_HOST") != "x" {
		t.Error("it leads to another emulator, or another variable is gone")
	}
}

// A Google client without credentials goes to the metadata server past the proxy variables, straight to the trap.
func TestTheTrapNamesTheMetadataServer(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMetadataInAnotherProcess$", "-test.v")
	cmd.Env = append(os.Environ(), "BENCH_METADATA=yes")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "403, run.escape: metadata.google.internal:80, once") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestMetadataInAnotherProcess(t *testing.T) {
	if os.Getenv("BENCH_METADATA") == "" {
		t.Skip("TestTheTrapNamesTheMetadataServer starts it")
	}
	dir := filepath.Join(t.TempDir(), "out")
	b, err := Start(t.Context(), Options{Contract: refemu.Contract, Register: handlers.Register, Reports: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enclose(); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + os.Getenv("GCE_METADATA_HOST") + "/computeMetadata/v1/project/project-id")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if err := b.Stop(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%d, %s\n", resp.StatusCode, strings.Join(short(judge(t, dir).Reasons), ", "))
}

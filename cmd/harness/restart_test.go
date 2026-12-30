package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	only "github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

// An emulator that is started again finds the file with the credentials of the one before it. A run that starts right
// beside it is never to take the old ones, whoever of the two is first.
func TestRunBesideAnEmulatorThatStartsAgain(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	binary := filepath.Join(dir, "emulator")
	build := exec.Command("go", "build", "-o", binary, "../../internal/refemu/cmd")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	address, creds, before := only.Unused(t), filepath.Join(dir, "creds.json"), ""
	for i := range 12 {
		var said output
		emulator := exec.Command(binary, "--listen", address, "--creds-out", creds)
		emulator.Stderr = &said
		// Every other time the emulator is the one that comes later.
		start := func() {
			if err := emulator.Start(); err != nil {
				t.Error(err)
			}
		}
		started := make(chan struct{})
		if i%2 == 0 {
			start()
			close(started)
		} else {
			time.AfterFunc(time.Duration(i)*10*time.Millisecond, func() { defer close(started); start() })
		}
		var out bytes.Buffer
		err := run([]string{"run", "--contract", referenceContract, "--upstream", "http://" + address, "--creds", creds, "--out", filepath.Join(dir, "out", string(rune('a'+i))), "--",
			"sh", "-c", `printf %s "$EMU_TOKEN"`}, env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: &out, stderr: &said})
		if err != nil {
			t.Errorf("start %d: %v with %s", i, err, &said)
		}
		if out.Len() == 0 || out.String() == before {
			t.Errorf("start %d: the command did not get new credentials", i)
		}
		before = out.String()
		<-started
		if emulator.Process != nil {
			_ = emulator.Process.Kill()
			_ = emulator.Wait()
		}
	}
}

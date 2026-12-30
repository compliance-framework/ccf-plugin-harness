package stack

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const lockHelper = "HARNESS_TEST_LOCK"

// Two runs on one stack would reset the emulator and the database of each other.
func TestLock(t *testing.T) {
	root := t.TempDir()
	if _, err := Lock(root, "one"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a stack: %v", err)
	}
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	release, err := Lock(root, "the first one")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Lock(root, "the second")
	if e, ok := errors.AsType[*BusyError](err); !ok || e.Holder != "the first one" || !strings.Contains(err.Error(), "is in use by the first one") {
		t.Errorf("got %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	again, err := Lock(root, "the third")
	if err != nil {
		t.Fatal(err)
	}
	if err := again(); err != nil {
		t.Error(err)
	}
}

// A program that was killed could not give the lock back.
func TestTheLockOfAProgramThatWasKilled(t *testing.T) {
	if root := os.Getenv(lockHelper); root != "" {
		if _, err := Lock(root, "the one that is killed"); err != nil {
			t.Fatal(err)
		}
		fmt.Println("locked")
		select {}
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTheLockOfAProgramThatWasKilled$")
	cmd.Env = append(os.Environ(), lockHelper+"="+root)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, len("locked"))
	_, readErr := out.Read(line)
	_, busy := Lock(root, "another")
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if e, ok := errors.AsType[*BusyError](busy); readErr != nil || !ok || e.Holder != "the one that is killed" {
		t.Errorf("while it runs: %v, %v", busy, readErr)
	}
	release, err := Lock(root, "another")
	if err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Error(err)
	}
}

package env

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/parcel"
)

// held starts Wait with a script. The channel gives its exit code.
func held(t *testing.T, script string) (dir string, out *bytes.Buffer, end func(), code chan int) {
	t.Helper()
	dir, out, code = filepath.Join(t.TempDir(), "files"), &bytes.Buffer{}, make(chan int, 1)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go func() {
		got, err := Wait(ctx, dir, []string{"/bin/sh", "-c", script}, out, out)
		if err != nil {
			t.Error(err)
		}
		code <- got
	}()
	return dir, out, cancel, code
}

func put(t *testing.T, dir string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(file, []byte("the config"), 0o600); err != nil {
		t.Fatal(err)
	}
	var tar bytes.Buffer
	if err := parcel.Write(&tar, parcel.Item{From: file, To: "config.yml"}); err != nil {
		t.Fatal(err)
	}
	if err := Put(&tar, dir); err != nil {
		t.Fatal(err)
	}
}

func ended(t *testing.T, code chan int, want int) {
	t.Helper()
	select {
	case got := <-code:
		if got != want {
			t.Errorf("the exit code is %d, not %d", got, want)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it does not end")
	}
}

func TestWaitBeginsWithTheFiles(t *testing.T) {
	dir, out, _, code := held(t, `cat "$DIR/config.yml"; exit 7`)
	select {
	case <-code:
		t.Fatal("it did not wait")
	case <-time.After(4 * holdInterval):
	}
	t.Setenv("DIR", dir)
	put(t, dir)
	ended(t, code, 7)
	if out.String() != "the config" {
		t.Errorf("it said %q", out)
	}
}

// What the program writes at its end comes out too, and Wait stays until then.
func TestGetEndsTheProgram(t *testing.T) {
	work := t.TempDir()
	t.Setenv("REPORT", filepath.Join(work, "report"))
	dir, _, end, code := held(t, `trap 'sleep 0.2; echo whole > "$REPORT"; exit 3' TERM; echo ready > "$REPORT.ready"; while :; do sleep 0.02; done`)
	put(t, dir)
	for !isThere(filepath.Join(work, "report.ready")) {
		time.Sleep(holdInterval)
	}
	var tar bytes.Buffer
	if err := Get(t.Context(), &tar, dir, true, "config.yml", "missing"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(work, "report")); err != nil || string(data) != "whole\n" {
		t.Errorf("get did not wait for the end: %q, %v", data, err)
	}
	to := t.TempDir()
	if err := parcel.Open(&tar, to); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(to, "config.yml")); err != nil || string(data) != "the config" {
		t.Errorf("%q, %v", data, err)
	}
	select {
	case <-code:
		t.Fatal("the container ended before its files were out")
	case <-time.After(4 * holdInterval):
	}
	end()
	ended(t, code, 3)
}

func TestWaitIsStopped(t *testing.T) {
	_, _, end, code := held(t, "exit 9")
	end()
	ended(t, code, 0) // it had not begun
	ready := filepath.Join(t.TempDir(), "ready")
	t.Setenv("READY", ready)
	dir, _, end, code := held(t, `trap 'exit 5' TERM; : > "$READY"; while :; do sleep 0.02; done`)
	put(t, dir)
	for !isThere(ready) {
		time.Sleep(holdInterval)
	}
	end()
	ended(t, code, 5)
	dir, _, _, code = held(t, `kill -9 $$`)
	put(t, dir)
	ended(t, code, 137)
}

func TestGetWithoutAnEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*holdInterval)
	defer cancel()
	if err := Get(ctx, &bytes.Buffer{}, t.TempDir(), true, "x"); err == nil || !strings.Contains(err.Error(), "did not end") {
		t.Errorf("a program that does not end: %v", err)
	}
}

// An `up` that breaks off can leave a container whose files never came. `down` does not wait for its program.
func TestGetBeforeTheFiles(t *testing.T) {
	dir, _, end, code := held(t, "exit 9")
	for !isThere(dir) {
		time.Sleep(holdInterval)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := Get(ctx, &bytes.Buffer{}, dir, true, "reports"); err != nil {
		t.Error(err)
	}
	end()
	ended(t, code, 0)
}

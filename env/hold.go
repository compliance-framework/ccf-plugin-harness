package env

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/parcel"
)

// Apple's container copies files only into and out of a container that runs. So the first program of one that needs files is
// Wait: it starts the real program when Put has brought them, and it stays after the end that Get asks for, so that Get can
// take out what the program wrote last. The three speak by files in the folder.
const (
	beginFile = ".harness-begin" // Put is done
	endFile   = ".harness-end"   // Get wants the program to end
	endedFile = ".harness-ended" // it has
)

const holdInterval = 50 * time.Millisecond

func isThere(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// Wait runs a command when the files in dir are there, and gives its exit code. When ctx ends the command gets a SIGTERM.
func Wait(ctx context.Context, dir string, command []string, out, stderr io.Writer) (exitCode int, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	tick := time.NewTicker(holdInterval)
	defer tick.Stop()
	for !isThere(filepath.Join(dir, beginFile)) {
		if isThere(filepath.Join(dir, endFile)) { // before it began
			if err := os.WriteFile(filepath.Join(dir, endedFile), nil, 0o600); err != nil {
				return 0, err
			}
			<-ctx.Done()
			return 0, nil
		}
		select {
		case <-ctx.Done():
			return 0, nil
		case <-tick.C:
		}
	}
	cmd := exec.Command(command[0], command[1:]...) // no context: it has its own time to end
	cmd.Stdout, cmd.Stderr = out, stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	code := func(err error) (int, error) {
		if e, ok := errors.AsType[*exec.ExitError](err); ok {
			if status, ok := e.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return 128 + int(status.Signal()), nil // as a shell says it
			}
			return e.ExitCode(), nil
		}
		return 0, err
	}
	for {
		select {
		case err := <-done:
			return code(err)
		case <-ctx.Done():
			_ = cmd.Process.Signal(syscall.SIGTERM)
			return code(<-done)
		case <-tick.C:
		}
		if !isThere(filepath.Join(dir, endFile)) {
			continue
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		result, err := code(<-done)
		if err := errors.Join(err, os.WriteFile(filepath.Join(dir, endedFile), nil, 0o600)); err != nil {
			return 0, err
		}
		<-ctx.Done()
		return result, nil
	}
}

// Put opens a parcel in dir, and lets Wait begin.
func Put(in io.Reader, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := parcel.Open(in, dir); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, beginFile), nil, 0o600)
}

// Get writes files of dir as a parcel. One that is not there is left out. With end the program of Wait has ended before.
func Get(ctx context.Context, out io.Writer, dir string, end bool, names ...string) error {
	if end {
		if err := os.WriteFile(filepath.Join(dir, endFile), nil, 0o600); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, stopPatience)
		defer cancel()
		for !isThere(filepath.Join(dir, endedFile)) {
			select {
			case <-ctx.Done():
				return errors.New("the program did not end in time")
			case <-time.After(holdInterval):
			}
		}
	}
	var items []parcel.Item
	for _, name := range names {
		if file := filepath.Join(dir, name); isThere(file) {
			items = append(items, parcel.Item{From: file, To: name})
		}
	}
	return parcel.Write(out, items...)
}

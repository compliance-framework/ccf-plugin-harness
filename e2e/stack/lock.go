package stack

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// lockFile is in Root/emu. It stays there when nobody has the lock: the system knows whether the program that took it still
// runs, so one that was killed leaves nothing behind that has to be removed.
const lockFile = "run.lock"

// BusyError says that somebody else works with the stack. It is exit code 3.
type BusyError struct {
	Root   string
	Holder string // as Lock was told
}

func (e *BusyError) Error() string {
	return fmt.Sprintf("the end-to-end stack under %s is in use by %s", e.Root, cmp.Or(e.Holder, "another program"))
}

// Lock takes the stack under a root for one program, until release is called or the program ends in any way. what names the
// program for others, whose error is a *BusyError. There has to be a folder Root/emu.
func Lock(root, what string) (release func() error, err error) {
	root, err = resolve(root)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(root, "emu", lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		defer func() { _ = f.Close() }()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("lock the stack: %w", err)
		}
		holder, _ := io.ReadAll(io.LimitReader(f, 1<<10))
		return nil, &BusyError{Root: root, Holder: strings.TrimSpace(string(holder))}
	}
	err = f.Truncate(0)
	if err == nil {
		_, err = f.WriteAt([]byte(what+"\n"), 0)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return func() error { return errors.Join(f.Truncate(0), f.Close()) }, nil
}

// resolve gives the root as `harness env up` has it.
func resolve(root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	return root, nil
}

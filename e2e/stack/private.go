package stack

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// privateDir is the folder in Root/emu for files with a secret that are there for a moment only. Nobody else can look into it,
// and it goes away as a whole, so a command that was killed leaves none of them for longer than until the next one.
const privateDir = "private"

// private makes a folder for one such file.
func private(dir string) (string, error) {
	all := filepath.Join(dir, privateDir)
	if err := os.MkdirAll(all, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(all, "")
}

// CleanSecrets removes everything with a secret from a folder emu, also what a command that was killed left there: the
// temporary files are those of package files.
func CleanSecrets(dir string) error {
	var err error
	for _, name := range []string{privateDir, "creds", stackFile, "." + stackFile + ".tmp"} {
		err = errors.Join(err, os.RemoveAll(filepath.Join(dir, name)))
	}
	return err
}

// WorkDir is where a run of the plugin works, with configurations that have the credentials of the emulator. What it leaves
// when it is killed goes away with the next run or with the stack. With keep it is a place that stays.
func (s *Stack) WorkDir(keep bool) (string, error) {
	own := filepath.Join(s.Dir(), privateDir)
	if err := os.RemoveAll(own); err != nil { // the lock of the stack is ours, so nobody else uses it
		return "", err
	}
	if keep {
		return s.Dir(), nil
	}
	return own, os.MkdirAll(own, 0o700)
}

// fromContainer looks at what was copied out of a container, before anything reads or changes it. An image can hold a link
// that leads to a file of this machine.
func fromContainer(name, from string) error {
	return filepath.WalkDir(name, func(at string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || entry.Type().IsRegular() {
			return err
		}
		below, err := filepath.Rel(name, at)
		if err != nil {
			return err
		}
		return fmt.Errorf("%s in the image is a link or no regular file, so nothing of it is used", filepath.ToSlash(filepath.Join(from, below)))
	})
}

// onlyForOwner gives a folder and what is in it the modes of secrets. Nothing outside of it is changed.
func onlyForOwner(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return root.Chmod(name, 0o700)
		}
		return root.Chmod(name, 0o600)
	})
}

// replace puts a copy in the place of what is there.
func replace(part, to string) error { return errors.Join(os.RemoveAll(to), os.Rename(part, to)) }

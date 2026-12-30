// Package files reads and writes the files of a folder that somebody else may have filled. Git keeps
// symbolic links, so a branch can hold one that points anywhere: no file here is read or written
// through a link, whether the link is the file or a folder on the way to it.
package files

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// MaxSize is the largest file that is read.
const MaxSize = 100 << 20

// Read reads a regular file of at most MaxSize. name has slashes and is relative to fsys.
func Read(fsys fs.FS, name string) ([]byte, error) {
	if err := plain(name, func(step string) (fs.FileInfo, error) { return fs.Lstat(fsys, step) }); err != nil {
		return nil, err
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%s: is larger than %d MiB", name, MaxSize>>20)
	}
	return data, nil
}

// Write puts a file in dir, and makes the folder it is in. A reader sees the old file or the new one,
// and never a part of one.
func Write(dir, name string, data []byte, perm fs.FileMode) error {
	root, err := os.OpenRoot(dir) // it refuses a path that leaves dir
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := plain(name, root.Lstat); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	local := filepath.FromSlash(name)
	if err := root.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		return err
	}
	tmp := filepath.FromSlash(path.Join(path.Dir(name), "."+path.Base(name)+".tmp"))
	_ = root.Remove(tmp) // left by a run that was killed, or a link
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err == nil {
		err = root.Rename(tmp, local)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}

// Own is a file that the harness makes anew each time.
type Own struct {
	Name string // with slashes, relative to the folder
	Data []byte
	Perm fs.FileMode
	// Known tells whether what stands there now is one that the harness wrote before. It needs a sign that nobody else's
	// file has: a mark in it, or a value that only the harness makes. nil knows none.
	Known func(have []byte) bool
}

// ForeignError is a file that the harness did not write, or cannot tell to be its own. Nothing was written.
type ForeignError struct{ File string }

func (e *ForeignError) Error() string {
	return e.File + " is there already, and the harness cannot tell that it wrote it, so it does not replace it"
}

// Replace writes files of the harness in the place of those that it wrote before. It looks at all of them first: when one
// is somebody else's it gives a ForeignError and has written none. One that is empty has nothing to lose. One that is as it
// should be stays. The last one is written last.
func Replace(dir string, list ...Own) error {
	seen, right := map[string]bool{}, map[string]bool{}
	for _, own := range list {
		if seen[own.Name] {
			return fmt.Errorf("%s: two files would have this name", filepath.Join(dir, own.Name))
		}
		seen[own.Name] = true
		have, err := Read(os.DirFS(dir), own.Name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		if len(have) > 0 && (own.Known == nil || !own.Known(have)) {
			return &ForeignError{File: filepath.Join(dir, own.Name)}
		}
		if info, err := os.Lstat(filepath.Join(dir, own.Name)); err == nil && info.Mode() == own.Perm {
			right[own.Name] = bytes.Equal(have, own.Data)
		}
	}
	for _, own := range list {
		if right[own.Name] {
			continue
		}
		if err := Write(dir, own.Name, own.Data, own.Perm); err != nil {
			return err
		}
	}
	return nil
}

// RemoveKnown takes away a file that the harness wrote before, by known, which is as in Own. Any other file stays, and is no
// error: Replace refuses it.
func RemoveKnown(dir, name string, known func(have []byte) bool) error {
	have, err := Read(os.DirFS(dir), name)
	if err != nil || !known(have) {
		return nil //nolint:nilerr // whoever writes the file says what is wrong with it
	}
	return Remove(dir, name)
}

// Mark is the line that the harness puts before the first block of a PEM file. Readers of PEM skip what stands there.
const Mark = "# Written by ccf-plugin-harness, which replaces this file when it starts again.\n"

// PEM is a file of PEM blocks with the mark, by which it is known again.
func PEM(name string, blocks []byte, perm fs.FileMode) Own {
	return Own{Name: name, Data: append([]byte(Mark), blocks...), Perm: perm, Known: HasMark}
}

// HasMark knows a file of PEM.
func HasMark(have []byte) bool { return bytes.HasPrefix(have, []byte(Mark)) }

// Remove takes a regular file away. One that is not there is no error.
func Remove(dir, name string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err = plain(name, root.Lstat); err == nil {
		err = root.Remove(filepath.FromSlash(name))
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// plain looks at every step of a file's path.
func plain(name string, lstat func(string) (fs.FileInfo, error)) error {
	if !fs.ValidPath(name) || name == "." {
		return fmt.Errorf("%q is not a path inside the folder", name)
	}
	var at string
	var info fs.FileInfo
	for step := range strings.SplitSeq(name, "/") {
		at = path.Join(at, step)
		var err error
		if info, err = lstat(at); err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: is a symbolic link", at)
		}
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: is not a regular file", name)
	}
	return nil
}

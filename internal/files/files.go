// Package files reads and writes the files of a folder that somebody else may have filled. Git keeps
// symbolic links, so a branch can hold one that points anywhere: no file here is read or written
// through a link, whether the link is the file or a folder on the way to it.
package files

import (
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

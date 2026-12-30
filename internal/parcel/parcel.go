// Package parcel moves files in and out of a container as a tar stream, for an engine that has the folders of this machine
// neither mounted nor copied into a container that does not run yet.
package parcel

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Item is a file or a folder, and its place in the parcel.
type Item struct {
	From string // on this machine
	To   string // a path with slashes, below the folder where the parcel is opened
}

// Write packs regular files and folders, with their modes. A link or anything else is refused: it could lead elsewhere.
func Write(w io.Writer, items ...Item) error {
	out := tar.NewWriter(w)
	for _, item := range items {
		err := filepath.WalkDir(item.From, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			below, err := filepath.Rel(item.From, name)
			if err != nil {
				return err
			}
			return add(out, name, path.Join(item.To, filepath.ToSlash(below)), entry)
		})
		if err != nil {
			return err
		}
	}
	return out.Close()
}

func add(out *tar.Writer, name, to string, entry fs.DirEntry) error {
	info, err := entry.Info()
	if err != nil {
		return err
	}
	header := &tar.Header{Name: to, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()}
	switch {
	case info.IsDir():
		header.Typeflag = tar.TypeDir
		return out.WriteHeader(header)
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s is a link or no regular file", name)
	}
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	header.Typeflag, header.Size = tar.TypeReg, info.Size()
	if err := out.WriteHeader(header); err != nil {
		return err
	}
	_, err = io.CopyN(out, file, info.Size())
	return err
}

// Open unpacks a parcel into a folder. Nothing gets outside of it. A file that is there already is replaced.
func Open(r io.Reader, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	in := tar.NewReader(r)
	for {
		header, err := in.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name, mode := strings.TrimSuffix(header.Name, "/"), fs.FileMode(header.Mode)&fs.ModePerm //nolint:gosec // only its last bits
		switch header.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, mode|0o700); err != nil {
				return err
			}
			if name != "." {
				err = root.Chmod(name, mode|0o700)
			}
		case tar.TypeReg:
			err = unpack(root, name, mode, in)
		default:
			err = fmt.Errorf("%s is a link or no regular file", header.Name)
		}
		if err != nil {
			return err
		}
	}
}

func unpack(root *os.Root, name string, mode fs.FileMode, in io.Reader) error {
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, in) //nolint:gosec // who made the parcel is the harness itself
	return errors.Join(err, file.Close())
}

package e2e

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// bundleFile is what a run uploads for a policy repo.
const bundleFile = "bundle.tar.gz"

// packError is a folder that cannot be packed. The repo has to change.
type packError struct{ why string }

func (e *packError) Error() string { return e.why }

// dataFiles are the names that opa and the agent read data from.
var dataFiles = []string{"data.json", "data.yaml", "data.yml"}

// pack copies the policies and the data files of a folder, and writes them to an archive under policies/, the one folder that
// an agent opens in it. Many repos have no data files, and none is made for them. data are those that there are,
// and left are files that could pass for one and that nobody reads.
func pack(dir, to, archive string) (data, left []string, err error) {
	names, policies := []string{}, 0
	err = filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		isPolicy := strings.HasSuffix(rel, ".rego")
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			if info, err := os.Stat(name); isPolicy || slices.Contains(dataFiles, d.Name()) || err == nil && info.IsDir() {
				return &packError{"policies/" + filepath.ToSlash(rel) + " is a link, and opa leaves links out without a word"}
			}
		case !d.Type().IsRegular():
		case isPolicy || slices.Contains(dataFiles, d.Name()):
			names = append(names, filepath.ToSlash(rel))
			if !isPolicy {
				data = append(data, "policies/"+filepath.ToSlash(rel))
			} else if !strings.HasSuffix(rel, "_test.rego") {
				policies++
			}
		case slices.Contains([]string{".json", ".yaml", ".yml"}, path.Ext(rel)) && !strings.HasPrefix(d.Name(), "."):
			left = append(left, "policies/"+filepath.ToSlash(rel))
		}
		return nil
	})
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil, &packError{"the repo has no folder policies/"}
	case err != nil:
		return nil, nil, err
	case policies == 0:
		return nil, nil, &packError{"policies/ has no policy, and an agent has nothing to evaluate in such an image"}
	}
	slices.Sort(names)
	for _, name := range names {
		target := filepath.Join(to, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, nil, err
		}
		if err := copyFile(filepath.Join(dir, filepath.FromSlash(name)), target); err != nil {
			return nil, nil, err
		}
	}
	f, err := os.Create(archive)
	if err != nil {
		return nil, nil, err
	}
	z := gzip.NewWriter(f)
	w := tar.NewWriter(z)
	for _, name := range names {
		if err = add(w, path.Join("policies", name), filepath.Join(to, filepath.FromSlash(name))); err != nil {
			break
		}
	}
	return data, left, errors.Join(err, w.Close(), z.Close(), f.Close())
}

func add(w *tar.Writer, name, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: info.Size(), Mode: 0o644}); err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

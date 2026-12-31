package policy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// releaseFolder is the only place of a release where an agent looks for policies.
const releaseFolder = "policies"

// ErrNoFolder is about a bundle that no agent can load once it is released.
var ErrNoFolder = errors.New("it has no folder policies/")

// Unpack does with a bundle.tar.gz what an agent does with the image of a release, which has the same files: it gives the
// folder policies/ of it, in the new folder to. An agent loads nothing that is beside that folder. outside says that there is
// data beside it, which opa build puts at the top.
func Unpack(bundle []byte, to string) (folder string, outside bool, err error) {
	broken := func(err error) (string, bool, error) { return "", false, fmt.Errorf("it is no bundle: %w", err) }
	var in io.Reader = bytes.NewReader(bundle)
	if bytes.HasPrefix(bundle, []byte{0x1f, 0x8b}) {
		if in, err = gzip.NewReader(in); err != nil {
			return broken(err)
		}
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		return "", false, err
	}
	root, err := os.OpenRoot(to)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = root.Close() }()
	r := tar.NewReader(io.LimitReader(in, maxArtifact))
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return broken(err)
		}
		name := path.Clean("/" + h.Name)[1:]
		inside := strings.HasPrefix(name, releaseFolder+"/")
		if h.Typeflag == tar.TypeDir || !inside && name != "data.json" {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return "", false, fmt.Errorf("%s is no regular file", name)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return broken(err)
		}
		if !inside {
			var values any
			outside = json.Unmarshal(data, &values) == nil && hasValue(values)
			continue
		}
		folder = filepath.Join(to, releaseFolder)
		if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
			return "", false, err
		}
		if err := root.WriteFile(name, data, 0o600); err != nil {
			return "", false, err
		}
	}
	if folder == "" {
		return "", false, ErrNoFolder
	}
	return folder, outside, nil
}

// hasValue says whether there is anything in some data but empty objects. opa build writes {} for policies without data.
func hasValue(data any) bool {
	object, isObject := data.(map[string]any)
	if !isObject {
		return data != nil
	}
	for _, one := range object {
		if hasValue(one) {
			return true
		}
	}
	return false
}

// Witness is a package that is put beside the policies of a scenario in which one may skip. The agent sends nothing for a policy that
// skips, and tells of it without the subject. This one never skips, so its evidence has the input and the labels of the subject.
const Witness = Namespace + ".harness_witness"

const witness = `# Put here by the harness: it never skips, so that a policy that does can be told from one that was not asked.
package ` + Witness + `

import rego.v1

title := "Witness of the harness"

description := "It passes for every subject, and says nothing of it."

violation contains {"id": "never"} if false
`

// WithWitness copies a folder of policies below another folder, and puts the witness beside them. The copy keeps the whole path of
// the folder at its end, since a plugin can choose what it evaluates by a part of the path.
func WithWitness(folder, below string) (string, error) {
	to := filepath.Join(below, strings.TrimPrefix(folder, filepath.VolumeName(folder)))
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return "", err
	}
	if err := os.CopyFS(to, os.DirFS(folder)); err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(to, "harness_witness.rego"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(witness)
	return to, errors.Join(err, f.Close())
}

// Archive gives a policy bundle as the agent uploads it: a file as it is, and a folder as a tar. The agent archives regular
// files only, and sends evidence without its inputs when there is something else.
func Archive(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return os.ReadFile(path)
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	err = filepath.WalkDir(path, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is no regular file, and an agent cannot upload a bundle that has one", name)
		}
		inside, err := filepath.Rel(path, name)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: filepath.ToSlash(inside), Mode: 0o644, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	})
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

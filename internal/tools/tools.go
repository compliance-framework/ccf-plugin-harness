// Package tools reads e2e/stack/tools.yaml, the pinned tools of the harness image, and downloads them. A file
// whose checksum is another one is not used.
package tools

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// File is one download: the tool itself, or an archive with the tool as its member.
type File struct {
	URL    string `yaml:"url"`
	SHA256 string `yaml:"sha256"`
	Member string `yaml:"member"`
}

// Licence is the text that goes with a tool: a member of the tool's own archive, or a download.
type Licence struct {
	SPDX   string `yaml:"spdx"`
	URL    string `yaml:"url"`
	SHA256 string `yaml:"sha256"`
	Member string `yaml:"member"`
}

// Tool is one pinned tool, with a file for each architecture.
type Tool struct {
	Name    string          `yaml:"name"`
	Version string          `yaml:"version"`
	Module  string          `yaml:"module"` // what `go install` builds where the files do not run
	Licence *Licence        `yaml:"licence"`
	Files   map[string]File `yaml:"files"`
}

type list struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Tools      []Tool `yaml:"tools"`
}

// Architectures are those that the image is built for.
var Architectures = []string{"amd64", "arm64"}

// maxSize is far above the largest tool. It ends a download that never does.
const maxSize = 500 << 20

var (
	nameRule    = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	versionRule = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
	hashRule    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Parse reads the list and refuses a key it does not know, a tool without a file for an architecture,
// and a download without a checksum.
func Parse(data []byte) ([]Tool, error) {
	var l list
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&l); err != nil {
		return nil, err
	}
	if l.APIVersion != "harness.ccf.dev/v1alpha1" || l.Kind != "Tools" {
		return nil, errors.New("want apiVersion harness.ccf.dev/v1alpha1 and kind Tools")
	}
	if len(l.Tools) == 0 {
		return nil, errors.New("tools is empty")
	}
	seen := map[string]bool{}
	for _, t := range l.Tools {
		if !nameRule.MatchString(t.Name) || seen[t.Name] {
			return nil, fmt.Errorf("the name %q is no name, or there twice", t.Name)
		}
		seen[t.Name] = true
		if err := t.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	return l.Tools, nil
}

func (t Tool) check() error {
	if !versionRule.MatchString(t.Version) {
		return fmt.Errorf("the version %q is not X.Y.Z", t.Version)
	}
	if len(t.Files) != len(Architectures) {
		return fmt.Errorf("want a file for each of %v and for nothing else", Architectures)
	}
	for _, arch := range Architectures {
		f, ok := t.Files[arch]
		if !ok {
			return fmt.Errorf("no file for %s", arch)
		}
		if err := checkDownload(f.URL, f.SHA256); err != nil {
			return fmt.Errorf("%s: %w", arch, err)
		}
	}
	switch l := t.Licence; {
	case l == nil:
	case l.SPDX == "":
		return errors.New("the licence has no spdx")
	case (l.Member == "") == (l.URL == ""):
		return errors.New("the licence needs either member or url")
	case l.URL != "":
		return checkDownload(l.URL, l.SHA256)
	case l.SHA256 != "":
		return errors.New("a licence of the archive has no checksum of its own")
	}
	return nil
}

func checkDownload(address, hash string) error {
	if u, err := url.Parse(address); err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("a url has to start with https://")
	}
	if !hashRule.MatchString(hash) {
		return errors.New("sha256 has to be 64 hex digits")
	}
	return nil
}

// Fetch downloads a tool for one architecture to dir/tools/NAME, and its licence to dir/licences/NAME.
func Fetch(ctx context.Context, client *http.Client, t Tool, arch, dir string) error {
	f, ok := t.Files[arch]
	if !ok {
		return fmt.Errorf("%s: no file for %s", t.Name, arch)
	}
	download, err := get(ctx, client, f.URL, f.SHA256)
	if err != nil {
		return fmt.Errorf("%s: %w", t.Name, err)
	}
	program := download
	if f.Member != "" {
		if program, err = member(download, f.Member); err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	if err := write(filepath.Join(dir, "tools", t.Name), program, 0o755); err != nil {
		return err
	}
	if t.Licence == nil {
		return nil
	}
	var text []byte
	if t.Licence.Member != "" {
		text, err = member(download, t.Licence.Member)
	} else {
		text, err = get(ctx, client, t.Licence.URL, t.Licence.SHA256)
	}
	if err != nil {
		return fmt.Errorf("%s: the licence: %w", t.Name, err)
	}
	return write(filepath.Join(dir, "licences", t.Name), text, 0o644)
}

func write(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the image is public
		return err
	}
	return os.WriteFile(path, data, mode)
}

func get(ctx context.Context, client *http.Client, address, hash string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", address, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", address, err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != hash {
		return nil, fmt.Errorf("%s has the checksum %x and not the pinned %s", address, sum, hash)
	}
	return data, nil
}

// member takes one file out of a .tar.gz.
func member(archive []byte, name string) ([]byte, error) {
	unzipped, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	for r := tar.NewReader(unzipped); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("the archive has no file %s", name)
		}
		if err != nil {
			return nil, err
		}
		if h.Name == name && h.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(r, maxSize))
		}
	}
}

package specs

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// The most that a .proto file can bring with it.
const (
	maxProtoFiles = 200
	maxProtoBytes = 20 << 20
)

// isProto tells whether an address, or a path of a repo, is that of a .proto file. Such a file is never alone: what it
// imports belongs to the specification.
func isProto(address string) bool {
	if contract.IsFile(address) {
		return strings.HasSuffix(address, ".proto")
	}
	u, err := url.Parse(address)
	return err == nil && strings.HasSuffix(u.Path, ".proto")
}

// bundle gets a .proto file and all that it imports, from the same commit of the same repo, as one text.
func (d *Downloader) bundle(ctx context.Context, address string) ([]byte, error) {
	data, err := d.twice(ctx, address)
	if err != nil {
		return nil, err
	}
	root, err := protospec.Head(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", contract.ShowAddress(address), err)
	}
	at, name, err := importRoot(address, root.Package)
	if err != nil {
		return nil, err
	}
	files, size := []protospec.File{{Path: name, Text: string(data)}}, len(data)
	tooLarge := fmt.Errorf("%s: has more than %d MiB with what it imports", contract.ShowAddress(address), maxProtoBytes>>20)
	if size > maxProtoBytes {
		return nil, tooLarge
	}
	type wanted struct{ path, by string }
	var queue []wanted
	seen := map[string]bool{name: true}
	want := func(h protospec.Header, by string) {
		for _, p := range h.Imports {
			if !seen[p] && !protospec.InLibrary(p) {
				seen[p], queue = true, append(queue, wanted{p, by})
			}
		}
	}
	for want(root, name); len(queue) > 0; queue = queue[1:] {
		next := queue[0]
		if !protospec.IsPath(next.path) {
			return nil, fmt.Errorf("%s: imports a file by a path that is not below the root of the imports", next.by)
		}
		if len(files) == maxProtoFiles {
			return nil, fmt.Errorf("%s: brings more than %d files with it", contract.ShowAddress(address), maxProtoFiles)
		}
		text, err := d.twice(ctx, at(next.path))
		if err != nil {
			return nil, fmt.Errorf("%s imports %s, which has to be in the same repo at the same commit: %w", next.by, next.path, err)
		}
		if size += len(text); size > maxProtoBytes {
			return nil, tooLarge
		}
		h, err := protospec.Head(string(text))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", next.path, err)
		}
		files = append(files, protospec.File{Path: next.path, Text: string(text)})
		want(h, next.path)
	}
	return protospec.Join(files)
}

// importRoot takes the folders of a file's package from its address. What stands before them is where imports begin. It
// gives the address of an import, and the path by which others import the file itself.
func importRoot(address, pkg string) (at func(string) string, name string, err error) {
	u, file := &url.URL{Path: address}, contract.IsFile(address)
	if !file {
		if u, err = url.Parse(address); err != nil {
			return nil, "", err
		}
	}
	where := address
	if !file {
		where = u.EscapedPath()
	}
	folder := strings.ReplaceAll(pkg, ".", "/") + "/"
	before, fits := strings.CutSuffix(path.Dir(where)+"/", folder)
	if pkg == "" || !fits || before != "" && !strings.HasSuffix(before, "/") {
		return nil, "", fmt.Errorf("%s: is not in the folder of its package, %s, so nobody can tell where its imports begin. Put a copy that is, with what it imports, into the repo of the plan, and name that file in the plan", contract.ShowAddress(address), folder)
	}
	return func(p string) string {
		if file {
			return before + p
		}
		next := *u
		next.RawPath = before + (&url.URL{Path: p}).EscapedPath()
		next.Path, _ = url.PathUnescape(next.RawPath) // it was escaped a line ago
		return next.String()
	}, folder + path.Base(u.Path), nil
}

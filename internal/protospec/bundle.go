// Package protospec reads a specification of .proto files. All that belong to one are kept in one text, the bundle: the
// root file first, and then what it imports.
package protospec

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// mark starts the line before each file of a bundle. The path by which others import the file follows.
const mark = "// ==== harness: file "

// library is where the files are that come with every compiler. They are in no bundle.
const library = "google/protobuf/"

// File is a .proto file with the path by which others import it.
type File struct{ Path, Text string }

// IsBundle tells whether a text is a bundle, and no file of another format.
func IsBundle(data []byte) bool { return bytes.HasPrefix(data, []byte(mark)) }

// Join makes a bundle. The first file is the root and stays the first one; the others are sorted.
func Join(files []File) ([]byte, error) {
	if len(files) == 0 {
		return nil, errors.New("there is no root file")
	}
	files = slices.Clone(files)
	slices.SortFunc(files[1:], func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	var out strings.Builder
	for _, f := range files {
		if strings.HasPrefix(f.Text, mark) || strings.Contains(f.Text, "\n"+mark) {
			return nil, fmt.Errorf("%s: has a line that starts with %q, which the harness puts between files", f.Path, mark)
		}
		out.WriteString(mark + f.Path + "\n" + f.Text)
		if !strings.HasSuffix(f.Text, "\n") {
			out.WriteString("\n")
		}
	}
	if _, err := Split([]byte(out.String())); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

// Split takes a bundle apart, the root first.
func Split(data []byte) ([]File, error) {
	if !IsBundle(data) {
		return nil, fmt.Errorf("does not start with %q", mark)
	}
	var out []File
	seen := map[string]bool{}
	for part := range strings.SplitSeq(string(data)[len(mark):], "\n"+mark) {
		path, text, _ := strings.Cut(part, "\n")
		switch {
		case !IsPath(path):
			return nil, errors.New("has a file whose path cannot be read")
		case InLibrary(path):
			return nil, fmt.Errorf("%s: comes with the harness, and is in no bundle", path)
		case seen[path]:
			return nil, fmt.Errorf("%s: is there twice", path)
		}
		seen[path] = true
		out = append(out, File{path, strings.TrimSuffix(text, "\n") + "\n"})
	}
	return out, nil
}

// IsPath tells whether a path is one that a file can be imported by: with / and below the root of the imports.
func IsPath(path string) bool {
	if !strings.HasSuffix(path, ".proto") || strings.ContainsAny(path, "\\\" \t\r") {
		return false
	}
	return !slices.ContainsFunc(strings.Split(path, "/"), func(part string) bool { return part == "" || part == "." || part == ".." })
}

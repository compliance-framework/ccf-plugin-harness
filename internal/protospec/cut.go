package protospec

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/bufbuild/protocompile/ast"
	"github.com/bufbuild/protocompile/parser"
	"github.com/bufbuild/protocompile/reporter"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Notice is the first line of every file of a subset, because a licence such as Apache-2.0 wants a change to be told.
const Notice = "// Cut by ccf-plugin-harness: what the scope does not need is left out."

const definition = "google.api.resource_definition"

// cutter knows what stays of a specification: the declarations at the top level of a file, by name.
type cutter struct {
	*Spec
	keep map[protoreflect.FullName]bool
	used map[string]bool // the files of which something stays
}

// Cut takes out of the files of a specification, the root first, what the methods need: the vendor's own text, without the
// declarations that none of them reaches and without the comments of those. The options in use stay, with their
// declarations. The other files are sorted, and one of which nothing stays is gone.
func (s *Spec) Cut(files []File, methods []string) ([]File, error) {
	c := &cutter{s, map[protoreflect.FullName]bool{}, map[string]bool{}}
	scoped := map[string]bool{}
	for _, id := range methods {
		m := s.Method(id)
		if m == nil {
			return nil, fmt.Errorf("%s is not in %s", id, s.Root.Path())
		}
		scoped[id] = true
		c.keep[m.Parent().FullName()], c.used[s.Root.Path()] = true, true
		c.options(m.Parent())
		c.options(m)
		c.reach(m.Input())
		c.reach(m.Output())
	}
	c.settle()
	var out []File
	for i, f := range files {
		if !c.used[f.Path] {
			if i == 0 {
				return nil, errors.New("no method of the root file is asked for")
			}
			continue
		}
		text, err := c.file(f, scoped)
		if err != nil {
			return nil, err
		}
		out = append(out, File{f.Path, Notice + "\n" + text})
	}
	slices.SortFunc(out[1:], func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// reach keeps the declaration at the top level that something is in, with all that it needs itself.
func (c *cutter) reach(d protoreflect.Descriptor) {
	for {
		if _, isFile := d.Parent().(protoreflect.FileDescriptor); isFile {
			break
		}
		d = d.Parent()
	}
	if c.keep[d.FullName()] {
		return
	}
	c.keep[d.FullName()], c.used[d.ParentFile().Path()] = true, true
	switch d := d.(type) {
	case protoreflect.MessageDescriptor:
		c.message(d)
	case protoreflect.EnumDescriptor:
		c.enum(d)
	case protoreflect.ExtensionDescriptor:
		c.field(d)
		c.reach(d.ContainingMessage())
	}
}

func (c *cutter) message(d protoreflect.MessageDescriptor) {
	c.options(d)
	for i := range d.Fields().Len() {
		c.field(d.Fields().Get(i))
	}
	for i := range d.Oneofs().Len() {
		c.options(d.Oneofs().Get(i))
	}
	for i := range d.Messages().Len() {
		c.message(d.Messages().Get(i))
	}
	for i := range d.Enums().Len() {
		c.enum(d.Enums().Get(i))
	}
	for i := range d.Extensions().Len() {
		c.field(d.Extensions().Get(i))
		c.reach(d.Extensions().Get(i).ContainingMessage())
	}
}

func (c *cutter) enum(d protoreflect.EnumDescriptor) {
	c.options(d)
	for i := range d.Values().Len() {
		c.options(d.Values().Get(i))
	}
}

func (c *cutter) field(f protoreflect.FieldDescriptor) {
	c.options(f)
	if f.Message() != nil {
		c.reach(f.Message())
	}
	if f.Enum() != nil {
		c.reach(f.Enum())
	}
}

// options keeps the declarations of the options that something has.
func (c *cutter) options(d protoreflect.Descriptor) {
	d.Options().ProtoReflect().Range(func(f protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		if f.IsExtension() {
			c.reachOption(f.FullName())
		}
		return true
	})
}

func (c *cutter) reachOption(name protoreflect.FullName) {
	if d, err := c.Files.FindDescriptorByName(name); err == nil {
		c.reach(d)
	}
}

// settle adds what no method leads to, until nothing more comes: the messages and the files that define a resource which a
// reference names, the declaration of the option by which a file does so, and the files through which another is imported.
func (c *cutter) settle() {
	wanted := c.references() // before the resources bring fields that refer to others, which nobody judges
	c.Files.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		c.resources(f.Messages(), wanted)
		return true
	})
	for before := -1; before != len(c.keep)+len(c.used); {
		before = len(c.keep) + len(c.used)
		c.Files.RangeFiles(func(f protoreflect.FileDescriptor) bool {
			if defined, ok := Option(f, definition); ok {
				for i := range defined.List().Len() {
					c.used[f.Path()] = c.used[f.Path()] || wanted[typeOf(defined.List().Get(i))]
				}
				if c.used[f.Path()] {
					c.reachOption(definition)
				}
			}
			return true
		})
		// A file that stays has to be reached from the root by imports.
		var visit func(f protoreflect.FileDescriptor, seen map[string]bool) bool
		visit = func(f protoreflect.FileDescriptor, seen map[string]bool) bool {
			if used, there := seen[f.Path()]; there {
				return used
			}
			seen[f.Path()] = false
			for i := range f.Imports().Len() {
				if visit(f.Imports().Get(i).FileDescriptor, seen) && f.Imports().Get(i).IsPublic {
					c.used[f.Path()] = true
				}
			}
			seen[f.Path()] = c.used[f.Path()]
			return seen[f.Path()]
		}
		visit(c.Root, map[string]bool{})
	}
	for path := range c.used {
		if InLibrary(path) {
			delete(c.used, path)
		}
	}
}

// resources keeps the messages that define one of these types, so that their patterns can be checked.
func (c *cutter) resources(all protoreflect.MessageDescriptors, wanted map[string]bool) {
	for i := range all.Len() {
		if v, ok := Option(all.Get(i), "google.api.resource"); ok && wanted[typeOf(v)] {
			c.reach(all.Get(i))
		}
		c.resources(all.Get(i).Messages(), wanted)
	}
}

// typeOf is the type that the definition of a resource has.
func typeOf(definition protoreflect.Value) string {
	m := definition.Message()
	return m.Get(m.Descriptor().Fields().ByName("type")).String()
}

// references are the types of resources that the fields which stay refer to.
func (c *cutter) references() map[string]bool {
	out := map[string]bool{}
	var visit func(d protoreflect.MessageDescriptor)
	visit = func(d protoreflect.MessageDescriptor) {
		for i := range d.Fields().Len() {
			if v, ok := Option(d.Fields().Get(i), "google.api.resource_reference"); ok {
				v.Message().Range(func(_ protoreflect.FieldDescriptor, v protoreflect.Value) bool {
					out[v.String()] = true
					return true
				})
			}
		}
		for i := range d.Messages().Len() {
			visit(d.Messages().Get(i))
		}
	}
	for name := range maps.Keys(c.keep) {
		if d, err := c.Files.FindDescriptorByName(name); err == nil {
			if m, ok := d.(protoreflect.MessageDescriptor); ok {
				visit(m)
			}
		}
	}
	return out
}

type span struct{ from, to int }

var (
	comment       = regexp.MustCompile(`//[^\n]*|(?s:/\*.*?\*/)`)
	licenceHeader = regexp.MustCompile(`(?i)\bcopyright\b|\blicen[sc]ed under\b|SPDX-License-Identifier|\bpermission is hereby granted\b|\ball rights reserved\b`)
)

// NamesALicence tells whether a comment of a file has the words of a copyright or of a licence.
func NamesALicence(text string) bool {
	return slices.ContainsFunc(comment.FindAllString(text, -1), licenceHeader.MatchString)
}

// licence finds the header of a licence among the comments before something, which can be before any declaration. It goes
// from the first paragraph with its words to the last one.
func licence(all ast.Comments) (from, to int, ok bool) {
	inside := false // the paragraph has its words
	for i, start := 0, 0; i < all.Len(); i++ {
		one := all.Index(i)
		if i == 0 || one.Start().Line > all.Index(i-1).End().Line+1 {
			start, inside = one.Start().Offset, false
		}
		inside = inside || licenceHeader.MatchString(one.RawText())
		if !inside {
			continue
		}
		if !ok {
			from, ok = start, true
		}
		to = one.Start().Offset + len(one.RawText())
	}
	return from, to, ok
}

// file cuts one file.
func (c *cutter) file(file File, scoped map[string]bool) (string, error) {
	text := strings.TrimPrefix(strings.TrimPrefix(file.Text, Notice+"\n"), "\ufeff") // a subset can be cut again; the parser counts no byte order mark
	f, err := parser.Parse(file.Path, strings.NewReader(text), reporter.NewHandler(nil))
	if err != nil {
		return "", err
	}
	var drop []span
	cut := func(n ast.Node) {
		info := f.NodeInfo(n)
		from, to := info.Start().Offset, info.End().Offset+1 // End is that of the last character
		if start, end, ok := licence(info.LeadingComments()); ok {
			drop = append(drop, span{info.LeadingComments().Index(0).Start().Offset, start})
			from = end
			if line, _, _ := strings.Cut(text[end:], "\n"); strings.TrimSpace(line) == "" {
				from = min(end+len(line)+1, len(text))
			}
		} else if comments := info.LeadingComments(); comments.Len() > 0 {
			from = comments.Index(0).Start().Offset
		}
		line, _, _ := strings.Cut(text[to:], "\n")
		if rest := strings.TrimSpace(line); rest == "" || strings.HasPrefix(rest, "//") { // or else something stands beside it
			to = min(to+len(line)+1, len(text))
			from = len(strings.TrimRight(text[:from], " \t"))
		}
		drop = append(drop, span{from, to})
	}
	in := ""
	for _, d := range f.Decls {
		if p, ok := d.(*ast.PackageNode); ok {
			in = string(p.Name.AsIdentifier()) + "."
		}
	}
	keeps := func(name string) bool { return c.keep[protoreflect.FullName(in+name)] }
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.ImportNode:
			if path := d.Name.AsString(); !c.used[path] && !InLibrary(path) {
				cut(d)
			}
		case *ast.OptionNode: // most have names for generated code
			if name := f.NodeInfo(d.Name).RawText(); !strings.Contains(name, "resource_definition") && !strings.HasPrefix(name, "features.") {
				cut(d)
			}
		case *ast.MessageNode:
			if !keeps(d.Name.Val) {
				cut(d)
			}
		case *ast.EnumNode:
			if !keeps(d.Name.Val) {
				cut(d)
			}
		case *ast.ExtendNode:
			var gone []ast.Node
			stays := false
			for _, e := range d.Decls {
				if x, ok := e.(*ast.FieldNode); ok && !keeps(x.Name.Val) {
					gone = append(gone, x)
				} else if ok {
					stays = true
				}
			}
			if !stays {
				gone = []ast.Node{d}
			}
			for _, n := range gone {
				cut(n)
			}
		case *ast.ServiceNode:
			if !keeps(d.Name.Val) {
				cut(d)
				continue
			}
			for _, e := range d.Decls {
				if r, ok := e.(*ast.RPCNode); ok && !scoped[in+d.Name.Val+"/"+r.Name.Val] {
					cut(r)
				}
			}
		}
	}
	return without(text, drop), nil
}

// without leaves the spans out, and what they leave behind: spaces at the end of a line, and empty lines beside others or
// at the end of a block.
func without(text string, drop []span) string {
	slices.SortFunc(drop, func(a, b span) int { return a.from - b.from })
	var left strings.Builder
	at := 0
	for _, s := range drop {
		left.WriteString(text[at:max(at, s.from)])
		at = max(at, s.to)
	}
	left.WriteString(text[at:])
	var out strings.Builder
	empty := false
	for line := range strings.SplitSeq(strings.TrimSpace(left.String()), "\n") {
		if line = strings.TrimRight(line, " \t\r"); line == "" {
			empty = true
			continue
		}
		if empty && !strings.HasPrefix(strings.TrimSpace(line), "}") {
			out.WriteString("\n")
		}
		out.WriteString(line + "\n")
		empty = false
	}
	return out.String()
}

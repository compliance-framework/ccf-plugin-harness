package protospec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/ast"
	"github.com/bufbuild/protocompile/parser"
	"github.com/bufbuild/protocompile/reporter"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Spec is a specification that was read. Nothing changes it, so it can be used from everywhere at the same time.
type Spec struct {
	Root  protoreflect.FileDescriptor
	Files *protoregistry.Files // all, those of the library too
	Types *dynamicpb.Types     // for what google.protobuf.Any has in it
}

// Open reads a bundle.
func Open(data []byte) (*Spec, error) {
	files, err := Split(data)
	if err != nil {
		return nil, err
	}
	return Compile(files)
}

// Compile reads files, the root first. What they import has to be among them or in the library: nothing else is opened.
func Compile(files []File) (*Spec, error) {
	if len(files) == 0 {
		return nil, errors.New("there is no root file")
	}
	compiler := protocompile.Compiler{
		SourceInfoMode: protocompile.SourceInfoStandard,
		MaxParallelism: 1,
		Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{Accessor: func(path string) (io.ReadCloser, error) {
			i := slices.IndexFunc(files, func(f File) bool { return f.Path == path })
			if i < 0 {
				return nil, fmt.Errorf("%s is imported and is not there", path)
			}
			return io.NopCloser(strings.NewReader(files[i].Text)), nil
		}}),
	}
	compiled, err := compiler.Compile(context.Background(), files[0].Path)
	if err != nil {
		return nil, err
	}
	s := &Spec{Root: compiled[0], Files: &protoregistry.Files{}}
	if err := s.add(s.Root); err != nil {
		return nil, err
	}
	s.Types = dynamicpb.NewTypes(s.Files)
	return s, nil
}

// Header is what a file says of itself before anything else is known of it.
type Header struct {
	Package string
	Imports []string
}

// Head reads the package and the imports of a file.
func Head(text string) (Header, error) {
	f, err := parser.Parse("file", strings.NewReader(text), reporter.NewHandler(nil))
	if err != nil {
		return Header{}, fmt.Errorf("is no .proto file that can be read: %w", err)
	}
	var out Header
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.PackageNode:
			out.Package = string(d.Name.AsIdentifier())
		case *ast.ImportNode:
			out.Imports = append(out.Imports, d.Name.AsString())
		}
	}
	return out, nil
}

// InLibrary tells whether a file comes with every compiler, so that no specification brings it.
func InLibrary(path string) bool { return strings.HasPrefix(path, library) }

func (s *Spec) add(f protoreflect.FileDescriptor) error {
	if _, err := s.Files.FindFileByPath(f.Path()); err == nil {
		return nil
	}
	for i := range f.Imports().Len() {
		if err := s.add(f.Imports().Get(i).FileDescriptor); err != nil {
			return err
		}
	}
	return s.Files.RegisterFile(f)
}

// Operations lists the methods of the services in the root file as an index has them, sorted by id.
func (s *Spec) Operations() []contract.IndexOperation {
	out := []contract.IndexOperation{}
	for i := range s.Root.Services().Len() {
		service := s.Root.Services().Get(i)
		for j := range service.Methods().Len() {
			m := service.Methods().Get(j)
			id := string(service.FullName()) + "/" + string(m.Name())
			out = append(out, contract.IndexOperation{ID: id, Method: "POST", Path: "/" + id, Stream: streamOf(m), REST: restOf(m)})
		}
	}
	slices.SortFunc(out, func(a, b contract.IndexOperation) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Method finds a method of the root file by its operation's id; nil when there is none.
func (s *Spec) Method(id string) protoreflect.MethodDescriptor {
	service, name, _ := strings.Cut(id, "/")
	d, err := s.Files.FindDescriptorByName(protoreflect.FullName(service))
	if found, ok := d.(protoreflect.ServiceDescriptor); err == nil && ok && found.ParentFile().Path() == s.Root.Path() {
		return found.Methods().ByName(protoreflect.Name(name))
	}
	return nil
}

func streamOf(m protoreflect.MethodDescriptor) string {
	switch {
	case m.IsStreamingClient() && m.IsStreamingServer():
		return contract.StreamBidi
	case m.IsStreamingClient():
		return contract.StreamClient
	case m.IsStreamingServer():
		return contract.StreamServer
	}
	return ""
}

// Option gives the value of an option by its full name, such as google.api.http. No Go code of the vendor is needed for
// it: its .proto file is one of those that were read.
func Option(d protoreflect.Descriptor, name protoreflect.FullName) (v protoreflect.Value, ok bool) {
	d.Options().ProtoReflect().Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if ok = field.FullName() == name; ok {
			v = value
		}
		return !ok
	})
	return v, ok
}

// restOf reads google.api.http, the first form before the additional ones. One with a method of its own, under custom, is
// left out: nobody can call it by the name of a method that HTTP has.
func restOf(m protoreflect.MethodDescriptor) []contract.RESTForm {
	v, ok := Option(m, "google.api.http")
	if !ok {
		return nil
	}
	var out []contract.RESTForm
	read := func(rule protoreflect.Message) {
		form := contract.RESTForm{}
		rule.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
			switch name := string(field.Name()); name {
			case "get", "put", "post", "delete", "patch":
				form.Method, form.Path = strings.ToUpper(name), value.String()
			case "body":
				form.Body = value.String()
			}
			return true
		})
		if form.Method != "" {
			out = append(out, form)
		}
	}
	read(v.Message())
	if more := v.Message().Descriptor().Fields().ByName("additional_bindings"); more != nil {
		list := v.Message().Get(more).List()
		for i := range list.Len() {
			read(list.Get(i).Message())
		}
	}
	return out
}

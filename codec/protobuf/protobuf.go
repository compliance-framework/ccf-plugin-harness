// Package protobuf judges the exchanges of a specification of .proto files, over gRPC and over the REST calls that
// google.api.http gives its methods.
package protobuf

import (
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/httprule"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// Codec implements codec.Codec for one specification.
type Codec struct {
	index      *contract.Index
	services   map[string]bool // of the full specification
	operations map[string]*operation
	held       *[]string  // where legible puts what the fields of type bytes hold; see holding
	calls      []restCall // of the full specification, the most specific first
	files      *protoregistry.Files
	types      types
	resources  resources
	signIn     contract.SignIn
	faults     map[string]bool
}

// operation is one of the scope.
type operation struct {
	contract.ScopeOperation
	method protoreflect.MethodDescriptor
	paging codec.Paging
}

// restCall is a REST form of a method.
type restCall struct {
	op string
	contract.RESTForm
	template *httprule.Template
}

var (
	_ codec.Codec     = (*Codec)(nil)
	_ codec.Owner     = (*Codec)(nil)
	_ codec.Viewer    = (*Codec)(nil)
	_ codec.Sealer    = (*Codec)(nil)
	_ codec.Teller    = (*Codec)(nil)
	_ codec.Namer     = (*Codec)(nil)
	_ codec.Defaulter = (*Codec)(nil)
	_ codec.Doubter   = (*Codec)(nil)
)

// New makes the codec of a specification.
func New(folder *contract.Folder, id string) (*Codec, error) {
	spec := folder.Specs[id]
	if spec == nil || spec.Format != contract.FormatProtobuf {
		return nil, fmt.Errorf("%s is no protobuf specification of the folder", id)
	}
	read, err := protospec.Open(spec.SubsetData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", spec.Subset.Path, err)
	}
	c := &Codec{index: spec.Index, services: map[string]bool{}, operations: map[string]*operation{}, files: read.Files, types: types{read.Types},
		resources: resourcesOf(read), signIn: folder.SignIn, faults: map[string]bool{}}
	for _, fault := range folder.Scope.Faults {
		c.faults[fault] = true
	}
	for _, entry := range spec.Index.Operations {
		service, _, _ := strings.Cut(entry.ID, "/")
		c.services[service] = true
		for _, form := range entry.REST {
			template, err := httprule.Parse(form.Path)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %s %w", spec.LockedSpec.Index.Path, entry.ID, form.Path, err)
			}
			c.calls = append(c.calls, restCall{entry.ID, form, template})
		}
	}
	slices.SortStableFunc(c.calls, func(a, b restCall) int { return a.template.Compare(b.template) })
	declared := read.Operations()
	for _, s := range folder.Scope.Operations {
		if s.Spec != id {
			continue
		}
		op := &operation{ScopeOperation: s, method: read.Method(s.ID)}
		if op.method == nil {
			return nil, fmt.Errorf("%s: does not have %s, which is in the scope: run harness spec pin", spec.Subset.Path, s.ID)
		}
		entry, _ := spec.Index.Operation(s.ID)
		if i := slices.IndexFunc(declared, func(d contract.IndexOperation) bool { return d.ID == s.ID }); declared[i].Stream != entry.Stream || !slices.Equal(declared[i].REST, entry.REST) {
			return nil, fmt.Errorf("%s: has %s otherwise than %s: run harness spec pin", spec.Subset.Path, s.ID, spec.LockedSpec.Index.Path)
		}
		if op.paging, err = pagingOf(op, folder.Config.Pages[s.ID]); err != nil {
			return nil, err
		}
		c.operations[s.ID] = op
	}
	return c, nil
}

// Identify implements codec.Codec. Path is the template for a REST call, and Params has the variables of it.
func (c *Codec) Identify(req *codec.Request) codec.Match {
	if entry, ok := c.index.Operation(strings.TrimPrefix(req.Path, "/")); ok && entry.Path == req.Path {
		m := c.match(entry, entry.Path, nil)
		return c.paged(m, req)
	}
	if call, vars := c.find(req); call != nil {
		entry, _ := c.index.Operation(call.op)
		m := c.match(entry, call.Path, vars)
		return c.paged(m, req)
	}
	return codec.Match{}
}

func (c *Codec) paged(m codec.Match, req *codec.Request) codec.Match {
	page := c.page(m.Op, req)
	m.NextPage, m.Pages = page.At != "", []codec.Page{page}
	if m.NextPage {
		m.Leads = []string{page.At}
	}
	return m
}

func (c *Codec) match(entry contract.IndexOperation, path string, vars map[string]string) codec.Match {
	m := codec.Match{Op: entry.ID, Path: path, Params: vars, Stream: entry.Stream, Status: codec.Unscoped}
	if c.operations[entry.ID] != nil {
		m.Status = codec.Scoped
	}
	return m
}

// Owns implements codec.Owner. All that is below the name of a service belongs to it, also a method that it does not have.
func (c *Codec) Owns(method, path string) bool {
	service, _, ok := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return ok && c.services[service] || c.Identify(&codec.Request{Method: method, Path: path}).Op != ""
}

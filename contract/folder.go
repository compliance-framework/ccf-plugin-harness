package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// The files of a contract folder, beside spec/.
const (
	ScopeFile  = "scope.json"
	LockFile   = "spec.lock"
	ConfigFile = "harness.yaml"
)

// Folder is what the proxy and the kit work from: an emulator/ folder, or a copy of its contract files.
type Folder struct {
	Scope       *Scope
	Written     *Scope // scope.json as it is. Scope has the harness's own token address beside it, when there is one
	ScopeSHA256 string
	Lock        *Lock
	LockSHA256  string
	Config      *Config
	Specs       map[string]*Spec // by id
	SignIn      SignIn

	configSHA256 string
}

// Spec is a pinned specification with its files.
type Spec struct {
	LockedSpec
	Index      *Index
	SubsetData []byte
}

// GraphQLPath is where the host map has GraphQL, or where GitHub has it when it has none.
func (f *Folder) GraphQLPath() string {
	for _, r := range f.Config.Routes {
		if f.Specs[r.Spec].Format == FormatGraphQL {
			return r.EndpointPrefix + r.BasePath + r.Path + r.Prefix
		}
	}
	return "/graphql"
}

// Open reads a contract folder, and refuses one whose files do not agree with each other.
func Open(fsys fs.FS) (*Folder, error) {
	data, err := files.Read(fsys, ScopeFile)
	if err != nil {
		return nil, err
	}
	return OpenWithScope(fsys, data)
}

// OpenWithScope is Open with another scope in the place of the folder's own, which is not read.
func OpenWithScope(fsys fs.FS, scope []byte) (*Folder, error) {
	f := &Folder{Specs: map[string]*Spec{}, ScopeSHA256: Sum(scope)}
	var err error
	if f.Scope, err = ParseScope(ScopeFile, scope); err != nil {
		return nil, err
	}
	f.Written = f.Scope
	if f.Lock, f.LockSHA256, err = read(fsys, LockFile, ParseLock); err != nil {
		return nil, err
	}
	parse := func(name string, data []byte) (*Config, error) { return ParseConfigOf(name, data, f.Lock.format) }
	if f.Config, f.configSHA256, err = read(fsys, ConfigFile, parse); err != nil {
		return nil, err
	}
	for _, locked := range f.Lock.Specs {
		spec := &Spec{LockedSpec: locked}
		var sum string
		if spec.Index, sum, err = read(fsys, locked.Index.Path, ParseIndex); err != nil {
			return nil, err
		}
		if err := same(locked.Index, sum); err != nil {
			return nil, err
		}
		if spec.SubsetData, err = files.Read(fsys, locked.Subset.Path); err != nil {
			if errors.Is(err, fs.ErrNotExist) && !locked.Vendored {
				return nil, fmt.Errorf("%s: is not vendored, so harness spec fetch has to build it first", locked.Subset.Path)
			}
			return nil, err
		}
		if err := same(locked.Subset, Sum(spec.SubsetData)); err != nil {
			return nil, err
		}
		if text := locked.Licence.Text; locked.Vendored && text != nil { // the loader wants one
			data, err := files.Read(fsys, text.Path)
			if err != nil {
				return nil, err
			}
			if err := same(text.LockedFile, Sum(data)); err != nil {
				return nil, err
			}
		}
		f.Specs[locked.ID] = spec
	}
	if err := f.addTokenEndpoint(); err != nil {
		return nil, err
	}
	if err := f.addJWTEndpoint(); err != nil {
		return nil, err
	}
	if err := f.check(); err != nil {
		return nil, err
	}
	if f.SignIn, err = f.signIn(); err != nil {
		return nil, err
	}
	return f, nil
}

func read[T any](fsys fs.FS, name string, parse func(string, []byte) (*T, error)) (*T, string, error) {
	data, err := files.Read(fsys, name)
	if err != nil {
		return nil, "", err
	}
	v, err := parse(name, data)
	return v, Sum(data), err
}

// isOpenAPI tells whether an OpenAPI specification has an operation, in the scope or not.
func (f *Folder) isOpenAPI(op string) bool {
	for _, spec := range f.Specs {
		if _, ok := spec.Index.Operation(op); ok && spec.Format == FormatOpenAPI {
			return true
		}
	}
	return false
}

// LeadsTo tells whether a route takes a path of its specification.
func (r Route) LeadsTo(path string) bool {
	if r.Path != "" {
		return path == r.Path
	}
	prefix := strings.TrimSuffix(r.Prefix, "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// checkAnswers wants the operation of every answer that harness.yaml describes in a specification that can lack one, and the
// specification of every correction.
func (f *Folder) checkAnswers(add func(format string, args ...any)) {
	for i, a := range f.Config.Answers {
		if !slices.ContainsFunc(slices.Collect(maps.Values(f.Specs)), func(s *Spec) bool {
			_, ok := s.Index.Operation(a.Op)
			return ok && s.Format == FormatOpenAPI
		}) {
			add("%s: answers[%d]: no OpenAPI specification has %s", ConfigFile, i, a.Op)
		}
	}
	for i, one := range f.Config.Corrections {
		if s := f.Specs[one.Spec]; s == nil || s.Format != FormatOpenAPI {
			add("%s: corrections[%d]: spec: %s has no OpenAPI specification %s", ConfigFile, i, LockFile, one.Spec)
		}
	}
}

// MismatchError is a folder whose files are each valid and do not agree with each other.
type MismatchError struct{ Problems []string }

func (e *MismatchError) Error() string { return strings.Join(e.Problems, "\n") }

func same(f LockedFile, got string) error {
	if got != f.SHA256 {
		return &MismatchError{[]string{fmt.Sprintf("%s: has the SHA-256 %s, and %s says %s", f.Path, got, LockFile, f.SHA256)}}
	}
	return nil
}

// Sum is the SHA-256 of a file, as the contract writes it.
func Sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// check compares the scope with the specifications and the routes.
func (f *Folder) check() error {
	var p []string
	add := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }
	routed := map[string]bool{}
	for i, r := range f.Config.Routes {
		routed[r.Spec] = true
		if f.Specs[r.Spec] == nil {
			add("%s: routes[%d]: %s does not have the specification %s", ConfigFile, i, LockFile, r.Spec)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(f.Specs)) {
		own := f.Config.ErrorEnvelopes[id]
		if err := own.Fits(f.Specs[id].Format); err != nil {
			add("%s: errorEnvelopes.%s: %v", ConfigFile, id, err)
		}
	}
	f.checkAnswers(add)
	for i, op := range f.Scope.Operations {
		at := ScopeFile + ": " + indexed("operations", i)
		spec := f.Specs[op.Spec]
		if spec == nil {
			add("%s: %s does not have the specification %s", at, LockFile, op.Spec)
			continue
		}
		if what, ok := spec.Index.Has(op); !ok {
			add("%s: %s is not in the specification %s", at, what, op.Spec)
		}
		if spec.Format == FormatGraphQL && op.Pagination != PaginationNone && op.Pagination != PaginationConnection {
			add("%s: %s has the pagination %s, and the harness knows the pages of GraphQL by connections with first and after alone: write pagination: %s, and give the count of a list that is cut under fields in expect of its cases", at, op.ID, op.Pagination, PaginationNone)
		}
		if spec.Format == FormatSmithy && op.Pagination != PaginationNone && op.Pagination != PaginationCursor {
			add("%s: %s has the pagination %s, and a Smithy model has %s or %s", at, op.ID, op.Pagination, PaginationCursor, PaginationNone)
		}
		if !routed[op.Spec] {
			add("%s: %s has no route to the specification %s", at, ConfigFile, op.Spec)
		} else if entry, ok := spec.Index.Operation(op.ID); ok && !slices.ContainsFunc(f.Config.Routes, func(r Route) bool { return r.Spec == op.Spec && r.LeadsTo(entry.Path) }) {
			add("%s: no route of %s in %s leads to its path, %s, so every call of it would be unknown", at, op.Spec, ConfigFile, entry.Path)
		}
		if spec.Format == FormatProtobuf {
			f.checkCall(op, func(why string) { add("%s: %s %s", at, op.ID, why) })
		}
	}
	for i, slash := range f.Config.OptionalSlashes {
		if !f.isOpenAPI(slash.Op) {
			add("%s: optionalSlashes[%d]: no OpenAPI specification has %s", ConfigFile, i, slash.Op)
		}
	}
	f.checkRESTPaths(add)
	for _, fault := range f.Scope.Faults {
		if fault == FaultRateLimit && f.Config.RateLimit == nil && !f.limitsAreKnown() {
			add("%s: rateLimit is missing, and the scope lists the fault %s", ConfigFile, fault)
		}
	}
	if len(p) > 0 {
		return &MismatchError{p}
	}
	return nil
}

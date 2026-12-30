package specs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// Fetch builds the subsets that are not vendored again, and refuses one that is not what the lock says.
func (t *Tool) Fetch(ctx context.Context) error {
	lock, err := load(t.Dir, contract.LockFile, contract.ParseLock)
	if err != nil {
		return err
	}
	for _, spec := range lock.Specs {
		if spec.Vendored {
			continue
		}
		have, err := files.Read(os.DirFS(t.Dir), spec.Subset.Path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && contract.Sum(have) == spec.Subset.SHA256 {
			continue
		}
		derived, err := t.derive(ctx, lock, spec)
		if err != nil {
			return err
		}
		if err := files.Write(t.Dir, spec.Subset.Path, derived.Subset, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks that the scope, the lock, the subsets and the indexes agree. With upstream it also
// downloads every pinned specification and derives its files again, so that an edit of a subset together
// with its hash does not pass.
func (t *Tool) Verify(ctx context.Context, upstream bool) error {
	folder, err := contract.Open(os.DirFS(t.Dir))
	if err != nil {
		return err
	}
	if err := CheckFolder(folder); err != nil || !upstream {
		return err
	}
	for _, locked := range folder.Lock.Specs {
		if _, err := t.derive(ctx, folder.Lock, locked); err != nil {
			return err
		}
	}
	return nil
}

// CheckFolder checks that the subsets of a folder were made for its scope as it is now.
func CheckFolder(folder *contract.Folder) error {
	for _, locked := range folder.Lock.Specs {
		if err := sameOperations(folder, folder.Specs[locked.ID]); err != nil {
			return err
		}
	}
	return nil
}

// UnlistedIn is Unlisted for each specification of a folder.
func UnlistedIn(folder *contract.Folder) []string {
	var out []string
	for _, locked := range folder.Lock.Specs {
		if locked.Format == contract.FormatGraphQL {
			out = append(out, Unlisted(folder.Specs[locked.ID].Index, of(folder.Scope.Operations, locked.ID))...)
		}
	}
	return out
}

// of gives the operations of one specification.
func of(scope []contract.ScopeOperation, spec string) []contract.ScopeOperation {
	return slices.DeleteFunc(slices.Clone(scope), func(op contract.ScopeOperation) bool { return op.Spec != spec })
}

// sameOperations tells whether the subset was made for the scope as it is now.
func sameOperations(folder *contract.Folder, spec *contract.Spec) error {
	subset, err := read(spec.SubsetData)
	if err != nil {
		return fmt.Errorf("%s: %w", spec.Subset.Path, err)
	}
	return subset.madeFor(of(folder.Scope.Operations, spec.ID), spec)
}

func (d *openAPI) madeFor(scope []contract.ScopeOperation, spec *contract.Spec) error {
	inScope := map[string]bool{}
	if again := oas.UncheckedPatterns(d.doc); !slices.Equal(again, spec.UncheckedPatterns) {
		return mismatch("%s: uncheckedPatterns of %s are not those of its subset", contract.LockFile, spec.ID)
	}
	for _, op := range scope {
		inScope[op.ID] = true
		if _, ok := d.offers(op); !ok {
			return mismatch("%s: does not have %s, which is in the scope; run harness spec pin", spec.Subset.Path, op.ID)
		}
	}
	for id := range d.operations {
		if !inScope[id] {
			return mismatch("%s: has %s, which is not in the scope; run harness spec pin", spec.Subset.Path, id)
		}
	}
	return nil
}

// derive downloads a pinned specification and derives its files, which have to be those of the lock.
func (t *Tool) derive(ctx context.Context, lock *contract.Lock, spec contract.LockedSpec) (*Derived, error) {
	scope, err := load(t.Dir, contract.ScopeFile, contract.ParseScope)
	if err != nil {
		return nil, err
	}
	config, err := t.config(lock.Specs)
	if err != nil {
		return nil, err
	}
	ops := slices.DeleteFunc(slices.Clone(scope.Operations), func(op contract.ScopeOperation) bool { return op.Spec != spec.ID })
	envelope, _ := config.Envelope(spec.ID)
	again, derived, err := t.pin(ctx, spec.ID, spec, nil, ops, envelope.Schema)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct{ name, got, want string }{
		{spec.Subset.Path, again.Subset.SHA256, spec.Subset.SHA256},
		{spec.Index.Path, again.Index.SHA256, spec.Index.SHA256},
	} {
		if f.got != f.want {
			return nil, mismatch("%s: the pinned specification gives a file with the SHA-256 %s, and %s says %s", f.name, f.got, contract.LockFile, f.want)
		}
	}
	if !slices.Equal(again.UncheckedPatterns, spec.UncheckedPatterns) || !slices.Equal(again.Transforms, spec.Transforms) {
		return nil, mismatch("%s: transforms or uncheckedPatterns of %s are not what the pinned specification gives", contract.LockFile, spec.ID)
	}
	return derived, nil
}

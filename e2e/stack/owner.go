package stack

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"

	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
)

// StartLabel is on every container, network and volume of a stack. Its value is the id of the start that made it.
const StartLabel = "ccf-harness.start"

// rootLabel is on the claim: the folder emu of the stack that has it.
const rootLabel = "ccf-harness.dir"

// owner is who a part of the project belongs to.
type owner struct {
	start string // empty for a stack that has no label
	dir   string // its folder emu
}

// Taken is an error when a stack is there that the start with this id did not make, whatever its root: they would share
// their containers.
func Taken(ctx context.Context, e Engine, start string) error {
	list, err := e.owners(ctx)
	if err != nil {
		return err
	}
	return taken(e, list, start)
}

func taken(e Engine, list []owner, start string) error {
	for _, o := range list {
		if o.start == start && start != "" {
			continue
		}
		if o.dir == "" {
			return infraf("the stack %s is there already, and nothing says from which folder. If it is yours: %s", Project, e.byHand())
		}
		return infraf("the stack %s is there already, from %s. Take it away with harness env down --root %s. When that folder is gone, this finds nothing, and it goes by hand: %s", Project, o.dir, filepath.Dir(o.dir), e.byHand())
	}
	return nil
}

// isThere wants the engine to have this stack, and no other one.
func (s *Stack) isThere(ctx context.Context) error {
	list, err := s.engine.owners(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return &NotUpError{Root: s.Root, Why: s.engine.Name() + " has none of its containers any more", Left: true}
	}
	return taken(s.engine, list, s.Settings.Start)
}

// claim makes the project this start's own. From here on no other one starts beside it.
func (s *Stack) claim(ctx context.Context) error {
	if err := s.engine.claim(ctx, s.Settings.Start, s.Dir()); err != nil {
		return err
	}
	return Taken(ctx, s.engine, s.Settings.Start)
}

// Down removes what one start made, with its volumes, and the files under dir that hold its secrets. It works for a stack
// that never came up. left is the folder of another stack that is there, and that stays.
func Down(ctx context.Context, e Engine, dir, start string) (left string, err error) {
	list, err := e.owners(ctx)
	if err != nil {
		return "", err
	}
	for _, o := range list {
		if o.start == start {
			continue
		}
		if o.dir == dir {
			return "", infraf("the stack %s is from this folder, and it does not have the label %s=%s of its start, so nothing was removed. If it is yours: %s", Project, StartLabel, start, e.byHand())
		}
		left = cmp.Or(o.dir, "a folder that is not known")
	}
	if err := e.takeDown(ctx, dir, start); err != nil {
		return left, err
	}
	return left, errors.Join(CleanSecrets(dir), files.Remove(dir, composeFile))
}

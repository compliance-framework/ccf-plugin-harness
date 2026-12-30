package kit

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Write is one place that a scenario writes: an object, or a field of one, with what stands there afterwards.
type Write struct {
	Place
	Above   []Place // the objects that it belongs to, from the nearest on
	Pointer string  // a JSON pointer in the object; empty for the whole of it
	Value   any     // as the store has it; nil when the place is gone, and {} for a merge with {}, which leaves what is in there
	Gone    bool    // the object or the field is taken away
}

// Place names an object of the store.
type Place struct{ Resource, Key string }

// Footprints tells what scenarios write on the emulator of a contract folder.
type Footprints struct{ world *world }

// OpenFootprints reads a contract folder for it.
func OpenFootprints(fsys fs.FS) (*Footprints, error) {
	w, err := openWorld(fsys)
	if err != nil {
		return nil, err
	}
	return &Footprints{w}, nil
}

// Writes lists the places that a scenario writes when it is applied on what it extends. now is the time that $ago counts
// from. Of two entries for one place the later one counts.
func (f *Footprints) Writes(name string, data []byte, now time.Time) ([]Write, error) {
	w := f.world
	s, err := contract.ParseScenario(name, data)
	if err != nil {
		return nil, err
	}
	base := &loaded{}
	if s.Extends != "" {
		if base, err = w.load(s.Extends, now); err != nil {
			return nil, err
		}
	}
	if _, err := w.apply(&loaded{state: base.state}, s, now); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	tx, out := w.store.begin(base.state), writes{}
	for _, r := range w.folder.Config.Resources { // in the order of apply, which has shown that no entry fails
		for _, e := range s.State[r.Name] {
			if err := out.entry(tx, r, e, now); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	for i := range out {
		out[i].settle(tx)
	}
	return out, nil
}

// settle takes the value from the store, when all is written. It has an object of a message in one form, whichever a scenario
// writes, and what later entries changed in it.
func (w *Write) settle(tx *Tx) {
	object, there := tx.Get(w.Resource, w.Key)
	if !there || w.isOpen() {
		return
	}
	value, ok := valueAt(object, w.Pointer)
	w.Value, w.Gone = value, !ok || value == nil
}

// isOpen tells of a merge with {}: it makes sure that there is an object, and says nothing of what is in it.
func (w Write) isOpen() bool {
	object, is := w.Value.(Object)
	return is && len(object) == 0 && w.Pointer != ""
}

type writes []Write

func (l *writes) entry(tx *Tx, r contract.Resource, e contract.StateEntry, now time.Time) error {
	if e.Object == nil {
		place, above := Place{r.Name, e.Key}, tx.above(r, e.Key)
		if e.Remove {
			tx.Delete(r.Name, e.Key)
			l.add(Write{Place: place, Above: above, Gone: true})
			return nil
		}
		patch, err := plain(filler{tx: tx, resource: r, n: 1, wire: now}.fill(e.Merge, nil).(Object))
		if err != nil {
			return err
		}
		if form, ok := tx.store.schemas[r.Name].(asMessage); ok {
			patch = form.AsRead(r.Schema, patch)
		}
		l.fields(Write{Place: place, Above: above}, patch)
		_, err = applyEntry(tx, r, e, now)
		return err
	}
	for n := 1; n <= max(e.Repeat, 1); n++ {
		f := filler{tx: tx, resource: r, n: n, wire: now}
		object, err := plain(f.fill(e.Object, nil).(Object))
		if err != nil {
			return err
		}
		key, err := tx.put(r.Name, f.text(e.Parent), object)
		if err != nil {
			return err
		}
		l.add(Write{Place: Place{r.Name, key}, Above: tx.above(r, key), Value: object})
	}
	return nil
}

// above gives the objects that one belongs to.
func (t *Tx) above(r contract.Resource, key string) []Place {
	var out []Place
	for r.Parent != "" {
		c := t.state[r.Name]
		if c == nil {
			break
		}
		key = c.entries[key].parent
		out = append(out, Place{r.Parent, key})
		r = t.store.resources[r.Parent]
	}
	return out
}

// fields adds a place for each value of a merge patch.
func (l *writes) fields(at Write, patch Object) {
	for _, name := range slices.Sorted(maps.Keys(patch)) {
		w := at
		w.Pointer += "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
		if inner, ok := patch[name].(Object); ok && len(inner) > 0 {
			l.fields(w, inner)
			continue
		}
		w.Value, w.Gone = patch[name], patch[name] == nil
		l.add(w)
	}
}

// add puts a place in, and takes out those inside it that were written before.
func (l *writes) add(w Write) {
	*l = append(slices.DeleteFunc(*l, func(other Write) bool { return w.contains(other) && (!w.isOpen() || w.Pointer == other.Pointer) }), w)
}

// contains tells whether another place is this one, or in it.
func (w Write) contains(other Write) bool {
	if w.Place != other.Place {
		return w.Pointer == "" && w.Gone && slices.Contains(other.Above, w.Place)
	}
	return w.Pointer == other.Pointer || strings.HasPrefix(other.Pointer, w.Pointer+"/")
}

// Conflicts tells whether two scenarios with these writes cannot hold at the same time: one place is the other or in it, and
// they do not agree on what stands there. An object that both take away is a conflict too, because it can be taken away once.
func (w Write) Conflicts(other Write) bool {
	switch {
	case w.contains(other):
		return !w.agrees(other)
	case other.contains(w):
		return !other.agrees(w)
	}
	return false
}

// agrees tells whether a place in this one has the value there that this one gives it.
func (w Write) agrees(inner Write) bool {
	if w.Pointer == "" && w.Gone {
		return false
	}
	if w.isOpen() && inner.Pointer != w.Pointer {
		return true
	}
	there, ok := valueAt(w.Value, strings.TrimPrefix(inner.Pointer, w.Pointer))
	if _, isObject := there.(Object); isObject && inner.isOpen() {
		return !w.Gone
	}
	if inner.Gone {
		return !ok || there == nil || w.Gone
	}
	return ok && !w.Gone && sameJSON(there, inner.Value)
}

// Holds tells whether the state of an emulator, as GET /_emu/state gives it, has what was written.
func (w Write) Holds(state map[string]map[string]Object) bool {
	object, there := state[w.Resource][w.Key]
	if !there || w.Pointer == "" && w.Gone {
		return !there && w.Gone
	}
	got, ok := valueAt(object, w.Pointer)
	if w.Gone {
		return !ok || got == nil
	}
	if whole, isObject := w.Value.(Object); isObject && w.Pointer == "" {
		for name, v := range whole { // the store can add what a message has by default
			if !sameJSON(object[name], v) {
				return false
			}
		}
		return true
	}
	if w.isOpen() {
		_, isObject := got.(Object)
		return isObject
	}
	return ok && sameJSON(got, w.Value)
}

// valueAt follows a JSON pointer.
func valueAt(v any, pointer string) (any, bool) {
	if pointer == "" {
		return v, true
	}
	for step := range strings.SplitSeq(pointer[1:], "/") {
		step = strings.NewReplacer("~1", "/", "~0", "~").Replace(step)
		switch in := v.(type) {
		case map[string]any:
			next, ok := in[step]
			if !ok {
				return nil, false
			}
			v = next
		case []any:
			i, err := strconv.Atoi(step)
			if err != nil || i < 0 || i >= len(in) {
				return nil, false
			}
			v = in[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// sameJSON compares two values as JSON has them, whatever Go type a number is of.
func sameJSON(a, b any) bool { return reflect.DeepEqual(jsonForm(a), jsonForm(b)) }

func jsonForm(v any) any {
	data, err := json.Marshal(v)
	if err != nil {
		return v
	}
	return readJSON(data)
}

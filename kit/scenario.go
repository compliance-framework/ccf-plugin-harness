package kit

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/graphql"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
)

// Baseline is the scenario that every other one starts from.
const Baseline = "baseline"

// world is a contract folder, ready to hold a state.
type world struct {
	files  fs.FS
	folder *contract.Folder
	routes hostmap.Map
	store  *store
	notes  []string // what its author should know, and is no error

	mu   sync.Mutex
	read map[string]scenarioFile // by the file's name
}

// scenarioFile is a scenario that was read before. Every case of a suite loads one, mostly the same.
type scenarioFile struct {
	data     []byte
	scenario *contract.Scenario // nobody changes it: apply copies what it takes
}

// scenario reads a file of the folder, and parses it when it is not what it was the last time.
func (w *world) scenario(file string) (*contract.Scenario, error) {
	data, err := files.Read(w.files, file)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if last, ok := w.read[file]; ok && bytes.Equal(last.data, data) {
		return last.scenario, nil
	}
	s, err := contract.ParseScenario(file, data)
	if err != nil {
		return nil, err
	}
	if w.read == nil {
		w.read = map[string]scenarioFile{}
	}
	w.read[file] = scenarioFile{data, s}
	return s, nil
}

func openWorld(fsys fs.FS) (*world, error) {
	folder, err := contract.Open(fsys)
	if err != nil {
		return nil, err
	}
	w := &world{files: fsys, folder: folder}
	if w.routes, err = hostmap.New(folder); err != nil {
		return nil, err
	}
	var specs []schemas
	for _, r := range w.routes {
		if s, ok := r.Codec.(schemas); ok {
			specs = append(specs, s)
		}
	}
	w.store, err = newStore(folder.Config.Resources, specs)
	if err := w.checkPages(); err != nil {
		return nil, err
	}
	return w, err
}

// loaded is what a scenario makes of an emulator.
type loaded struct {
	state  state
	clock  time.Time
	begin  time.Time     // clock when the scenario was loaded
	life   time.Duration // of a token for client credentials; 0: as harness.yaml says
	actors []contract.ScenarioActor
	faults []contract.Fault
	notes  []string // what the author of the scenarios should know
	split  bool     // splitPages of the reset
}

// load reads a scenario of the folder and applies it on nothing, or on the baseline when it extends it.
func (w *world) load(name string, wire time.Time) (*loaded, error) {
	file := "scenarios/" + name + ".yaml"
	s, err := w.scenario(file)
	if err != nil {
		return nil, err
	}
	out := &loaded{}
	if s.Extends != "" {
		if name == Baseline {
			return nil, fmt.Errorf("%s: the baseline extends nothing", file)
		}
		if out, err = w.load(s.Extends, wire); err != nil {
			return nil, err
		}
	}
	before := len(out.notes)
	if _, err := w.apply(out, s, wire); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for i := range out.notes[before:] {
		out.notes[before+i] = file + ": " + out.notes[before+i]
	}
	return out, nil
}

// apply changes what is there by a scenario, all of it or nothing. It counts the objects by resource.
func (w *world) apply(to *loaded, s *contract.Scenario, wire time.Time) (map[string]int, error) {
	for _, name := range slices.Sorted(maps.Keys(s.State)) {
		if _, ok := w.store.resources[name]; !ok {
			return nil, &InvalidObjectError{At: "state." + name, Rule: "there is no such resource in " + contract.ConfigFile}
		}
	}
	if err := w.checkFaults(s.Faults); err != nil {
		return nil, err
	}
	tx, applied, left := w.store.begin(to.state), map[string]int{}, leftOut{}
	for _, r := range w.folder.Config.Resources { // a parent comes before what belongs to it
		for i, e := range s.State[r.Name] {
			tx.last = ""
			n, err := applyEntry(tx, r, e, wire)
			if err != nil {
				at := "state." + r.Name + "[" + strconv.Itoa(i) + "]"
				if invalid, ok := errors.AsType[*InvalidObjectError](err); ok {
					return nil, &InvalidObjectError{At: strings.TrimSuffix(at+"."+invalid.At, "."), Rule: invalid.Rule}
				}
				return nil, &InvalidObjectError{At: at, Rule: err.Error()}
			}
			applied[r.Name] += n
			left.look(tx, r, "state."+r.Name+"["+strconv.Itoa(i)+"]")
		}
	}
	to.state = tx.state
	to.notes = append(slices.Clone(to.notes), left.notes()...)
	if s.Clock != nil {
		to.clock = *s.Clock
	}
	if s.TokenLife != "" {
		to.life = duration(s.TokenLife)
	}
	to.actors = slices.Clone(to.actors)
	for _, a := range s.Auth {
		a.Permissions = maps.Clone(a.Permissions)
		to.actors = append(to.actors, a)
	}
	to.faults = append(slices.Clone(to.faults), s.Faults...)
	return applied, nil
}

func applyEntry(tx *Tx, r contract.Resource, e contract.StateEntry, wire time.Time) (int, error) {
	if e.Object != nil {
		times, made := max(e.Repeat, 1), map[string]bool{}
		for n := 1; n <= times; n++ {
			f := filler{tx: tx, resource: r, n: n, wire: wire}
			object, _ := f.fill(e.Object, nil).(Object)
			key, err := tx.put(r.Name, f.text(e.Parent), object)
			switch {
			case err != nil:
				return 0, err
			case e.Key != "" && key != f.text(e.Key):
				return 0, &InvalidObjectError{Rule: "the object does not have the key that the entry names"}
			case made[key]:
				return 0, &InvalidObjectError{Rule: "two repeats have the key " + key + "; use {{n}} in it"}
			}
			made[key] = true
		}
		return times, nil
	}
	old, ok := tx.Get(r.Name, e.Key)
	if !ok {
		return 0, &InvalidObjectError{Rule: "there is no " + r.Name + " " + e.Key}
	}
	if e.Remove {
		tx.Delete(r.Name, e.Key)
		return 1, nil
	}
	parent := tx.state[r.Name].entries[e.Key].parent
	patch := filler{tx: tx, resource: r, n: 1, wire: wire}.fill(e.Merge, nil)
	object, _ := merge(old, patch).(Object)
	if g, ok := tx.store.schemas[r.Name].(*graphql.Codec); ok {
		for name, v := range e.Merge { // GraphQL gives a null for every field without a value, and no field is missing
			if v == nil && g.HasNull(r.Schema, name) {
				object[name] = nil
			}
		}
	}
	key, err := tx.put(r.Name, parent, object)
	if err == nil && key != e.Key {
		err = &InvalidObjectError{Rule: "a merge cannot change the key"}
	}
	if invalid, ok := errors.AsType[*InvalidObjectError](err); ok && invalid.Rule == "required" && nullAt(e.Merge, invalid.At) {
		withNull, _ := mergeNulls(object, patch).(Object)
		stays := func(b codec.Finding) bool {
			return strings.ReplaceAll(strings.TrimPrefix(b.At, "/"), "/", ".") == invalid.At
		}
		if !slices.ContainsFunc(tx.store.schemas[r.Name].CheckObject(r.Schema, withNull, r.Own), stays) { // the null itself is right there
			err = &InvalidObjectError{At: invalid.At, Rule: "required, and a null in merge takes a field away. To have the null itself, write the whole object with object in the place of merge"}
		}
	}
	return 1, err
}

// nullAt tells whether a patch has a null at a path with dots.
func nullAt(patch any, path string) bool {
	for step := range strings.SplitSeq(path, ".") {
		fields, _ := patch.(map[string]any)
		value, there := fields[step]
		if !there {
			return false
		}
		patch = value
	}
	return patch == nil
}

// mergeNulls gives a merged object with the nulls of the patch in it.
func mergeNulls(object, patch any) any {
	changes, ok := patch.(map[string]any)
	if !ok {
		return object
	}
	fields, _ := object.(map[string]any)
	out := maps.Clone(fields)
	if out == nil {
		out = map[string]any{}
	}
	for name, v := range changes {
		if v == nil {
			out[name] = nil
		} else {
			out[name] = mergeNulls(out[name], v)
		}
	}
	return out
}

// filler replaces what a scenario writes in the place of a value: {{n}}, $id and $ago.
type filler struct {
	tx       *Tx
	resource contract.Resource
	n        int
	wire     time.Time
}

func (f filler) text(s string) string { return strings.ReplaceAll(s, "{{n}}", strconv.Itoa(f.n)) }

// fill gives a copy of a value. path is where it stands in the object, for the schema's word on it.
func (f filler) fill(v any, path []string) any {
	switch v := v.(type) {
	case string:
		return f.text(v)
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = f.fill(e, append(path[:len(path):len(path)], "[]"))
		}
		return out
	case map[string]any:
		if key, ok := v["$id"].(string); ok {
			resource := f.resource.Name
			if of, rest, found := strings.Cut(key, ":"); found && f.tx.store.resources[of].Name != "" {
				resource, key = of, rest // the id of an object of another resource
			}
			if f.tx.store.schemas[f.resource.Name].IsText(f.resource.Schema, path) {
				return NodeID(resource, f.text(key))
			}
			return ID(resource, f.text(key))
		}
		if ago, ok := v["$ago"].(string); ok {
			d, _ := time.ParseDuration(ago) // the loader has read it
			return f.wire.Add(-d).UTC().Truncate(time.Hour).Format(time.RFC3339)
		}
		out := make(map[string]any, len(v))
		for name, e := range v {
			out[name] = f.fill(e, append(path[:len(path):len(path)], name))
		}
		return out
	}
	return v
}

// merge applies a JSON merge patch (RFC 7386): a null takes a field away.
func merge(target, patch any) any {
	changes, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	out, ok := target.(map[string]any)
	if !ok {
		out = map[string]any{}
	}
	for name, v := range changes {
		if v == nil {
			delete(out, name)
		} else {
			out[name] = merge(out[name], v)
		}
	}
	return out
}

// leftOut gathers which objects of a scenario leave out a field that has no presence, and where they stand, by the
// fields.
type leftOut []struct{ fields, places string }

// look reads the object that an entry made or changed.
func (l *leftOut) look(tx *Tx, r contract.Resource, at string) {
	messages, ok := tx.store.schemas[r.Name].(asMessage)
	if !ok || tx.last == "" {
		return
	}
	fields := strings.Join(messages.LeavesOut(r.Schema, tx.state[r.Name].entries[tx.last].object), ", ")
	if fields == "" {
		return
	}
	i := slices.IndexFunc(*l, func(one struct{ fields, places string }) bool { return one.fields == fields })
	if i < 0 {
		*l = append(*l, struct{ fields, places string }{fields, at})
		return
	}
	(*l)[i].places += ", " + at
}

func (l leftOut) notes() (out []string) {
	for _, one := range l {
		out = append(out, one.places+": without "+one.fields+", which a client reads as false, 0 or empty and nobody can tell from a value that was forgotten: write the value, also when it is that one")
	}
	return out
}

// CheckContract tells whether an emulator can start from a contract folder: its files agree, and its
// baseline can be loaded.
func CheckContract(fsys fs.FS) error {
	w, err := openWorld(fsys)
	if err == nil {
		_, err = w.load(Baseline, time.Now())
	}
	return err
}

// CheckScenario tells whether a scenario can be applied: its form, its resources, and that every change
// fits what is there. fsys is a contract folder with its baseline.
func CheckScenario(fsys fs.FS, name string, data []byte) error {
	_, err := NotesOnScenario(fsys, name, data)
	return err
}

// checkActor looks for the credential that a check names, in the scenario and in the one that it extends.
func (w *world) checkActor(l *loaded, s *contract.Scenario) error {
	as := s.Check.As
	if as == "" {
		return nil
	}
	if !w.folder.SignIn.TakesActors() {
		return &InvalidObjectError{At: "check.as", Rule: "the plan has no kind of auth with which a credential that may do less can sign in"}
	}
	var names []string
	for _, a := range l.actors {
		if a.Token == as {
			return nil
		}
		names = append(names, a.Token)
	}
	have := "there is none"
	if len(names) > 0 {
		have = "there is " + strings.Join(names, ", ")
	}
	return &InvalidObjectError{At: "check.as", Rule: "auth has no credential " + as + ": " + have}
}

// NotesOnScenario is CheckScenario, and gives what is no error and what the scenario's author should know.
func NotesOnScenario(fsys fs.FS, name string, data []byte) ([]string, error) {
	w, err := openWorld(fsys)
	if err != nil {
		return nil, err
	}
	s, err := contract.ParseScenario(name, data)
	if err != nil {
		return nil, err
	}
	base, now := &loaded{}, time.Now()
	if s.Extends != "" {
		if base, err = w.load(s.Extends, now); err != nil {
			return nil, err
		}
	}
	base.notes = nil // those of the baseline are said where that is checked
	if _, err := w.apply(base, s, now); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if s.Check != nil {
		if err := w.checkActor(base, s); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(s.Auth) > 0 && s.Check.As == "" {
			base.notes = append(base.notes, "auth has the credential "+s.Auth[0].Token+", and nothing says that the plugin signs in with it. With as: "+s.Auth[0].Token+" under check harness policy check gives it to the plugin, and without it the scenario is not judged when no call has it")
		}
	}
	for i, note := range base.notes {
		base.notes[i] = name + ": " + note
	}
	return base.notes, nil
}

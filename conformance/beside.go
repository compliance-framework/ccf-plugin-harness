package conformance

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// level is what stands beside the objects of an answer: the fields of an object around them, or the items of a list by
// their numbers. The step that leads on to the objects is a level too.
type level map[string]any

// rest is what is left of an object beside them after a field of it was looked at.
type rest map[string]any

// without gives what stands beside the place in an answer that was looked at, on every level down to it.
func without(body any, pointer string) level {
	step, more, deeper := strings.Cut(strings.TrimPrefix(pointer, "/"), "/")
	step = oas.Unescape(step)
	out := level{}
	switch in := body.(type) {
	case map[string]any:
		maps.Copy(out, in)
	case []any:
		for i, value := range in {
			out[strconv.Itoa(i)] = value
		}
	}
	next, there := out[step]
	if delete(out, step); there && deeper {
		out[step] = without(next, more)
	}
	return out
}

// each calls do for the fields of every level, by their paths, such as data.total.
func (l level) each(before string, do func(path string, value any)) {
	for _, name := range slices.Sorted(maps.Keys(l)) {
		if in, isLevel := l[name].(level); isLevel {
			in.each(before+name+".", do)
		} else {
			do(before+name, l[name])
		}
	}
}

// merge adds what stands beside the objects of the next page, and gives the path of a total that has changed. Of two values
// of one field that of the first page stays, because the first page answers the request as cases.yaml has it: a later one can
// have a number, a cursor or a time of its own. What only a later page has comes to it, and is looked at too. A total is the
// same on every page, and what stands beside an object belongs to that object, so of these every page counts.
func (l level) merge(next level, before string) string {
	for _, name := range slices.Sorted(maps.Keys(next)) {
		in, isLevel := l[name].(level)
		more, too := next[name].(level)
		if isLevel && too {
			if changed := in.merge(more, before+name+"."); changed != "" {
				return changed
			}
			continue
		}
		if of, isEach := l[name].(each); isEach { // each object of each page has its own
			more, _ := next[name].(each)
			l[name] = slices.Concat(of, more)
			continue
		}
		if value, there := l[name]; there && isCount(name) && !equalValue(value, next[name]) {
			return before + name
		}
		if _, there := l[name]; !there {
			l[name] = next[name]
		}
	}
	return ""
}

// takeAll takes the fields out that expect names, and gives those that are there.
func (l level) takeAll(named map[string]any) map[string]any {
	out := map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(named)) {
		if value, there := take(l, name); there {
			out[name] = value
		}
	}
	return out
}

// changed gives the fields of a page that another one has with another value, or does not have, or has alone.
func changed(page, other map[string]any) (out []string) {
	for name := range merged(page, other) {
		value, there := page[name]
		if is, too := other[name]; there != too || !equalValue(value, is) {
			out = append(out, name)
		}
	}
	return out
}

// take takes a field out, by its name or its path, and gives its value. A name can have a dot in it, so the longest one
// is tried first. What the answer has is not changed.
func take(in map[string]any, path string) (value any, there bool) {
	if value, there = in[path]; there {
		delete(in, path)
		return value, true
	}
	for i := len(path) - 1; i > 0; i-- {
		if path[i] != '.' {
			continue
		}
		name := path[:i]
		var inside map[string]any
		switch v := in[name].(type) {
		case level:
			inside = v
		case rest:
			inside = v
		case map[string]any:
			inside = maps.Clone(v)
		default:
			continue
		}
		if value, there = take(inside, path[i+1:]); there {
			if _, isLevel := in[name].(level); !isLevel {
				in[name] = rest(inside)
			}
			return value, true
		}
	}
	return nil, false
}

// compareBeside compares what stands beside the objects: the fields that cases.yaml names, which are taken from the first
// page, with what it says of them, and one that is called a total with the number of objects. Whatever is left is named.
func (o *outcome) compareBeside(have level, taken, want map[string]any, held int) string {
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if value, there := taken[name]; !there || !equalValue(value, want[name]) {
			return "/" + name + " is not as expect has it"
		}
	}
	reason := ""
	have.each("", func(path string, value any) {
		if !isCount(path) {
			o.unseen(path, value)
		} else if reason == "" && !equalValue(value, json.Number(strconv.Itoa(held))) {
			reason = fmt.Sprintf("/%s is not the number of objects, which is %d", o.known.path(path), held)
			if equalValue(value, json.Number("0")) {
				reason += ". It is 0 when the handler sets none: kit.WithTotal does it in kit.List, and gql.Connection by itself"
			}
		}
	})
	return reason
}

// unseen notes a field that nothing looked at, or what is left of an object of which something was looked at.
func (o *outcome) unseen(path string, value any) {
	if left, ok := value.(rest); ok {
		for _, name := range slices.Sorted(maps.Keys(left)) {
			o.unseen(path+"."+name, left[name])
		}
		return
	}
	how := ""
	if step, name, _ := strings.Cut(path, "."); name != "" && strings.Trim(step, "0123456789") == "" {
		how = `. at of expect leads to one item of a list: without key, and with the place in the item for at, every item is compared, and fields can have "*.` + o.known.path(name) + `" with a value for each object by its key`
	}
	if name, ofEach := strings.CutPrefix(path, "*."); ofEach {
		how = ` for each object by its key: fields: { "*.` + o.known.path(name) + `": { KEY: VALUE } }`
	}
	o.wary = append(o.wary, "/"+o.known.path(path)+": beside the list, and not compared; fields of expect can give the value"+how)
}

// isCount tells whether a field beside a list counts all objects, by the names that are usual.
func isCount(path string) bool {
	return openapi.IsTotal(path[strings.LastIndex(path, ".")+1:])
}

// canBeCount tells whether a field beside a list mostly counts all objects, and with some vendors those of the page.
func canBeCount(path string) bool {
	name := path[strings.LastIndex(path, ".")+1:]
	return slices.Contains([]string{"count", "item_count", "itemCount", "items_count", "itemsCount", "result_count", "resultCount", "results_count", "resultsCount",
		"record_count", "recordCount", "num_results", "numResults", "num_items", "numItems", "num_found", "numFound", "hits"}, name)
}

// pageCounts are the numbers beside a list that were the number of objects on every page so far.
type pageCounts map[string]bool

// add looks at a page. The first one says which numbers there are.
func (c pageCounts) add(beside level, objects int, first bool) {
	now := map[string]bool{}
	beside.each("", func(path string, value any) { countsIn(path, value, objects, now) })
	if first {
		maps.Copy(c, now)
	}
	maps.DeleteFunc(c, func(path string, _ bool) bool { return !now[path] })
}

// totalsIn lists the places in what stands beside a list that say how many objects there are.
func totalsIn(beside level, held int) (out []string) {
	found := map[string]bool{}
	beside.each("", func(path string, value any) { countsIn(path, value, held, found) })
	for path := range found {
		if isCount(path) {
			out = append(out, path[:strings.LastIndex(path, ".")+1])
		}
	}
	return out
}

func countsIn(path string, value any, objects int, found map[string]bool) {
	fields, _ := value.(map[string]any)
	for name, one := range fields {
		countsIn(path+"."+name, one, objects, found)
	}
	if number, ok := value.(json.Number); ok && equalValue(number, json.Number(strconv.Itoa(objects))) {
		found[path] = true
	}
}

// ofPageOnly tells of numbers that count the page while the emulator holds more. By a usual name that is a mistake that a
// client pays for, which counts to it; by any other name somebody has to look.
//
// totals are the places, such as "meta.", that have the number of all objects by its usual name: what counts the page
// beside that one misleads nobody.
func (o *outcome) ofPageOnly(counts pageCounts, held int, written, totals []string) string {
	for _, path := range slices.Sorted(maps.Keys(counts)) {
		if slices.Contains(written, path) || !isCount(path) && slices.Contains(totals, path[:strings.LastIndex(path, ".")+1]) {
			continue
		}
		at := "/" + o.known.path(path)
		if isCount(path) || canBeCount(path) {
			return fmt.Sprintf("%s is the number of objects on each page, and the emulator holds %d. When the vendor counts the page there, ofPage: [%s] under paginate says so", at, held, o.known.path(path))
		}
		o.wary = append(o.wary, fmt.Sprintf("%s is the number of objects on each page, and the emulator holds %d: when it stands for all of them, the emulator is wrong", at, held))
	}
	return ""
}

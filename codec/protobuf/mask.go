package protobuf

import (
	"regexp"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The library writes no field mask that has a *, although AIP-157 and AIP-161 have it and clients send it. So the paths of
// a message that it refuses are put away before it writes the message, and put back into the JSON.

var putAway = regexp.MustCompile(`harnessmask([0-9]+)q`)

// readMasks does so before the library reads JSON, which has the same rules there. It gives the paths by the names of the
// fields, and changes the value.
func readMasks(d protoreflect.MessageDescriptor, value any) (paths []string) {
	var visit func(d protoreflect.MessageDescriptor, value any) any
	visit = func(d protoreflect.MessageDescriptor, value any) any {
		if text, isText := value.(string); isText && d.FullName() == fieldMask && text != "" {
			var words []string
			for path := range strings.SplitSeq(text, ",") {
				paths = append(paths, snake(path))
				words = append(words, "harnessmask"+strconv.Itoa(len(paths)-1)+"q")
			}
			return strings.Join(words, ",")
		}
		object, _ := value.(map[string]any)
		for name, v := range object {
			f := fieldOf(d, name)
			if f == nil {
				continue
			}
			list, isList := v.([]any)
			switch {
			case f.Message() == nil || f.IsMap():
			case f.IsList() && isList:
				for i := range list {
					list[i] = visit(f.Message(), list[i])
				}
			case !f.IsList():
				object[name] = visit(f.Message(), v)
			}
		}
		return value
	}
	visit(d, value)
	return paths
}

// putPaths gives the masks of a message the paths that readMasks took away.
func putPaths(m protoreflect.Message, paths []string) {
	eachMask(m, func(path string) string {
		if found := putAway.FindStringSubmatch(path); found != nil {
			if i, err := strconv.Atoi(found[1]); err == nil && i < len(paths) {
				return paths[i]
			}
		}
		return path
	})
}

// withoutMasks gives a copy of a message with a word for each path of its field masks, and the paths as JSON has them.
func withoutMasks(m proto.Message) (proto.Message, []string) {
	out, paths := proto.Clone(m), []string(nil)
	eachMask(out.ProtoReflect(), func(path string) string {
		paths = append(paths, camel(path))
		return "harnessmask" + strconv.Itoa(len(paths)-1) + "q"
	})
	return out, paths
}

// eachMask changes the paths of all field masks of a message.
func eachMask(m protoreflect.Message, change func(string) string) {
	var visit func(protoreflect.Message)
	visit = func(m protoreflect.Message) {
		if m.Descriptor().FullName() == fieldMask {
			list := m.Mutable(m.Descriptor().Fields().ByName("paths")).List()
			for i := range list.Len() {
				list.Set(i, protoreflect.ValueOfString(change(list.Get(i).String())))
			}
			return
		}
		m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			switch {
			case f.IsMap() && f.MapValue().Message() != nil:
				v.Map().Range(func(_ protoreflect.MapKey, v protoreflect.Value) bool { visit(v.Message()); return true })
			case f.IsMap() || f.Message() == nil:
			case f.IsList():
				for i := range v.List().Len() {
					visit(v.List().Get(i).Message())
				}
			default:
				visit(v.Message())
			}
			return true
		})
	}
	visit(m)
}

func putBack(v any, paths []string) any {
	switch v := v.(type) {
	case string:
		return putAway.ReplaceAllStringFunc(v, func(word string) string {
			if i, err := strconv.Atoi(putAway.FindStringSubmatch(word)[1]); err == nil && i < len(paths) {
				return paths[i]
			}
			return word
		})
	case []any:
		for i := range v {
			v[i] = putBack(v[i], paths)
		}
	case map[string]any:
		for key := range v {
			v[key] = putBack(v[key], paths)
		}
	}
	return v
}

// snake writes a path by the names of the fields. One that has them already stays as it is, which Google's servers take.
func snake(path string) string {
	var out strings.Builder
	for i := range len(path) {
		if path[i] >= 'A' && path[i] <= 'Z' {
			out.WriteByte('_')
			out.WriteByte(path[i] - 'A' + 'a')
			continue
		}
		out.WriteByte(path[i])
	}
	return out.String()
}

// camel writes a path as JSON has it, such as createTime for create_time.
func camel(path string) string {
	var out strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '_' && i+1 < len(path) && path[i+1] >= 'a' && path[i+1] <= 'z' {
			i++
			out.WriteByte(path[i] - 'a' + 'A')
			continue
		}
		out.WriteByte(path[i])
	}
	return out.String()
}

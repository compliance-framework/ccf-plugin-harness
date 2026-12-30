package conformance

import (
	"encoding"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// A client of gRPC gives messages, and a binding can put them into a list, a map or a struct of its own. protojson writes the
// messages and nothing else, and encoding/json writes everything else, but of a message the fields of its Go type.

var (
	messageType = reflect.TypeFor[proto.Message]()
	writers     = []reflect.Type{reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()}
)

// messagesIn writes a value that has messages in it as JSON. ok is false for one that has none.
func messagesIn(value any) (out any, ok bool, err error) {
	v := reflect.ValueOf(value)
	if !hasMessage(v, map[uintptr]bool{}) {
		return nil, false, nil
	}
	out, err = withMessages(v)
	return out, true, err
}

// hasMessage tells whether there is a message in a value, or the type of one in a list. seen has the pointers on the way: a
// value can lead back to itself.
func hasMessage(v reflect.Value, seen map[uintptr]bool) bool {
	if !v.IsValid() {
		return false
	}
	t := v.Type()
	if t.Implements(messageType) {
		return true
	}
	for _, writer := range writers {
		if t.Implements(writer) {
			return false
		}
	}
	switch v.Kind() {
	case reflect.Interface:
		return hasMessage(v.Elem(), seen)
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return false
		}
		seen[v.Pointer()] = true
		return hasMessage(v.Elem(), seen)
	case reflect.Slice, reflect.Array:
		if t.Elem().Implements(messageType) {
			return true
		}
		for i := range v.Len() {
			if hasMessage(v.Index(i), seen) {
				return true
			}
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			if hasMessage(v.MapIndex(key), seen) {
				return true
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if inJSON(t.Field(i)) && hasMessage(v.Field(i), seen) {
				return true
			}
		}
	}
	return false
}

// inJSON tells whether encoding/json writes a field.
func inJSON(f reflect.StructField) bool {
	return (f.IsExported() || f.Anonymous) && f.Tag.Get("json") != "-"
}

func withMessages(v reflect.Value) (any, error) {
	if !hasMessage(v, map[uintptr]bool{}) {
		if !v.IsValid() {
			return nil, nil
		}
		return written(v.Interface())
	}
	if m, is := v.Interface().(proto.Message); is {
		data, err := protojson.MarshalOptions{AllowPartial: true}.Marshal(m)
		if err != nil {
			return nil, err
		}
		return decoded(data)
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		return withMessages(v.Elem())
	case reflect.Map:
		out := map[string]any{}
		for _, key := range v.MapKeys() {
			alone := reflect.MakeMap(reflect.MapOf(v.Type().Key(), reflect.TypeFor[bool]()))
			alone.SetMapIndex(key, reflect.ValueOf(true))
			names, err := written(alone.Interface()) // the key as JSON has it
			if err != nil {
				return nil, err
			}
			for name := range names.(map[string]any) {
				if out[name], err = withMessages(v.MapIndex(key)); err != nil {
					return nil, err
				}
			}
		}
		return out, nil
	case reflect.Struct:
		return structWithMessages(v)
	}
	out := make([]any, v.Len())
	for i := range out {
		one := v.Index(i)
		if one.Kind() == reflect.Pointer && one.IsNil() {
			continue
		}
		var err error
		if out[i], err = withMessages(one); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// structWithMessages lets encoding/json write a copy of the struct without what has messages, and adds that.
func structWithMessages(v reflect.Value) (any, error) {
	plain, inside := reflect.New(v.Type()).Elem(), map[string]any{}
	plain.Set(v)
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if !inJSON(f) || !hasMessage(v.Field(i), map[uintptr]bool{}) {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous && name == "" {
			return nil, ownError(fmt.Sprintf("%s embeds %s, which has messages: give the message or a list of messages, or a struct that has them in fields with names", v.Type(), f.Type))
		}
		if name == "" {
			name = f.Name
		}
		if f := v.Field(i); f.Kind() == reflect.Pointer && f.IsNil() || f.Kind() == reflect.Slice && f.Len() == 0 {
			continue // there is no message to write
		}
		var err error
		if inside[name], err = withMessages(v.Field(i)); err != nil {
			return nil, err
		}
		plain.Field(i).SetZero()
	}
	out, err := written(plain.Interface())
	if err != nil {
		return nil, err
	}
	object, isObject := out.(map[string]any)
	if !isObject {
		return out, nil
	}
	for name, value := range inside {
		object[name] = value
	}
	return object, nil
}

// written is a value as encoding/json writes it.
func written(v any) (any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return decoded(data)
}

// each is what the messages of a stream have beside their objects, for one object after the other.
type each []level

// eachOf gives the objects that the messages of a stream have at a place, and what stands beside each one in its message.
// reason says which message has none. A message that has something at one of the places in others is of another kind, and is
// left out.
func eachOf(messages []any, pointer string, others ...string) (items []any, beside each, reason string) {
	for i, m := range messages {
		if kindOf(m, others) != "" {
			continue
		}
		var own []any
		switch inside := at(m, pointer).(type) {
		case []any:
			own = inside
		case map[string]any:
			own = []any{inside}
		}
		if len(own) == 0 {
			return nil, nil, fmt.Sprintf("message %d of the stream has nothing at %s, and every message has to have an object there", i+1, pointer)
		}
		for _, item := range own {
			items, beside = append(items, item), append(beside, without(m, pointer))
		}
	}
	return items, beside, ""
}

// kindOf gives the first of some places that a message has something at.
func kindOf(message any, places []string) string {
	for _, place := range places {
		i := strings.LastIndex(place, "/")
		around := message
		if i > 0 {
			around = at(message, place[:i])
		}
		if in, ok := around.(map[string]any); ok {
			if _, there := in[oas.Unescape(place[i+1:])]; there { // null is a value too
				return place
			}
		}
	}
	return ""
}

// otherKinds says how many messages of a stream were left out, and of which kinds they are.
func otherKinds(body any, pointer string, others []string) string {
	messages, _ := body.([]any)
	count, all := map[string]int{}, 0
	for _, m := range messages {
		if kind := kindOf(m, others); kind != "" {
			count[kind], all = count[kind]+1, all+1
		}
	}
	if all == 0 {
		return ""
	}
	var kinds []string
	for _, kind := range slices.Sorted(maps.Keys(count)) {
		kinds = append(kinds, fmt.Sprintf("%s (%d)", kind, count[kind]))
	}
	return fmt.Sprintf("messages of the stream that are of another kind than %s, and were not compared: %s", pointer, strings.Join(kinds, ", "))
}

// compareEach holds each object together with what its message has beside it. want has the stored objects, and keys theirs.
// fields names what is compared, by paths such as *.time, with a value for each key. A key that is left out is of an
// object that does not have the field. A message of protobuf has no null, so there a null says the same, which isProto tells.
func (o *outcome) compareEach(want []any, keys []string, items []any, beside each, fields map[string]any, key []string, isProto bool) string {
	if reason := sameObjects(want, items, key, o.known); reason != "" {
		return reason
	}
	compared := slices.Sorted(maps.Keys(fields))
	values := map[string]map[string]any{}
	for _, name := range compared {
		if !strings.HasPrefix(name, "*.") {
			return "/" + name + " is not as expect has it"
		}
		of, ok := fields[name].(map[string]any)
		if !ok {
			return "expect: " + name + " under fields has to have a value for each object, by its key"
		}
		for _, key := range slices.Sorted(maps.Keys(of)) {
			if !slices.Contains(keys, key) {
				return fmt.Sprintf("expect: %s under fields has a value for %s, which is no object of the answer. A key is written as in a scenario: that of an object with a parent has the parent's before it, as PARENT/KEY", name, said.Value(key))
			}
		}
		values[name] = of
	}
	// differs says of the first field that an object of the answer has otherwise than fields says for a key.
	differs := func(i int, key string) string {
		left := maps.Clone(beside[i])
		for _, name := range compared {
			value, there := take(left, strings.TrimPrefix(name, "*."))
			switch want, isNamed := values[name][key]; {
			case !isNamed && there:
				return fmt.Sprintf("expect: %s under fields has no value for %s, and that object has the field beside it: only one that does not have it is left out", name, said.Value(key))
			case isNamed && (!there && !isProto || !equalValue(value, want)):
				return "what stands beside an object in its message is not as expect has it: /" + name
			}
		}
		return ""
	}
	taken := map[int]bool{}
	for w, key := range keys {
		wrong, found := "", false
		for i, item := range items {
			if taken[i] || !equalValue(want[w], item) {
				continue
			}
			if wrong = differs(i, key); wrong == "" {
				taken[i], found = true, true
				break
			}
		}
		if !found {
			return wrong
		}
	}
	for _, of := range beside {
		left := maps.Clone(of)
		for _, name := range compared {
			take(left, strings.TrimPrefix(name, "*."))
		}
		left.each("*.", o.unseen)
	}
	return ""
}

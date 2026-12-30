package protobuf

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/reflect/protoreflect"
)

const anyMessage = "google.protobuf.Any"

// legible writes the fields of type bytes in the JSON of a message as what they hold. In base64 nobody would find a
// credential, neither who reads a report nor what takes credentials out of it. JSON that does not fit the message is
// followed as far as it does. What the fields hold goes to held.
func (c *Codec) legible(d protoreflect.MessageDescriptor, v any) any {
	object, isObject := v.(map[string]any)
	switch text, isText := v.(string); {
	case d.FullName() == "google.protobuf.BytesValue" && isText:
		return c.plainBytes(text)
	case d.FullName() == anyMessage:
		return c.legibleAny(v)
	case !isObject || ownJSON(d):
		return v
	}
	for name, value := range object {
		f := fieldOf(d, name)
		if f == nil {
			continue
		}
		entries, isMap := value.(map[string]any)
		list, isList := value.([]any)
		switch {
		case f.IsMap() && isMap:
			for key := range entries {
				entries[key] = c.legibleField(f.MapValue(), entries[key])
			}
		case f.IsList() && isList:
			for i := range list {
				list[i] = c.legibleField(f, list[i])
			}
		default:
			object[name] = c.legibleField(f, value)
		}
	}
	return v
}

func (c *Codec) legibleField(f protoreflect.FieldDescriptor, v any) any {
	if text, isText := v.(string); isText && f.Kind() == protoreflect.BytesKind {
		return c.plainBytes(text)
	}
	if f.Message() != nil {
		return c.legible(f.Message(), v)
	}
	return v
}

// legibleAny reads what has its type beside it. What nobody knows stays as it is.
func (c *Codec) legibleAny(v any) any {
	object, _ := v.(map[string]any)
	url, _ := object["@type"].(string)
	kind, err := c.types.FindMessageByURL(url)
	if err != nil {
		return v
	}
	if d := kind.Descriptor(); ownJSON(d) {
		object["value"] = c.legible(d, object["value"])
	} else {
		c.legible(d, object)
	}
	return v
}

// legibleError does it for the details of an error in the form that it has over REST.
func (c *Codec) legibleError(v any) any {
	whole, _ := v.(map[string]any)
	body, _ := whole["error"].(map[string]any)
	details, _ := body["details"].([]any)
	for _, one := range details {
		c.legibleAny(one)
	}
	return v
}

// plainBytes reads base64 in each of the ways that protobuf takes. What is none is what somebody sent, and stays.
func (c *Codec) plainBytes(text string) string {
	data, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(text, "=")))
	if err != nil {
		return text
	}
	if c.held != nil {
		*c.held = append(*c.held, string(data))
	}
	if !utf8.Valid(data) || strings.ContainsFunc(string(data), func(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune("\t\n\r", r) }) {
		return fmt.Sprintf("[%d bytes that are no text]", len(data))
	}
	return string(data)
}

// holding is a codec that puts what the fields of type bytes hold into a list, when legible reads them; nil: nowhere.
func (c *Codec) holding(list *[]string) *Codec {
	own := *c
	own.held = list
	return &own
}

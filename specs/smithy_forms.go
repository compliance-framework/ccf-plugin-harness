package specs

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// The JSON forms that the parts of a model have. What has another one is refused: to read it as if it was not there
// would call two models equal that are not. A message about it has the id of the shape and nothing else of the file.

// form tells whether a value has a form.
type form func(any) bool

func isText(v any) bool { _, ok := v.(string); return ok }

func isNumber(v any) bool { _, ok := v.(json.Number); return ok }

func isTextOrNumber(v any) bool { return isText(v) || isNumber(v) }

func listOf(of form) form {
	return func(v any) bool {
		list, ok := v.([]any)
		return ok && !slices.ContainsFunc(list, func(one any) bool { return !of(one) })
	}
}

// mapOf is an object whose keys have any name.
func mapOf(of form) form {
	return func(v any) bool {
		m, ok := v.(map[string]any)
		for _, one := range m {
			ok = ok && of(one)
		}
		return ok
	}
}

// objectOf is an object with these keys, those that it has to have among them. What else it has is not looked at.
func objectOf(keys map[string]form, must ...string) form {
	return func(v any) bool {
		m, ok := v.(map[string]any)
		for key, of := range keys {
			value, there := m[key]
			ok = ok && (there && of(value) || !there && !slices.Contains(must, key))
		}
		return ok
	}
}

var (
	isObject = objectOf(nil)
	isRef    = objectOf(map[string]form{"target": isText}, "target")
	isMember = objectOf(map[string]form{"target": isText, "traits": isObject})
)

// shapeForms are the keys of a shape.
var shapeForms = map[string]form{
	"type": isText, "traits": isObject, "mixins": listOf(isRef), "members": mapOf(isMember), "member": isMember, "key": isMember, "value": isMember,
	"input": isRef, "output": isRef, "errors": listOf(isRef), "version": isText, "rename": mapOf(isText), "identifiers": isObject, "properties": isObject,
	"create": isRef, "put": isRef, "read": isRef, "update": isRef, "delete": isRef, "list": isRef,
	"operations": listOf(isRef), "collectionOperations": listOf(isRef), "resources": listOf(isRef),
}

// traitForms are the traits of which something is read. Any other is compared as it stands, or not at all.
var traitForms = withForms(map[string]form{
	core + "documentation":                    isText,
	core + "enum":                             listOf(objectOf(map[string]form{"value": isText}, "value")),
	core + "enumValue":                        isTextOrNumber,
	core + "http":                             objectOf(map[string]form{"method": isText, "uri": isText, "code": isNumber}, "method", "uri"),
	core + "mixin":                            objectOf(map[string]form{"localTraits": listOf(isText)}),
	core + "length":                           isRange,
	core + "range":                            isRange,
	core + "httpError":                        isNumber,
	core + "paginated":                        objectOf(map[string]form{"inputToken": isText, "outputToken": isText, "items": isText, "pageSize": isText}),
	core + "auth":                             listOf(isText),
	core + "endpoint":                         objectOf(map[string]form{"hostPrefix": isText}, "hostPrefix"),
	"aws.api#service":                         objectOf(map[string]form{"endpointPrefix": isText, "arnNamespace": isText}),
	"aws.iam#iamAction":                       objectOf(map[string]form{"name": isText, "requiredActions": listOf(isText)}),
	"aws.iam#actionName":                      isText,
	"aws.iam#requiredActions":                 listOf(isText),
	"aws.auth#unsignedPayload":                isObject,
	"aws.auth#sigv4":                          isObject,
	"aws.auth#sigv4a":                         isObject,
	"aws.auth#cognitoUserPools":               isObject,
	"aws.api#clientEndpointDiscovery":         isObject,
	"aws.api#clientDiscoveredEndpoint":        isObject,
	"aws.protocols#httpChecksum":              isObject,
	"aws.protocols#awsJson1_0":                isObject,
	"aws.protocols#awsJson1_1":                isObject,
	"aws.protocols#awsQuery":                  isObject,
	"aws.protocols#awsQueryCompatible":        isObject,
	"aws.protocols#ec2Query":                  isObject,
	"aws.protocols#restJson1":                 isObject,
	"aws.protocols#restXml":                   isObject,
	"smithy.protocols#rpcv2Cbor":              isObject,
	core + "xmlNamespace":                     objectOf(map[string]form{"uri": isText, "prefix": isText}, "uri"),
	"aws.protocols#awsQueryError":             objectOf(map[string]form{"code": isText, "httpResponseCode": isNumber}, "code", "httpResponseCode"),
	"aws.protocols#ec2QueryName":              isText,
	"aws.customizations#s3UnwrappedXmlOutput": isObject,
}, map[string]form{ // a trait that says all by being there is an empty object
	"required": isObject, "sensitive": isObject, "uniqueItems": isObject, "sparse": isObject, "httpLabel": isObject, "httpPayload": isObject,
	"httpQueryParams": isObject, "httpResponseCode": isObject, "hostLabel": isObject, "eventHeader": isObject, "eventPayload": isObject,
	"requiresLength": isObject, "streaming": isObject, "xmlAttribute": isObject, "xmlFlattened": isObject,
	"optionalAuth": isObject, "httpChecksumRequired": isObject, "requestCompression": isObject,
	"httpBasicAuth": isObject, "httpDigestAuth": isObject, "httpBearerAuth": isObject, "httpApiKeyAuth": isObject,
	"httpHeader": isText, "httpPrefixHeaders": isText, "httpQuery": isText, "jsonName": isText, "mediaType": isText, "timestampFormat": isText,
	"xmlName": isText, "pattern": isText, "error": isText,
})

var isRange = objectOf(map[string]form{"min": isNumber, "max": isNumber})

// withForms adds traits of the language itself.
func withForms(all, ofCore map[string]form) map[string]form {
	for name, of := range ofCore {
		all[core+name] = of
	}
	return all
}

// checkForm checks a shape, or an apply statement, as the document has it.
func checkForm(id string, v any) error {
	if !strings.Contains(id, "#") {
		return fmt.Errorf("the shape %s has no namespace", short(id))
	}
	s, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("%s has the wrong form", id)
	}
	for _, key := range slices.Sorted(maps.Keys(s)) {
		if of := shapeForms[key]; of != nil && !of(s[key]) {
			return fmt.Errorf("%s: %s has the wrong form", id, key)
		}
	}
	holders := []map[string]any{s}
	for _, member := range parts(s) {
		holders = append(holders, member)
	}
	var wrong []string
	for _, holder := range holders {
		for name, value := range sayings(holder) {
			if of := traitForms[name]; of != nil && !of(value) {
				wrong = append(wrong, name)
			}
			if value == nil && name != core+"default" { // which null takes away
				return fmt.Errorf("%s: a trait or a key without a value", id)
			}
		}
	}
	if len(wrong) > 0 {
		return fmt.Errorf("%s: the trait %s has the wrong form", id, slices.Min(wrong))
	}
	return nil
}

// checkKeys checks that a shape, flattened, has the keys of its kind and none of another one.
func checkKeys(id, kind string, flat map[string]any) error {
	keys := smithyKinds[kind]
	for _, key := range slices.Sorted(maps.Keys(flat)) {
		if shapeForms[key] != nil && key != "type" && key != "traits" && !slices.Contains(keys, key) {
			return fmt.Errorf("%s: a %s has no %s", id, kind, key)
		}
	}
	for _, key := range []string{"member", "key", "value"} {
		if slices.Contains(keys, key) && flat[key] == nil {
			return fmt.Errorf("%s: a %s has a %s", id, kind, key)
		}
	}
	return nil
}

// maxMixed is how many members, traits and references all the mixins of a model may add to its shapes. It is far above
// the largest model of AWS, which has 15,000 members, and keeps what a small file can grow to within 200 MB.
const maxMixed = 200_000

var errMixed = errors.New("its mixins add too much to its shapes for harness to read it")

// sizeOf counts what a shape gives to one that mixes it in.
func sizeOf(flat map[string]any) int {
	n := 1 + len(sayings(flat))
	for _, member := range parts(flat) {
		n += 1 + len(sayings(member))
	}
	for key, value := range flat {
		switch value := value.(type) {
		case []any:
			n += len(value)
		case map[string]any:
			if key != "members" && key != "traits" {
				n += len(value)
			}
		}
	}
	return n
}

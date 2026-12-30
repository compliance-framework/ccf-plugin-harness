package specs

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// small makes a model of a few shapes, whose namespace is a.
func small(shapes string) string { return `{"smithy": "2.0", "shapes": {` + shapes + `}}` }

const (
	smallService = `"a#S": {"type": "service", "version": "1", "operations": [{"target": "a#Get"}]}`
	smallGet     = `"a#Get": {"type": "operation", "input": {"target": "smithy.api#Unit"}, "output": {"target": "smithy.api#Unit"}}`
)

func model(t *testing.T, text string) *smithy {
	t.Helper()
	v, err := readVersion([]byte(text))
	m, ok := v.(*smithy)
	if err != nil || !ok {
		t.Fatalf("%v, %T", err, v)
	}
	return m
}

func TestOperationsOfAWSModels(t *testing.T) {
	for file, want := range map[string]struct {
		version string
		list    map[string]contract.SpecOperation
	}{
		"ecr": {"2015-09-21", map[string]contract.SpecOperation{
			"DescribeRepositories": {ID: "DescribeRepositories", Summary: " Describes image repositories in a registry. "},
			"ListImages":           {ID: "ListImages", Summary: " Lists all the image IDs for the specified repository. "},
		}},
		"iam": {"2010-05-08", map[string]contract.SpecOperation{
			"GetAccountPasswordPolicy": {ID: "GetAccountPasswordPolicy", Summary: " Retrieves the password policy for the Amazon Web Services account. "},
			"GetUser":                  {ID: "GetUser", Summary: " Retrieves information about the specified IAM user, including the user's creation\n            date, path, unique ID, and ARN. "},
			"ListUsers":                {ID: "ListUsers", Summary: " Lists the IAM users that have the specified path prefix. "},
		}},
		"lambda": {"2015-03-31", map[string]contract.SpecOperation{ // which a resource of the service has
			"GetFunctionUrlConfig":   {ID: "GetFunctionUrlConfig", Method: "GET", Path: "/2021-10-31/functions/{FunctionName}/url", Summary: " Returns details about a Lambda function URL. "},
			"ListFunctionUrlConfigs": {ID: "ListFunctionUrlConfigs", Method: "GET", Path: "/2021-10-31/functions/{FunctionName}/urls", Summary: " Returns a list of Lambda function URLs for the specified function. "},
		}},
	} {
		m := model(t, string(testdata(t, "aws/"+file+".json")))
		if got := m.list(); m.version("") != want.version || m.version("x") != "x" || m.format() != "smithy" || !reflect.DeepEqual(got, want.list) {
			t.Errorf("%s: got %s, %+v", file, m.version(""), got)
		}
	}
}

// Resources have resources, and nothing keeps one from being in itself.
func TestOperationsOfResources(t *testing.T) {
	m := model(t, small(`"a#S": {"type": "service", "resources": [{"target": "a#R"}]}, "a#R": {"type": "resource", "resources": [{"target": "a#Q"}], "read": {"target": "a#Get"}},
		"a#Q": {"type": "resource", "resources": [{"target": "a#R"}], "collectionOperations": [{"target": "a#Other"}]}, "a#Other": {"type": "operation"}, "a#Alone": {"type": "operation"}, `+smallGet))
	if got := keys(m.operations, nil); !slices.Equal(got, []string{"Get", "Other"}) {
		t.Errorf("got %v", got)
	}
}

func TestDiffOfTheOperationsOfAModel(t *testing.T) {
	before := string(testdata(t, "aws/lambda.json"))
	after := strings.ReplaceAll(strings.Replace(before, `{FunctionName}/urls`, `{FunctionName}/all`, 1), "GetFunctionUrlConfig\"", "ReadFunctionUrlConfig\"")
	d, err := Diff(Version{Data: []byte(before)}, Version{Name: "2", Data: []byte(after)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(list []contract.SpecOperation) (out []string) {
		for _, op := range list {
			out = append(out, op.ID+" "+op.Method+" "+op.Path)
		}
		return out
	}
	const at = " GET /2021-10-31/functions/{FunctionName}/"
	if !d.Changed || d.From.Version != "2015-03-31" || d.To.Version != "2" || !slices.Equal(ids(d.Added), []string{"ListFunctionUrlConfigs" + at + "all", "ReadFunctionUrlConfig" + at + "url"}) ||
		!slices.Equal(ids(d.Removed), []string{"GetFunctionUrlConfig" + at + "url", "ListFunctionUrlConfigs" + at + "urls"}) || d.Added[1].Summary != "Returns details about a Lambda function URL." {
		t.Errorf("got %+v", d)
	}
	if _, err := Diff(Version{Data: []byte(older)}, Version{Data: []byte(before)}, nil); err == nil || !strings.Contains(err.Error(), "has the format smithy, and the older one openapi") {
		t.Errorf("another format: %v", err)
	}
}

// What a shape gets from its mixins and from apply statements is as if it had said it itself.
func TestMixinsAndAppliedTraits(t *testing.T) {
	mixed := model(t, small(smallService+`,
		"a#Get": {"type": "operation", "mixins": [{"target": "a#Fails"}], "input": {"target": "a#In"}, "output": {"target": "a#L"}, "errors": [{"target": "a#E2"}]},
		"a#Fails": {"type": "operation", "errors": [{"target": "a#E1"}], "traits": {"smithy.api#mixin": {}}},
		"a#E1": {"type": "structure", "traits": {"smithy.api#error": "client"}},
		"a#E2": {"type": "structure", "traits": {"smithy.api#error": "server"}},
		"a#Base": {"type": "structure", "members": {"id": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}}},
			"traits": {"smithy.api#mixin": {}, "smithy.api#title": "base"}},
		"a#Page": {"type": "structure", "mixins": [{"target": "a#Base"}], "members": {"next": {"target": "smithy.api#String"}},
			"traits": {"smithy.api#mixin": {"localTraits": ["smithy.api#sensitive"]}, "smithy.api#sensitive": {}, "smithy.api#internal": {}}},
		"a#Page$next": {"type": "apply", "traits": {"smithy.api#httpQuery": "n"}},
		"a#In": {"type": "structure", "mixins": [{"target": "a#Page"}], "members": {"own": {"target": "smithy.api#Integer"}}, "traits": {"smithy.api#title": "in"}},
		"a#In$id": {"type": "apply", "traits": {"smithy.api#httpLabel": {}}},
		"a#L": {"type": "list", "member": {"target": "smithy.api#String"}},
		"a#L$member": {"type": "apply", "traits": {"smithy.api#xmlName": "item"}}`))
	want := model(t, small(smallService+`,
		"a#Get": {"type": "operation", "input": {"target": "a#In"}, "output": {"target": "a#L"}, "errors": [{"target": "a#E1"}, {"target": "a#E2"}]},
		"a#E1": {"type": "structure", "traits": {"smithy.api#error": "client"}},
		"a#E2": {"type": "structure", "traits": {"smithy.api#error": "server"}},
		"a#In": {"type": "structure", "traits": {"smithy.api#title": "in", "smithy.api#internal": {}}, "members": {"own": {"target": "smithy.api#Integer"},
			"id": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}, "smithy.api#httpLabel": {}}}, "next": {"target": "smithy.api#String", "traits": {"smithy.api#httpQuery": "n"}}}},
		"a#L": {"type": "list", "member": {"target": "smithy.api#String", "traits": {"smithy.api#xmlName": "item"}}}`))
	for _, id := range []string{"a#In", "a#L"} {
		if got, want := mixed.shapes[id], want.shapes[id]; !reflect.DeepEqual(got.traits, want.traits) || !reflect.DeepEqual(got.members, want.members) {
			t.Errorf("%s:\n got %+v\nwant %+v", id, got, want)
		}
	}
	if got := targets(mixed.operations["Get"].flat["errors"]); !slices.Equal(got, []string{"a#E1", "a#E2"}) {
		t.Errorf("got the errors %v", got)
	}
	if base := mixed.shapes["a#Base"]; len(base.members) != 1 || base.members["id"].traits["smithy.api#httpLabel"] != nil {
		t.Errorf("the mixin has changed: %+v", base)
	}
}

func TestValuesOfAnEnum(t *testing.T) {
	m := model(t, small(smallService+","+smallGet+`,
		"a#New": {"type": "enum", "members": {"A": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "a"}}, "b": {"target": "smithy.api#Unit"}}},
		"a#Old": {"type": "string", "traits": {"smithy.api#enum": [{"name": "A", "value": "a"}, {"value": "b"}]}},
		"a#Number": {"type": "intEnum", "members": {"A": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": 1}}}},
		"a#Set": {"type": "set", "member": {"target": "smithy.api#String"}}`))
	for id, want := range map[string]struct {
		kind   string
		values []string
	}{"a#New": {"string", []string{"a", "b"}}, "a#Old": {"string", []string{"a", "b"}}, "a#Number": {"integer", []string{"1"}}, "a#Set": {"list", nil}} {
		s := m.shapes[id]
		if got := keys(s.values, nil); s.kind != want.kind || !slices.Equal(got, want.values) || (s.values == nil) != (want.values == nil) || s.traits["smithy.api#enum"] != nil {
			t.Errorf("%s: got %+v", id, s)
		}
	}
	if m.shapes["a#Set"].traits["smithy.api#uniqueItems"] == nil {
		t.Error("a set can hold a thing twice")
	}
}

func TestModelsThatAreRefused(t *testing.T) {
	for name, tc := range map[string][2]string{
		"another version of the language":  {strings.Replace(small(smallService+","+smallGet), "2.0", "1.0", 1), "a Smithy model of version 1.0, and harness reads version 2"},
		"no service":                       {small(smallGet), "the model has no service"},
		"two services":                     {small(smallService + "," + strings.Replace(smallService, "a#S", "a#S2", 1) + "," + smallGet), "more than one service"},
		"no operation":                     {small(`"a#S": {"type": "service"}`), "has no operation"},
		"an operation that is not there":   {small(smallService), `a#S refers to "a#Get", which is not in the model`},
		"an operation that is none":        {small(smallService + `, "a#Get": {"type": "string"}`), "a#Get is no operation"},
		"two operations of one name":       {small(smallGet + "," + strings.Replace(smallGet, "a#", "b#", 1) + `, "a#S": {"type": "service", "operations": [{"target": "a#Get"}, {"target": "b#Get"}]}`), "two operations with the name Get"},
		"a member of nothing":              {small(smallService + "," + smallGet + `, "a#T": {"type": "structure", "members": {"x": {"target": "a#None"}}}`), `a#T refers to "a#None"`},
		"a member without a target":        {small(smallService + "," + smallGet + `, "a#T": {"type": "structure", "members": {"x": {}}}`), `a#T refers to ""`},
		"an unknown shape of the language": {small(smallService + "," + smallGet + `, "a#T": {"type": "list", "member": {"target": "smithy.api#Someday"}}`), `a#T refers to "smithy.api#Someday"`},
		"an unknown type without an end":   {small(smallService + "," + smallGet + `, "a#T": {"type": "` + strings.Repeat("x", 5000) + `"}`), "a#T has the type \"" + strings.Repeat("x", 200) + "...\", which harness does not know"},
		"an unknown type":                  {small(smallService + "," + smallGet + `, "a#T": {"type": "someday"}`), `a#T has the type "someday", which harness does not know`},
		"a mixin that is not there":        {small(smallService + "," + smallGet + `, "a#T": {"type": "structure", "mixins": [{"target": "a#None"}]}`), "a#None is not in the model"},
		"a mixin of itself":                {small(smallService + "," + smallGet + `, "a#T": {"type": "structure", "mixins": [{"target": "a#T"}]}`), "a#T is a mixin of itself"},
		"traits for nothing":               {small(smallService + "," + smallGet + `, "a#T$x": {"type": "apply", "traits": {}}`), "a#T$x is given traits, and is not in the model"},
	} {
		_, err := Diff(Version{Data: []byte(small(smallService + "," + smallGet))}, Version{Data: []byte(tc[0])}, nil)
		if _, ok := errors.AsType[*UnreadableError](err); !ok || !strings.HasPrefix(err.Error(), "the newer version: ") || !strings.Contains(err.Error(), tc[1]) {
			t.Errorf("%s: got %v, want %q", name, err, tc[1])
		}
	}
	// Nothing but the comparison reads a model.
	if _, err := Derive([]byte(small(smallService+","+smallGet)), nil, ""); err == nil || !strings.Contains(err.Error(), "harness spec diff compares two versions of one, and nothing else reads it yet") {
		t.Errorf("got %v", err)
	}
}

// What has another JSON form than the language gives it is refused, and never passed over. The message has the id of
// the shape and nothing else of the file.
func TestModelsOfAWrongForm(t *testing.T) {
	const secret = "s3cret"
	get := func(keys string) string { return smallService + `, "a#Get": {"type": "operation"` + keys + `}` }
	shape := func(text string) string { return smallService + "," + smallGet + `, "a#T": ` + text }
	member := func(text string) string { return shape(`{"type": "structure", "members": {"s3cret": ` + text + `}}`) }
	for name, tc := range map[string][2]string{
		"no object of shapes":           {`{"smithy": "2.0", "shapes": ["s3cret"]}`, "the shapes have the wrong form"},
		"a version that is no text":     {`{"smithy": {"s3cret": 2}, "shapes": {}}`, "a version of the wrong form"},
		"a shape that is no object":     {small(shape(`"s3cret"`)), "a#T has the wrong form"},
		"an id without a namespace":     {small(smallService + "," + smallGet + `, "T": {"type": "string"}`), "T has no namespace"},
		"a type that is no text":        {small(shape(`{"type": ["s3cret"]}`)), "a#T: type has the wrong form"},
		"errors that are a text":        {small(get(`, "errors": "s3cret"`)), "a#Get: errors has the wrong form"},
		"errors that are texts":         {small(get(`, "errors": ["s3cret"]`)), "a#Get: errors has the wrong form"},
		"errors that are an object":     {small(get(`, "errors": {"target": "s3cret"}`)), "a#Get: errors has the wrong form"},
		"an error of two targets":       {small(get(`, "errors": [{"target": ["s3cret"]}]`)), "a#Get: errors has the wrong form"},
		"an output that is a text":      {small(get(`, "output": "s3cret"`)), "a#Get: output has the wrong form"},
		"an output that is a list":      {small(get(`, "output": [{"target": "s3cret"}]`)), "a#Get: output has the wrong form"},
		"an input that is null":         {small(get(`, "input": null`)), "a#Get: input has the wrong form"},
		"an operation that is a text":   {small(strings.Replace(smallService, `"}]`, `"}, "s3cret"]`, 1) + "," + smallGet), "a#S: operations has the wrong form"},
		"a resource that is a text":     {small(strings.Replace(smallService, `"version"`, `"resources": ["s3cret"], "version"`, 1) + "," + smallGet), "a#S: resources has the wrong form"},
		"a version of a service":        {small(strings.Replace(smallService, `"1"`, `{"s3cret": 1}`, 1) + "," + smallGet), "a#S: version has the wrong form"},
		"names that are no texts":       {small(strings.Replace(smallService, `"version"`, `"rename": {"s3cret": 1}, "version"`, 1) + "," + smallGet), "a#S: rename has the wrong form"},
		"mixins that are texts":         {small(shape(`{"type": "structure", "mixins": ["s3cret"]}`)), "a#T: mixins has the wrong form"},
		"members that are a list":       {small(shape(`{"type": "structure", "members": ["s3cret"]}`)), "a#T: members has the wrong form"},
		"a member that is a text":       {small(member(`"s3cret"`)), "a#T: members has the wrong form"},
		"a target that is a list":       {small(member(`{"target": ["s3cret"]}`)), "a#T: members has the wrong form"},
		"traits of a member, as a list": {small(member(`{"target": "smithy.api#String", "traits": ["s3cret"]}`)), "a#T: members has the wrong form"},
		"traits that are a text":        {small(shape(`{"type": "string", "traits": "s3cret"}`)), "a#T: traits has the wrong form"},
		"traits given as a list":        {small(shape(`{"type": "list", "member": {"target": "smithy.api#String"}}, "a#T$member": {"type": "apply", "traits": ["s3cret"]}`)), "a#T$member: traits has the wrong form"},
		"a trait that is null":          {small(member(`{"target": "smithy.api#String", "traits": {"smithy.api#required": null}}`)), "a#T: a trait or a key without a value"},
		"an unknown key that is null":   {small(shape(`{"type": "string", "s3cret": null}`)), "a#T: a trait or a key without a value"},
		"an unknown key of a member":    {small(member(`{"target": "smithy.api#String", "s3cret": null}`)), "a#T: a trait or a key without a value"},
		"a list of nothing":             {small(shape(`{"type": "list"}`)), "a#T: a list has a member"},
		"a map without a key":           {small(shape(`{"type": "map", "value": {"target": "smithy.api#String"}}`)), "a#T: a map has a key"},
		"a key of another type":         {small(shape(`{"type": "string", "members": {}}`)), "a#T: a string has no members"},
		"an address that is a text":     {small(get(`, "traits": {"smithy.api#http": "s3cret"}`)), "a#Get: the trait smithy.api#http has the wrong form"},
		"an address without a path":     {small(get(`, "traits": {"smithy.api#http": {"method": "GET"}}`)), "a#Get: the trait smithy.api#http has the wrong form"},
		"a path that is a number":       {small(get(`, "traits": {"smithy.api#http": {"method": "GET", "uri": 1}}`)), "a#Get: the trait smithy.api#http has the wrong form"},
		"a status that is a text":       {small(get(`, "traits": {"smithy.api#http": {"method": "GET", "uri": "/", "code": "s3cret"}}`)), "a#Get: the trait smithy.api#http has the wrong form"},
		"words that are a list":         {small(get(`, "traits": {"smithy.api#documentation": ["s3cret"]}`)), "a#Get: the trait smithy.api#documentation has the wrong form"},
		"values that are texts":         {small(shape(`{"type": "string", "traits": {"smithy.api#enum": ["s3cret"]}}`)), "a#T: the trait smithy.api#enum has the wrong form"},
		"a value that is an object":     {small(shape(`{"type": "enum", "members": {"A": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": {"s3cret": 1}}}}}`)), "a#T: the trait smithy.api#enumValue has the wrong form"},
		"a mixin's own traits":          {small(shape(`{"type": "string", "traits": {"smithy.api#mixin": {"localTraits": "s3cret"}}}`)), "a#T: the trait smithy.api#mixin has the wrong form"},
	} {
		_, err := Diff(Version{Data: []byte(small(smallService + "," + smallGet))}, Version{Data: []byte(tc[0])}, nil)
		if _, ok := errors.AsType[*UnreadableError](err); !ok || !strings.HasSuffix(err.Error(), tc[1]) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: got %v, want %q", name, err, tc[1])
		}
	}
	// Null is a default that a member has, namely none.
	model(t, small(member(`{"target": "smithy.api#String", "traits": {"smithy.api#default": null}}`)))
}

// ladder is a model whose mixins lead to one error in ever more ways: 2 to the power of nearly every step.
func ladder(steps int) string {
	b := smallService + `, "a#Get": {"type": "operation", "mixins": [{"target": "a#M` + fmt.Sprint(steps) + `"}]}, "a#E": {"type": "structure"},
		"a#M0": {"type": "operation", "errors": [{"target": "a#E"}]}, "a#N0": {"type": "operation", "errors": [{"target": "a#E"}]}`
	for i := 1; i <= steps; i++ {
		b += fmt.Sprintf(`, "a#M%d": {"type": "operation", "mixins": [{"target": "a#M%d"}, {"target": "a#N%d"}]}, "a#N%d": {"type": "operation", "mixins": [{"target": "a#M%d"}]}`, i, i-1, i-1, i, i-1)
	}
	return small(b)
}

func TestMixinsThatAreReachedInManyWays(t *testing.T) {
	for _, steps := range []int{3, 20, 40} {
		m := model(t, ladder(steps))
		if got := targets(m.operations["Get"].flat["errors"]); !slices.Equal(got, []string{"a#E"}) {
			t.Fatalf("%d steps give %d errors", steps, len(got))
		}
		if m.mixed > 20*steps {
			t.Errorf("%d steps add %d things", steps, m.mixed)
		}
	}
	// Each shape of a chain has all that the ones before it have, and so a small file is a large model.
	chain := smallService + "," + smallGet + `, "a#T0": {"type": "structure"}`
	for i := 1; i <= 1000; i++ {
		chain += fmt.Sprintf(`, "a#T%d": {"type": "structure", "mixins": [{"target": "a#T%d"}], "members": {"m%d": {"target": "smithy.api#String"}}}`, i, i-1, i)
	}
	_, err := Diff(Version{Data: []byte(small(smallService + "," + smallGet))}, Version{Data: []byte(small(chain))}, nil)
	if _, ok := errors.AsType[*UnreadableError](err); !ok || !errors.Is(err, errMixed) {
		t.Errorf("got %v", err)
	}
}

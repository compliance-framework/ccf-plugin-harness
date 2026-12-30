package specs

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// edit changes a model of the test data. Each edit is the name of a shape, the keys below it, and the new value as JSON:
// "GetUser|errors = []". Without a value the key goes. In a value, # stands for the namespace.
func edit(t *testing.T, data []byte, edits ...string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	shapes := object(doc["shapes"])
	space := ""
	for id := range shapes {
		space, _, _ = strings.Cut(id, "#")
	}
	for _, e := range edits {
		where, text, _ := strings.Cut(e, " = ")
		steps := strings.Split(where, "|")
		steps[0] = space + "#" + steps[0]
		at := shapes
		for _, step := range steps[:len(steps)-1] {
			if at[step] == nil && step == "traits" {
				at[step] = map[string]any{}
			}
			if at = object(at[step]); at == nil {
				t.Fatalf("%s: there is no %s", e, step)
			}
		}
		last := steps[len(steps)-1]
		if text == "" {
			if at[last] == nil {
				t.Fatalf("%s: there is no such key", e)
			}
			delete(at, last)
			continue
		}
		var value any
		if err := json.Unmarshal([]byte(strings.ReplaceAll(text, `"#`, `"`+space+"#")), &value); err != nil {
			t.Fatalf("%s: %v", e, err)
		}
		if reflect.DeepEqual(at[last], value) {
			t.Fatalf("%s: it is so already", e)
		}
		at[last] = value
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type modelCase struct {
	what       string
	edits      []string
	there, bck string // op change at breaking, for each change
}

const api = "smithy.api#"

func aText(more string) string { return `{"target": "smithy.api#String"` + more + `}` }

// The three services speak JSON, the query protocol of AWS and REST. Every case is compared in both directions.
var modelCases = map[string]struct {
	scope []string
	cases []modelCase
}{
	"ecr": {[]string{"ListImages"}, []modelCase{
		{"operation gone", []string{`AmazonEC2ContainerRegistry_V20150921|operations = [{"target": "#DescribeRepositories"}]`}, "operation-removed  true", ""},
		{"new member", []string{`ListImagesRequest|members|sort = ` + aText("")}, "param-added input/sort false", "param-removed input/sort true"},
		{"new member that is required", []string{`ListImagesRequest|members|sort = ` + aText(`, "traits": {"smithy.api#required": {}}`)}, "param-added input/sort true", "param-removed input/sort true"},
		{"new member of a filter", []string{`ListImagesFilter|members|age = {"target": "smithy.api#Integer"}`}, "param-added input/filter/age false", "param-removed input/filter/age true"},
		{"may be left out", []string{`ListImagesRequest|members|repositoryName|traits|` + api + `required`}, "param-changed input/repositoryName false", "param-changed input/repositoryName true"},
		{"shorter name", []string{`RepositoryName|traits|` + api + `length = {"min": 2, "max": 100}`}, "param-changed input/repositoryName true", "param-changed input/repositoryName false"},
		{"more pages", []string{`MaxResults|traits|` + api + `range = {"min": 1, "max": 5000}`}, "param-changed input/maxResults false", "param-changed input/maxResults true"},
		{"another pattern", []string{`RegistryId|traits|` + api + `pattern = "^[0-9]{13}$"`}, "param-changed input/registryId true", "param-changed input/registryId true"},
		{"value of a filter", []string{`TagStatus|members|OLD = {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "OLD"}}`}, "param-changed input/filter/tagStatus false", "param-changed input/filter/tagStatus true"},
		{"another protocol", []string{`AmazonEC2ContainerRegistry_V20150921|traits|aws.protocols#awsJson1_1`, `AmazonEC2ContainerRegistry_V20150921|traits|smithy.protocols#rpcv2Cbor = {}`},
			"body-changed input (aws.protocols#awsJson1_1) true; body-changed input (smithy.protocols#rpcv2Cbor) false", "body-changed input (aws.protocols#awsJson1_1) false; body-changed input (smithy.protocols#rpcv2Cbor) true"},
		{"one more protocol", []string{`AmazonEC2ContainerRegistry_V20150921|traits|smithy.protocols#rpcv2Cbor = {}`}, "body-changed input (smithy.protocols#rpcv2Cbor) false", "body-changed input (smithy.protocols#rpcv2Cbor) true"},
		{"sums of the body", []string{`ListImages|traits|aws.protocols#httpChecksum = {"requestChecksumRequired": true}`}, "body-changed input (aws.protocols#httpChecksum) true", "body-changed input (aws.protocols#httpChecksum) true"},
		{"another host", []string{`ListImages|traits|` + api + `endpoint = {"hostPrefix": "x."}`}, "body-changed input (endpoint) true", "body-changed input (endpoint) true"},
		{"another name to sign for", []string{`AmazonEC2ContainerRegistry_V20150921|traits|aws.auth#sigv4 = {"name": "x"}`}, "security-changed security true", "security-changed security true"},
		{"one more way to sign in", []string{`AmazonEC2ContainerRegistry_V20150921|traits|aws.auth#sigv4a = {"name": "ecr"}`}, "security-changed security false", "security-changed security true"},
		{"without a name", []string{`ListImages|traits|` + api + `optionalAuth = {}`}, "security-changed security false", "security-changed security true"},
		{"only without a name", []string{`ListImages|traits|` + api + `auth = []`}, "security-changed security true", "security-changed security true"},
		{"a choice of ways", []string{`ListImages|traits|` + api + `auth = ["aws.auth#sigv4"]`}, "", ""},
		{"unsigned bodies", []string{`ListImages|traits|aws.auth#unsignedPayload = {}`}, "security-changed security true", "security-changed security true"},
		{"one more permission", []string{`ListImages|traits|aws.iam#requiredActions = ["ecr:x"]`}, "security-changed permissions true", "security-changed permissions false"},
		{"another error", []string{`ListImages|errors = [{"target": "#InvalidParameterException"}, {"target": "#ServerException"}]`}, "status-removed 400 RepositoryNotFoundException true", "status-added 400 RepositoryNotFoundException false"},
		{"an error that is the server's", []string{`InvalidParameterException|traits|` + api + `error = "server"`}, "status-removed 400 InvalidParameterException true; status-added 500 InvalidParameterException false",
			"status-added 400 InvalidParameterException false; status-removed 500 InvalidParameterException true"},
		{"an error that every operation has", []string{`AmazonEC2ContainerRegistry_V20150921|errors = [{"target": "#Late"}]`, `Late = {"type": "structure", "traits": {"smithy.api#error": "client", "smithy.api#httpError": 408}}`},
			"status-added 408 Late false", "status-removed 408 Late true"},
		{"another name of an error", []string{`AmazonEC2ContainerRegistry_V20150921|rename = {"com.amazonaws.ecr#ServerException": "Oops"}`}, "status-added 500 Oops false; status-removed 500 ServerException true", "status-removed 500 Oops true; status-added 500 ServerException false"},
		{"what an error says", []string{`ServerException|members|code = ` + aText("")}, "response-field-added 500 ServerException/code false", "response-field-removed 500 ServerException/code true"},
		{"what an answer has", []string{`ImageIdentifier|members|size = {"target": "smithy.api#Long"}`}, "response-field-added output/imageIds/[]/size false", "response-field-removed output/imageIds/[]/size true"},
		{"an answer of another type", []string{`ImageDigest|type = "blob"`}, "response-field-changed output/imageIds/[]/imageDigest true", "response-field-changed output/imageIds/[]/imageDigest true"},
		{"secret answer", []string{`ImageTag|traits|` + api + `sensitive = {}`}, "response-field-changed output/imageIds/[]/imageTag true", "response-field-changed output/imageIds/[]/imageTag true"},
		{"an unknown trait of the operation", []string{`ListImages|traits|x.y#new = {}`}, "response-field-changed output (x.y#new) true", "response-field-changed output (x.y#new) true"},
		{"an unknown trait of the service", []string{`AmazonEC2ContainerRegistry_V20150921|traits|x.y#new = {}`}, "response-field-changed output (x.y#new) true", "response-field-changed output (x.y#new) true"},
		{"an unknown trait that looks like a protocol", []string{`ListImages|traits|aws.protocols#new = {}`}, "response-field-changed output (aws.protocols#new) true", "response-field-changed output (aws.protocols#new) true"},
		{"an unknown trait that looks like a way to sign in", []string{`ListImages|traits|aws.auth#new = {}`}, "response-field-changed output (aws.auth#new) true", "response-field-changed output (aws.auth#new) true"},
		{"no pages, as the tokens stay", []string{`ListImages|traits|` + api + `paginated`}, "", ""},
		{"no pages", []string{`ListImages|traits|` + api + `paginated`, `ListImagesResponse|members|nextToken`}, "response-field-removed output/nextToken true; response-field-changed output (paginated) true",
			"response-field-added output/nextToken false; response-field-changed output (paginated) true"},
		{"pages with another token", []string{`ListImages|traits|` + api + `paginated = {"inputToken": "registryId", "outputToken": "nextToken"}`}, "response-field-changed output (paginated) true", "response-field-changed output (paginated) true"},
	}},
	"iam": {[]string{"GetUser"}, []modelCase{
		{"operation gone", []string{`AWSIdentityManagementV20100508|operations = [{"target": "#ListUsers"}]`}, "operation-removed  true", ""},
		{"new member", []string{`GetUserRequest|members|Full = {"target": "smithy.api#Boolean"}`}, "param-added input/Full false", "param-removed input/Full true"},
		{"name is required", []string{`GetUserRequest|members|UserName|traits = {"smithy.api#required": {}}`}, "param-changed input/UserName true", "param-changed input/UserName false"},
		{"no input", []string{`GetUser|input = {"target": "smithy.api#Unit"}`}, "param-removed input/UserName true", "param-added input/UserName false"},
		{"no input, and no word of it", []string{`GetUser|input`}, "param-removed input/UserName true", "param-added input/UserName false"},
		{"another version", []string{`AWSIdentityManagementV20100508|version = "2026-01-01"`}, "body-changed input (the version of the service) true", "body-changed input (the version of the service) true"},
		{"another host", []string{`AWSIdentityManagementV20100508|traits|aws.api#service|endpointPrefix = "iam2"`}, "body-changed input (endpointPrefix) true", "body-changed input (endpointPrefix) true"},
		{"another namespace of what it has", []string{`AWSIdentityManagementV20100508|traits|aws.api#service|arnNamespace = "iam2"`}, "body-changed input (arnNamespace) true", "body-changed input (arnNamespace) true"},
		{"no word of its host", []string{`AWSIdentityManagementV20100508|traits|aws.api#service|endpointPrefix`}, "body-changed input (endpointPrefix) true", "body-changed input (endpointPrefix) true"},
		{"another name for readers", []string{`AWSIdentityManagementV20100508|traits|aws.api#service|sdkId = "I am"`}, "", ""},
		{"another namespace", []string{`AWSIdentityManagementV20100508|traits|` + api + `xmlNamespace = {"uri": "x"}`}, "body-changed input (xmlNamespace) true", "body-changed input (xmlNamespace) true"},
		{"another way to sign in", []string{`AWSIdentityManagementV20100508|traits|` + api + `httpBearerAuth = {}`, `AWSIdentityManagementV20100508|traits|` + api + `auth = ["smithy.api#httpBearerAuth"]`}, "security-changed security true", "security-changed security true"},
		{"another status of an error", []string{`NoSuchEntityException|traits|aws.protocols#awsQueryError = {"code": "NoSuchEntity", "httpResponseCode": 410}`}, "status-removed 404 NoSuchEntityException true; status-added 404/410 NoSuchEntityException false",
			"status-added 404 NoSuchEntityException false; status-removed 404/410 NoSuchEntityException true"},
		{"another code of an error", []string{`NoSuchEntityException|traits|aws.protocols#awsQueryError = {"code": "None", "httpResponseCode": 404}`}, "response-field-changed 404 NoSuchEntityException (aws.protocols#awsQueryError) true", "response-field-changed 404 NoSuchEntityException (aws.protocols#awsQueryError) true"},
		{"new field", []string{`User|members|Mfa = {"target": "#booleanType"}`}, "response-field-added output/User/Mfa false", "response-field-removed output/User/Mfa true"},
		{"new field that is certain", []string{`User|members|Mfa = {"target": "#booleanType", "traits": {"smithy.api#required": {}}}`}, "response-field-added output/User/Mfa true", "response-field-removed output/User/Mfa true"},
		{"field that may be missing", []string{`User|members|Arn|traits = {}`}, "response-field-changed output/User/Arn true", "response-field-changed output/User/Arn true"},
		{"new value", []string{`PermissionsBoundaryAttachmentType|members|Other = {"target": "smithy.api#Unit"}`}, "response-field-changed output/User/PermissionsBoundary/PermissionsBoundaryType true", "response-field-changed output/User/PermissionsBoundary/PermissionsBoundaryType true"},
		{"flat list", []string{`User|members|Tags|traits = {"smithy.api#xmlFlattened": {}}`}, "response-field-changed output/User/Tags (xmlFlattened) true", "response-field-changed output/User/Tags (xmlFlattened) true"},
		{"something in another operation", []string{`ListUsersRequest|members|Marker`, `ListUsers|errors = []`}, "", ""},
	}},
	"lambda": {[]string{"ListFunctionUrlConfigs"}, []modelCase{
		{"operation gone", []string{`Function|collectionOperations = [{"target": "#GetFunctionUrlConfig"}]`}, "operation-removed  true", ""},
		{"another path", []string{`ListFunctionUrlConfigs|traits|` + api + `http = {"method": "GET", "uri": "/x", "code": 200}`}, "operation-removed is now GET /x true", "operation-removed is now GET /2021-10-31/functions/{FunctionName}/urls true"},
		{"no path", []string{`ListFunctionUrlConfigs|traits|` + api + `http`}, "operation-removed is now without a path true", "operation-removed is now GET /2021-10-31/functions/{FunctionName}/urls true"},
		{"new member", []string{`ListFunctionUrlConfigsRequest|members|All = ` + aText(`, "traits": {"smithy.api#httpQuery": "All"}`)}, "param-added input/All false", "param-removed input/All true"},
		{"another name in the query", []string{`ListFunctionUrlConfigsRequest|members|Marker|traits|` + api + `httpQuery = "from"`}, "param-changed input/Marker (httpQuery) true", "param-changed input/Marker (httpQuery) true"},
		{"a header", []string{`ListFunctionUrlConfigsRequest|members|Marker|traits = {"smithy.api#httpHeader": "From"}`}, "param-changed input/Marker (httpHeader) true; param-changed input/Marker (httpQuery) true", "param-changed input/Marker (httpHeader) true; param-changed input/Marker (httpQuery) true"},
		{"no longer in the path", []string{`ListFunctionUrlConfigsRequest|members|FunctionName|traits = {"smithy.api#httpQuery": "f", "smithy.api#required": {}}`}, "param-changed input/FunctionName (httpLabel) true; param-changed input/FunctionName (httpQuery) true",
			"param-changed input/FunctionName (httpLabel) true; param-changed input/FunctionName (httpQuery) true"},
		{"another protocol", []string{`AWSGirApiService|traits|aws.protocols#restJson1 = {"http": ["h2"]}`}, "body-changed input (aws.protocols#restJson1) true", "body-changed input (aws.protocols#restJson1) true"},
		{"another permission", []string{`ListFunctionUrlConfigs|traits|aws.iam#iamAction = {"name": "ListAll", "documentation": "x"}`}, "security-changed permissions true", "security-changed permissions true"},
		{"no description of the permission", []string{`ListFunctionUrlConfigs|traits|aws.iam#iamAction`}, "", ""},
		{"another permission beside it", []string{`ListFunctionUrlConfigs|traits|aws.iam#iamAction = {"requiredActions": ["iam:PassRole"]}`}, "security-changed permissions true", "security-changed permissions false"},
		{"another good status", []string{`ListFunctionUrlConfigs|traits|` + api + `http = {"method": "GET", "uri": "/2021-10-31/functions/{FunctionName}/urls", "code": 206}`}, "status-removed 200 true; status-added 206 false", "status-removed 206 true; status-added 200 false"},
		{"a status that is written out", []string{`ListFunctionUrlConfigs|traits|` + api + `http = {"method": "GET", "uri": "/2021-10-31/functions/{FunctionName}/urls"}`}, "", ""},
		{"another status of an error", []string{`ResourceNotFoundException|traits|` + api + `httpError = 410`}, "status-removed 404 ResourceNotFoundException true; status-added 410 ResourceNotFoundException false",
			"status-added 404 ResourceNotFoundException false; status-removed 410 ResourceNotFoundException true"},
		{"header of an error", []string{`TooManyRequestsException|members|retryAfterSeconds`}, "response-field-removed 429 TooManyRequestsException/retryAfterSeconds true", "response-field-added 429 TooManyRequestsException/retryAfterSeconds false"},
		{"new field", []string{`FunctionUrlConfig|members|Region = ` + aText("")}, "response-field-added output/FunctionUrlConfigs/[]/Region false", "response-field-removed output/FunctionUrlConfigs/[]/Region true"},
		{"new value", []string{`InvokeMode|members|SLOW = {"target": "smithy.api#Unit"}`}, "response-field-changed output/FunctionUrlConfigs/[]/InvokeMode true", "response-field-changed output/FunctionUrlConfigs/[]/InvokeMode true"},
		{"a component that is in two places", []string{`Header|type = "blob"`}, "response-field-changed output/FunctionUrlConfigs/[]/Cors/AllowHeaders/[] true", "response-field-changed output/FunctionUrlConfigs/[]/Cors/AllowHeaders/[] true"},
		{"another token of the service", []string{`AWSGirApiService|traits|` + api + `paginated = {"inputToken": "Marker", "outputToken": "Next"}`}, "response-field-changed output (paginated) true", "response-field-changed output (paginated) true"},
	}},
}

func diffOfModels(t *testing.T, from, to []byte, scope ...string) string {
	t.Helper()
	d, err := Diff(Version{Data: from}, Version{Data: to}, scoped(scope...))
	if err != nil {
		t.Fatal(err)
	}
	return changesOf(d.Scoped)
}

func TestDiffOfAWSModelsFindsEveryChange(t *testing.T) {
	kinds, _ := reflect.TypeFor[contract.SpecChange]().FieldByName("Change")
	for file, of := range modelCases {
		good := testdata(t, "aws/"+file+".json")
		seen := map[string]bool{}
		for _, tc := range of.cases {
			t.Run(file+"/"+tc.what, func(t *testing.T) {
				other := edit(t, good, tc.edits...)
				if got := diffOfModels(t, good, other, of.scope...); got != tc.there {
					t.Errorf("\n got %s\nwant %s", got, tc.there)
				}
				if got := diffOfModels(t, other, good, of.scope...); got != tc.bck {
					t.Errorf("back:\n got %s\nwant %s", got, tc.bck)
				}
			})
			for _, change := range strings.Split(tc.there+"; "+tc.bck, "; ") {
				seen[strings.Fields(change + " none")[0]] = true
			}
		}
		for _, kind := range strings.Split(kinds.Tag.Get("enum"), "|") {
			if !seen[kind] && kind != contract.Undecided { // which no change of a model gives
				t.Errorf("%s: no case has %s", file, kind)
			}
		}
	}
}

// Two revisions that differ in what a person reads, in the names of shapes and in the order of things are one.
func TestDiffOfModelsThatDifferInWordsOnly(t *testing.T) {
	for file, op := range map[string]string{"ecr": "ListImages", "iam": "GetUser", "lambda": "ListFunctionUrlConfigs"} {
		good := testdata(t, "aws/"+file+".json")
		var doc map[string]any
		if err := json.Unmarshal(good, &doc); err != nil {
			t.Fatal(err)
		}
		words := func(traits any) map[string]any {
			out := maps.Clone(object(traits))
			if out == nil {
				out = map[string]any{}
			}
			out[api+"documentation"], out[api+"tags"], out[api+"deprecated"] = "<p>New</p>", []any{"x"}, map[string]any{"message": "x"}
			return out
		}
		shapes := object(doc["shapes"])
		for _, s := range shapes {
			object(s)["traits"] = words(object(s)["traits"])
			for _, part := range parts(object(s)) {
				part["traits"] = words(part["traits"])
			}
			if list, ok := object(s)["errors"].([]any); ok {
				slices.Reverse(list)
			}
		}
		if other, err := json.Marshal(doc); err != nil || diffOfModels(t, good, other, op) != "" {
			t.Errorf("%s: got %v, %s", file, err, diffOfModels(t, good, other, op))
		}
		renamed := string(good)
		for id, s := range shapes {
			if kind := object(s)["type"]; kind != "operation" && kind != "service" && object(object(s)["traits"])[api+"error"] == nil {
				renamed = strings.ReplaceAll(renamed, `"`+id+`"`, `"`+id+`2"`)
			}
		}
		if d, err := Diff(Version{Data: good}, Version{Data: []byte(renamed)}, scoped(op)); err != nil || d.Changed || renamed == string(good) {
			t.Errorf("%s, renamed: %v, %+v", file, err, d)
		}
	}
}

// The name of the service is in the header of a JSON request, and in no other.
func TestDiffOfTheNameOfAService(t *testing.T) {
	for file, tc := range map[string][3]string{
		"ecr": {"AmazonEC2ContainerRegistry_V20150921", "ListImages", "body-changed input (the name of the service) true"},
		"iam": {"AWSIdentityManagementV20100508", "GetUser", ""},
	} {
		good := testdata(t, "aws/"+file+".json")
		if got := diffOfModels(t, good, []byte(strings.ReplaceAll(string(good), "#"+tc[0]+`"`, `#New"`)), tc[1]); got != tc[2] {
			t.Errorf("%s: got %s", file, got)
		}
	}
	good := testdata(t, "aws/ecr.json") // nor is the version of one in a request that is JSON
	if got := diffOfModels(t, good, edit(t, good, `AmazonEC2ContainerRegistry_V20150921|version = "2026-01-01"`), "ListImages"); got != "" {
		t.Errorf("got %s", got)
	}
}

// An error has two statuses, of which a service gives the one that its protocol has. Both count for every service, since one
// can speak several protocols.
func TestStatusOfAnError(t *testing.T) {
	for _, protocols := range []string{`"aws.protocols#awsQuery": {}`, `"aws.protocols#awsJson1_0": {}, "aws.protocols#awsQueryCompatible": {}`, `"aws.protocols#awsQuery": {}, "smithy.protocols#rpcv2Cbor": {}`} {
		text := func(own, query string) []byte {
			return []byte(small(`"a#S": {"type": "service", "traits": {` + protocols + `}, "operations": [{"target": "a#Get"}]},
				"a#Get": {"type": "operation", "errors": [{"target": "a#E"}]},
				"a#E": {"type": "structure", "traits": {"smithy.api#error": "client", "smithy.api#httpError": ` + own + `, "aws.protocols#awsQueryError": {"code": "E", "httpResponseCode": ` + query + `}}}`))
		}
		for _, tc := range []struct {
			before, after []byte
			want          string
		}{
			{text("404", "404"), text("410", "404"), "status-removed 404 E true; status-added 410/404 E false"},
			{text("404", "404"), text("404", "410"), "status-removed 404 E true; status-added 404/410 E false"},
			{text("404", "404"), text("410", "410"), "status-removed 404 E true; status-added 410 E false"},
			{text("404", "410"), text("404", "410.0"), ""},
		} {
			if got := diffOfModels(t, tc.before, tc.after, "Get"); got != tc.want {
				t.Errorf("%s: got %s, want %s", protocols, got, tc.want)
			}
		}
	}
	good := testdata(t, "aws/iam.json")
	plain := edit(t, good, `NoSuchEntityException|traits|aws.protocols#awsQueryError`)
	if got := diffOfModels(t, good, plain, "GetUser"); got != "response-field-changed 404 NoSuchEntityException (aws.protocols#awsQueryError) true" {
		t.Errorf("without a code of its own: got %s", got)
	}
}

// The first element of an XML document has the name of its shape.
func TestDiffOfXMLDocuments(t *testing.T) {
	text := func(in, out, member string) []byte {
		return []byte(small(`"a#S": {"type": "service", "traits": {"aws.protocols#restXml": {}}, "operations": [{"target": "a#Get"}]},
			"a#Get": {"type": "operation", "input": {"target": "a#` + in + `"}, "output": {"target": "a#` + out + `"}},
			"a#` + in + `": {"type": "structure", "members": {"q": ` + aText(`, "traits": {"smithy.api#httpQuery": "q"}`) + member + `}},
			"a#` + out + `": {"type": "structure", "members": {"p": {"target": "a#Doc` + out + `", "traits": {"smithy.api#httpPayload": {}}}}},
			"a#Doc` + out + `": {"type": "structure"}`))
	}
	inBody := `, "b": ` + aText("")
	for _, tc := range []struct {
		what          string
		before, after []byte
		want          string
	}{
		{"input with a body", text("In", "Out", inBody), text("In2", "Out", inBody), "body-changed input (xmlName) true"},
		{"input without a body", text("In", "Out", ""), text("In2", "Out", ""), ""},
		{"member that is the body", text("In", "Out", ""), text("In", "Out2", ""), "response-field-changed output (xmlName) true"},
		{"name that is written out", text("In", "Out", ""), []byte(strings.Replace(string(text("In", "Out2", "")), `"a#DocOut2": {"type": "structure"`, `"a#DocOut2": {"type": "structure", "traits": {"smithy.api#xmlName": "DocOut"}`, 1)), ""},
	} {
		if got := diffOfModels(t, tc.before, tc.after, "Get"); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.what, got, tc.want)
		}
	}
	plain := func(kind string) []byte {
		return []byte(strings.Replace(string(text("In", "Out", "")), `"a#DocOut": {"type": "structure"`, fmt.Sprintf(`"a#DocOut": {"type": "%s"`, kind), 1))
	}
	if got := diffOfModels(t, plain("blob"), []byte(strings.ReplaceAll(string(plain("blob")), "DocOut", "Other")), "Get"); got != "" {
		t.Errorf("a body that is no XML: got %s", got)
	}
}

// What names the service in a request is another thing for each protocol. One that nobody here knows can send both.
func TestWhatARequestSaysOfItsService(t *testing.T) {
	const name, version = "body-changed input (the name of the service) true", "body-changed input (the version of the service) true"
	for protocols, want := range map[string][2]string{ // when the name is another one, and when the version is
		"aws.protocols#awsJson1_0": {name, ""}, "aws.protocols#awsJson1_1": {name, ""}, "smithy.protocols#rpcv2Cbor": {name, ""},
		"aws.protocols#awsQuery": {"", version}, "aws.protocols#ec2Query": {"", version}, "aws.protocols#restJson1": {}, "aws.protocols#restXml": {},
		"aws.protocols#awsJson1_0 aws.protocols#awsQueryCompatible": {name, version}, "aws.protocols#restJson1 aws.protocols#awsQueryCompatible": {"", version},
		"aws.protocols#awsQuery aws.protocols#awsJson1_1": {name, version}, "smithy.protocols#rpcv2Json": {name, version}, "": {name, version},
	} {
		text := func(id, version string) []byte {
			var traits []string
			for _, p := range strings.Fields(protocols) {
				traits = append(traits, `"`+p+`": {}`)
			}
			return []byte(small(`"a#` + id + `": {"type": "service", "version": "` + version + `", "operations": [{"target": "a#Get"}], "traits": {` + strings.Join(traits, ",") + "}}," + smallGet))
		}
		if got := diffOfModels(t, text("S", "1"), text("New", "1"), "Get"); got != want[0] {
			t.Errorf("%q, another name: got %q, want %q", protocols, got, want[0])
		}
		if got := diffOfModels(t, text("S", "1"), text("S", "2"), "Get"); got != want[1] {
			t.Errorf("%q, another version: got %q, want %q", protocols, got, want[1])
		}
	}
}

// Every trait of a service or an operation that something is read of has a form.
func TestTraitsOfCallsOfAWrongForm(t *testing.T) {
	names := slices.Concat(keys(comparedElsewhere, nil), keys(ofTheRequest, nil), []string{core + "httpError", "aws.api#service", "aws.auth#sigv4", core + "httpBearerAuth", "aws.protocols#awsQuery"})
	wrong := map[string][]string{"true": names, `"s3cret"`: {core + "http", core + "paginated", core + "auth", "aws.iam#iamAction", "aws.iam#requiredActions"}, `[1]`: {core + "auth", "aws.iam#requiredActions"},
		`{"name": 1}`: {"aws.iam#iamAction"}, `{"requiredActions": "s3cret"}`: {"aws.iam#iamAction"}, `{"inputToken": 1}`: {core + "paginated"}, `{"endpointPrefix": 1}`: {"aws.api#service"},
		`{"arnNamespace": []}`: {"aws.api#service"}}
	good := []byte(small(smallService + "," + smallGet))
	for value, names := range wrong {
		for _, name := range names {
			text := strings.Replace(small(smallService+","+smallGet), `"type": "operation"`, `"type": "operation", "traits": {"`+name+`": `+value+`}`, 1)
			_, err := Diff(Version{Data: good}, Version{Data: []byte(text)}, scoped("Get"))
			if _, ok := errors.AsType[*UnreadableError](err); !ok || !strings.HasSuffix(err.Error(), "a#Get: the trait "+name+" has the wrong form") {
				t.Errorf("%s as %s: got %v", name, value, err)
			}
		}
	}
}

// An operation whose shapes have no end that can be reached gives no answer, and not the wrong one.
func TestDiffOfAnOperationWithoutAnEnd(t *testing.T) {
	text := func(n int) []byte {
		return []byte(small(smallService + `, "a#Get": {"type": "operation", "output": {"target": "a#T"}}, ` + ring(n, "")))
	}
	_, err := Diff(Version{Data: text(600)}, Version{Data: text(601)}, scoped("Get"))
	if _, ok := errors.AsType[*UnreadableError](err); !ok || !errors.Is(err, errTooFar) {
		t.Errorf("got %v", err)
	}
}

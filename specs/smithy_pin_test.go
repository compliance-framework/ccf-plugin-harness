package specs

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const (
	modelsRepo = "https://raw.githubusercontent.com/aws/api-models-aws/3333333333333333333333333333333333333333/"
	ecrModel   = modelsRepo + "models/ecr/service/2015-09-21/ecr-2015-09-21.json"
)

func readECR(pagination string) contract.ScopeOperation {
	return contract.ScopeOperation{ID: "DescribeRepositories", Spec: "ecr", Use: contract.UseRead, Docs: "https://example.com", Pagination: pagination, Errors: []int{400}}
}

func TestPinSmithy(t *testing.T) {
	w := web{ecrModel: string(testdata(t, "aws/ecr.json")), modelsRepo + "LICENSE": textOf("Apache-2.0"), modelsRepo + "NOTICE": "Made by\nsomebody.\n"}
	tool, s, _ := emulator(t, w)
	write(t, tool.Dir, "harness.yaml", `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [{spec: ecr, hosts: [api.ecr.us-east-1.amazonaws.com], prefix: /}], requiredResponseHeaders: [], undeclaredParams: []}`)
	s.Operations = []contract.ScopeOperation{readECR(contract.PaginationCursor)}
	saveScope(t, tool, s)
	if err := tool.Pin(context.Background(), s, &Source{Spec: "ecr", URL: ecrModel, Version: "2015-09-21", Licence: "Apache-2.0"}); err != nil {
		t.Fatal(err)
	}
	if err := tool.Verify(context.Background(), true); err != nil {
		t.Error(err)
	}
	files := contents(t, tool.Dir)
	if notice := files["spec/NOTICE"]; !strings.HasPrefix(notice, "spec/ecr.json: A part of ") || !strings.HasSuffix(notice, " Its own NOTICE says: Made by somebody.\n") {
		t.Errorf("the notice of the work is not beside the copy: %q", notice)
	}
	subset := files["spec/ecr.json"]
	if !strings.Contains(subset, "#DescribeRepositoriesRequest") || !strings.Contains(subset, `"smithy.api#paginated"`) || !strings.Contains(subset, `"endpointPrefix": "api.ecr"`) {
		t.Errorf("something is missing in %s", subset)
	}
	for _, no := range []string{"ListImages", "smithy.api#documentation", "smithy.rules#", "smithy.test#"} {
		if strings.Contains(subset, no) {
			t.Errorf("the subset has %s", no)
		}
	}
	if !strings.Contains(files["spec/ecr.index.json"], `"ListImages"`) {
		t.Error("the index lacks an operation that is not in the scope")
	}

	// Another scope needs another subset.
	s.Operations[0].ID = "ListImages"
	saveScope(t, tool, s)
	if err := tool.Verify(context.Background(), false); err == nil || !strings.Contains(err.Error(), "run harness spec pin") {
		t.Errorf("got %v", err)
	}

	// Most works have none.
	delete(w, modelsRepo+"NOTICE")
	if err := tool.Pin(context.Background(), s, &Source{Spec: "ecr", URL: ecrModel, Version: "2015-09-21", Licence: "Apache-2.0"}); err != nil {
		t.Errorf("a work without a NOTICE: %v", err)
	}
	if notice, there := contents(t, tool.Dir)["spec/NOTICE"]; there {
		t.Errorf("there is still %q", notice)
	}
}

// What a mixin, an apply statement and a resource say is worked into the subset, which is a model that reads as the whole one does.
func TestSubsetOfAModel(t *testing.T) {
	const text = `"a#S": {"type": "service", "version": "1", "resources": [{"target": "a#R"}], "errors": [{"target": "a#Down"}], "rename": {"a#Other": "Else", "a#Out": "Answer"}, "traits": {"aws.protocols#awsJson1_1": {}}},
"a#R": {"type": "resource", "read": {"target": "a#Get"}, "list": {"target": "a#List"}},
"a#Get": {"type": "operation", "output": {"target": "a#Out"}, "errors": [{"target": "a#Gone"}], "traits": {"smithy.api#documentation": "x"}},
"a#List": {"type": "operation", "output": {"target": "a#Other"}},
"a#Mix": {"type": "structure", "members": {"Tags": {"target": "a#Map"}}, "traits": {"smithy.api#mixin": {}}},
"a#Map": {"type": "map", "key": {"target": "smithy.api#String"}, "value": {"target": "a#Out"}},
"a#Out": {"type": "structure", "mixins": [{"target": "a#Mix"}], "members": {"Name": {"target": "smithy.api#String"}}},
"a#Out$Name": {"type": "apply", "traits": {"smithy.api#required": {}, "smithy.api#documentation": "x"}},
"a#Other": {"type": "structure", "members": {}},
"a#Gone": {"type": "structure", "members": {}, "traits": {"smithy.api#error": "client", "smithy.api#httpError": 404}},
"a#Down": {"type": "structure", "members": {}, "traits": {"smithy.api#error": "server"}}`
	m := model(t, small(text))
	op := contract.ScopeOperation{ID: "Get", Spec: "a"}
	out, err := m.derive([]contract.ScopeOperation{op}, "")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Shapes map[string]json.RawMessage }
	if err := json.Unmarshal(out.Subset, &doc); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(doc.Shapes)); !slices.Equal(got, []string{"a#Down", "a#Get", "a#Gone", "a#Map", "a#Out", "a#S"}) {
		t.Errorf("the subset has %v", got)
	}
	again := model(t, string(out.Subset))
	if s := again.shapes["a#Out"]; !s.members["Name"].has("required") || s.members["Tags"].target != "a#Map" || strings.Contains(string(out.Subset), "documentation") || strings.Contains(string(out.Subset), "a#Other") {
		t.Errorf("got %s", out.Subset)
	}
	if changes := diffOfModels(t, []byte(small(text)), out.Subset, "Get"); changes != "" {
		t.Errorf("the subset says something else: %s", changes)
	}
	for status, want := range map[int]bool{404: true, 500: true, 400: false} {
		if again.declares("Get", status) != want {
			t.Errorf("declares %d: %v", status, !want)
		}
	}
}

func TestModelsThatCannotBePlayed(t *testing.T) {
	const get = `"a#Get": {"type": "operation", "input": {"target": "a#In"}}, "a#In": {"type": "structure", "members": {"B": {"target": "a#Blob"}}}, "a#Blob": {"type": "blob"`
	service := func(protocol string) string {
		return `"a#S": {"type": "service", "version": "1", "operations": [{"target": "a#Get"}], "traits": {` + protocol + `}}, `
	}
	for want, text := range map[string]string{
		"the service S has no protocol of AWS that the harness knows":                          service("") + get + `}`,
		"the service S speaks restXml, and the harness has awsJson1_0 and awsJson1_1 so far":   service(`"aws.protocols#restXml": {}`) + get + `}`,
		"the service S speaks rpcv2Cbor, and the harness has awsJson1_0 and awsJson1_1 so far": service(`"aws.protocols#awsJson1_0": {}, "smithy.protocols#rpcv2Cbor": {}`) + get + `}`,
		"Get: has a stream in its input, which the harness does not support":                   service(`"aws.protocols#awsJson1_1": {}`) + get + `, "traits": {"smithy.api#streaming": {}}}`,
	} {
		if _, err := Derive([]byte(small(text)), []contract.ScopeOperation{{ID: "Get"}}, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
	if _, err := Derive(testdata(t, "aws/ecr.json"), []contract.ScopeOperation{{ID: "Describe"}}, ""); err == nil || !strings.Contains(err.Error(), "Describe") {
		t.Errorf("an operation that is not there: %v", err)
	}
}

// A field is found below what AWS wraps the answer in, whichever way the plugin writes its name.
func TestFieldsOfAModel(t *testing.T) {
	m := model(t, string(testdata(t, "aws/ecr.json")))
	for path, want := range map[string]bool{
		"repository_arn": true, "repositoryArn": true, "repositories[].repository_arn": true, "image_scanning_configuration.scan_on_push": true,
		"repository_url": false, "image_scanning_configuration.scan": false, "repository_arn.name": false, "": true,
	} {
		if err := m.answers("DescribeRepositories", path); (err == nil) != want {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestCheckPlanOfAModel(t *testing.T) {
	data := testdata(t, "aws/ecr.json")
	check := func(id, pagination, path, kind string) (notes []string, err error) {
		op := readECR(pagination)
		op.ID = id
		p := Plan{Manifest: &contract.Manifest{Emulator: &contract.ManifestEmulator{Operations: []contract.ManifestOperation{{ScopeOperation: op}}},
			Subjects: []contract.Subject{{Type: "repository", Fields: []contract.InputField{{Path: path, Type: kind, From: []string{id}}}}}}}
		p.Vendor.Specs = []contract.ManifestSpec{{ID: "ecr", Format: contract.FormatSmithy, URL: ecrModel, SHA256: contract.Sum(data)}}
		p.Vendor.Auth = []contract.ManifestAuth{{Kind: contract.AuthSigV4}}
		d := &Downloader{Transport: web{ecrModel: string(data)}}
		return notes, d.CheckPlan(t.Context(), p, func(text string) { notes = append(notes, text) })
	}
	for name, tc := range map[string]struct{ id, pagination, path, kind, problem, note string }{
		"right":                        {"DescribeRepositories", "cursor-param", "repository.repository_name", "string", "", ""},
		"flat, and right":              {"DescribeRepositories", "cursor-param", "image_tag_mutability", "string", "", ""},
		"flat, and worked out":         {"DescribeRepositories", "cursor-param", "has_policy", "boolean", "", "the answer of DescribeRepositories has no such field"},
		"the thing itself":             {"DescribeRepositories", "cursor-param", "repo", "object", "", ""},
		"a field that is not there":    {"DescribeRepositories", "cursor-param", "repository.colour", "string", "repository.colour: the answer of DescribeRepositories does not have it", ""},
		"an operation in another case": {"ecr:describeRepositories", "cursor-param", "repository.repository_name", "string", "Its id is DescribeRepositories", ""},
		"pages that nobody looks for":  {"DescribeRepositories", "none", "repository.repository_name", "string", "", "its answer comes in pages"},
	} {
		notes, err := check(tc.id, tc.pagination, tc.path, tc.kind)
		if (err != nil) != (tc.problem != "") || err != nil && !strings.Contains(err.Error(), tc.problem) {
			t.Errorf("%s: got %v", name, err)
		}
		if said := strings.Join(notes, "\n"); (said != "") != (tc.note != "") || !strings.Contains(said, tc.note) {
			t.Errorf("%s: got the notes %q", name, said)
		}
	}
}

func TestProposeSmithy(t *testing.T) {
	p, err := ProposeSmithy(testdata(t, "aws/ecr.json"), []contract.ScopeOperation{readECR("cursor-param"), {ID: "ListImages", Use: contract.UseRead}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Host != "api.ecr.us-east-1.amazonaws.com" || len(p.Operations) != 2 || p.Operations[0].Method != http.MethodPost || len(p.Resources) != 1 ||
		p.Resources[0].Name != "repository" || p.Resources[0].Schema != "com.amazonaws.ecr#Repository" || p.Resources[0].Key[0] != "repositoryArn" ||
		len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "ListImages") {
		t.Errorf("got %+v", p)
	}
	if _, err := ProposeSmithy(testdata(t, "aws/ecr.json"), []contract.ScopeOperation{{ID: "Other"}}); err == nil {
		t.Error("an operation that is not there is taken")
	}
}

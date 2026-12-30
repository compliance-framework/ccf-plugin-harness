package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// depotPlan is a plan with the two methods of the reference service that a client reads, whose files a test serves.
func depotPlan(t *testing.T, host string, changes ...string) (plan string, online web) {
	t.Helper()
	online = web{vendorRepo + "LICENSE": exampleLicence}
	for _, name := range []string{"depot/v1/depot.proto", "google/api/annotations.proto", "google/api/field_behavior.proto", "google/api/http.proto", "google/api/resource.proto"} {
		data, err := os.ReadFile("../../internal/refgrpc/proto/" + name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if host != "" && name == "depot/v1/depot.proto" {
			text = strings.Replace(text, "import \"google/api/annotations.proto\";", "import \"google/api/annotations.proto\";\nimport \"google/api/client.proto\";", 1)
			text = strings.Replace(text, "service Depot {", "service Depot {\n  option (google.api.default_host) = \""+host+"\";", 1)
		}
		online[vendorRepo+name] = text
	}
	online[vendorRepo+"google/api/client.proto"] = "syntax = \"proto3\";\npackage google.api;\nimport \"google/protobuf/descriptor.proto\";\nextend google.protobuf.ServiceOptions { string default_host = 1049; }\n"
	address := vendorRepo + "depot/v1/depot.proto"
	bundle, err := (&specs.Downloader{Transport: online}).Spec(context.Background(), address)
	if err != nil {
		t.Fatal(err)
	}
	const op = `, spec: depot, use: read, docs: "https://vendor.invalid/docs", errors: [401], errorDocs: "https://vendor.invalid/errors", pagination: `
	plan, _ = smallPlan(t, "", append([]string{
		vendorRepo + "things.yaml", address, contract.Sum(nil), contract.Sum(bundle), "id: rest, format: openapi", "id: depot, format: protobuf",
		`{ id: listThings, spec: rest, use: read, docs: "https://vendor.invalid/docs", pagination: none, errors: [] }`,
		"{ id: depot.v1.Depot/GetCrate" + op + "none }, { id: depot.v1.Depot/ListCrates" + op + "cursor-param }",
		`path: "things[].name", type: string, from: [listThings]`, `path: "crates[].name", type: string, from: [depot.v1.Depot/ListCrates]`, `inputs: ["things[].name"]`, `inputs: ["crates[].name"]`,
	}, changes...)...)
	return plan, online
}

const endpointAt = `default: "https://api.vendor.invalid/v2"`

// signing changes a plan into one whose client signs a JWT.
var signing = []string{"{ kind: bearer, configKeys: [token] }", "{ kind: jwt-bearer, configKeys: [credentials_file] }", "{ key: token,", "{ key: credentials_file,"}

// A plan gives a folder in which only what a person knows is missing.
func TestInitEmulatorOfProtobuf(t *testing.T) {
	for name, tc := range map[string]struct {
		host    string // of the specification
		changes []string
		config  []string // in harness.yaml
		notes   []string
		waits   bool // for somebody to write something
	}{
		"a service of Google": {host: "depot.googleapis.com", changes: append(slices.Clone(signing), endpointAt, `default: "depot.googleapis.com:443"`),
			config: []string{`hosts: ["depot.googleapis.com"] }`, `uses: ["bearer","grant"], tokenUrl: "https://oauth2.googleapis.com/token", credentialsFile: "google-service-account"`, `name: "crate", schema: "depot.v1.Crate", key: ["name"]`, "pages: {}"}},
		"another endpoint in the plan": {host: "depot.example.com", config: []string{`hosts: ["api.vendor.invalid", "depot.example.com"] }`}},
		"an endpoint without a scheme": {changes: []string{endpointAt, `default: "Depot.vendor.invalid:8443"`}, config: []string{`hosts: ["depot.vendor.invalid"] }`}},
		"nobody says the host":         {changes: []string{", " + endpointAt, ""}, config: []string{`hosts: ["api.example.com"] }`}, notes: []string{"depot: neither the plan's endpoint nor the specification has a host"}},
		"a key":                        {host: "depot.example.com", changes: []string{"kind: bearer", "kind: api-key"}},
		"another vendor's signed JWTs": {host: "depot.example.com", changes: signing, config: []string{`uses: ["client"], tokenUrl: "` + contract.TokenURLToWrite},
			notes: []string{"which is a guess, and has no token address: until somebody writes it, nothing runs"}, waits: true},
	} {
		plan, online := depotPlan(t, tc.host, tc.changes...)
		stderr := new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
		if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil {
			t.Errorf("%s: the check of the plan: %v\n%s", name, err, stderr)
			continue
		}
		root := pluginRepo(t)
		if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
			t.Errorf("%s: %v\n%s", name, err, stderr)
			continue
		}
		dir := filepath.Join(root, "emulator")
		config := contents(t, dir)["harness.yaml"]
		for _, want := range tc.config {
			if !strings.Contains(config, want) {
				t.Errorf("%s: %q is not in %s", name, want, config)
			}
		}
		for _, bad := range []string{"\nerrorEnvelope", "\nrateLimit", "\napiKeyHeaders", `, prefix: "`} {
			if strings.Contains(config, bad) {
				t.Errorf("%s: there is %q in %s", name, bad, config)
			}
		}
		for _, want := range tc.notes {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("%s: %q is not in %s", name, want, stderr)
			}
		}
		if _, err := kit.New(os.DirFS(dir)); (err != nil) != tc.waits || err != nil && !strings.Contains(err.Error(), "jwtBearer.tokenUrl is still what harness init emulator wrote") {
			t.Errorf("%s: the emulator starts with %v", name, err)
		}
		if tc.waits {
			continue
		}
		for _, check := range [][]string{{"spec", "verify", "--dir", dir, "--upstream"}, {"scope", "check", "--dir", dir, "--manifest", plan}} {
			if err := run(check, e); err != nil {
				t.Errorf("%s: %v: %v", name, check, err)
			}
		}
	}
}

// Two services of one vendor, as a plugin for a cloud reads them: their REST paths can be the same, and so can the names of
// their messages.
func TestInitEmulatorOfTwoServices(t *testing.T) {
	const noEndpoint, listCrates = ", " + endpointAt, "/v1/{name=depots/*}/crates"
	listThings := []string{"{ id: depot.v1.Depot/GetCrate", `{ id: listThings, spec: rest, use: read, docs: "https://vendor.invalid/docs", pagination: none, errors: [] }, { id: depot.v1.Depot/GetCrate`}
	for name, tc := range map[string]struct {
		path    string // of the second service
		changes []string
		config  []string
		prefix  string
	}{
		"one path": {path: listCrates, changes: []string{noEndpoint, ""}, config: []string{`{ spec: "depot", hosts: ["depot.example.com"] }`}, prefix: `{ spec: "yard", hosts: ["yard.example.com"], endpointPrefix: "/yard" }`},
		"one path, with the endpoint of the first": {path: "/v1/{name=**}", changes: []string{endpointAt, `default: "https://depot.example.com"`},
			config: []string{`{ spec: "depot", hosts: ["depot.example.com"] }`}, prefix: `{ spec: "yard", hosts: ["yard.example.com"], endpointPrefix: "/yard" }`},
		"paths of their own": {path: "/v1/{name=yards/*}/crates", changes: []string{noEndpoint, ""}, config: []string{`{ spec: "yard", hosts: ["yard.example.com"] }`}},
		"another endpoint":   {path: "/v1/{name=yards/*}/crates", config: []string{`{ spec: "depot", hosts: ["api.vendor.invalid", "depot.example.com"] }`, `{ spec: "yard", hosts: ["api.vendor.invalid", "yard.example.com"] }`}},
		"the path of a REST specification": {path: "/v2/{name=things}", changes: append([]string{noEndpoint, ""}, listThings...),
			config: []string{`{ spec: "rest", hosts: ["api.example.com"], prefix: "/" }`}, prefix: `{ spec: "yard", hosts: ["yard.example.com"], endpointPrefix: "/yard" }`},
	} {
		_, online := depotPlan(t, "depot.example.com")
		online[vendorRepo+"yard/v1/yard.proto"] = `syntax = "proto3";
package yard.v1;
import "google/api/annotations.proto";
import "google/api/client.proto";
service Yard {
  option (google.api.default_host) = "yard.example.com";
  rpc GetCrate(GetCrateRequest) returns (Crate);
  rpc ListCrates(GetCrateRequest) returns (Crate) { option (google.api.http) = { get: "` + tc.path + `" }; }
}
message GetCrateRequest { string name = 1; }
message Crate { string name = 1; }
`
		bundle, err := (&specs.Downloader{Transport: online}).Spec(t.Context(), vendorRepo+"yard/v1/yard.proto")
		if err != nil {
			t.Fatal(err)
		}
		plan, _ := depotPlan(t, "depot.example.com", append([]string{ // ListCrates of the second service is not in the plan
			"vendored: true }]", `vendored: true }, { id: yard, format: protobuf, url: "` + vendorRepo + `yard/v1/yard.proto", version: "1", sha256: ` + contract.Sum(bundle) + `, licence: MIT, vendored: true }]`,
			"pagination: cursor-param }", `pagination: cursor-param }, { id: yard.v1.Yard/GetCrate, spec: yard, use: read, docs: "https://vendor.invalid/docs", errors: [401], errorDocs: "https://vendor.invalid/errors", pagination: none }`,
		}, func() []string {
			if !strings.Contains(name, "REST") {
				return tc.changes
			}
			return append([]string{"specs: [", `specs: [{ id: rest, format: openapi, url: "` + vendorRepo + `things.yaml", version: "1", sha256: ` + contract.Sum([]byte(smallSpec)) + `, licence: MIT, vendored: true }, `}, tc.changes...)
		}()...)...)
		online[vendorRepo+"things.yaml"] = smallSpec
		stderr := new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online}
		if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil {
			t.Errorf("%s: the check of the plan: %v\n%s", name, err, stderr)
			continue
		}
		root := pluginRepo(t)
		if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
			t.Errorf("%s: %v\n%s", name, err, stderr)
			continue
		}
		dir := filepath.Join(root, "emulator")
		config := contents(t, dir)["harness.yaml"]
		for _, want := range append(tc.config, tc.prefix) {
			if !strings.Contains(config, want) {
				t.Errorf("%s: %q is not in %s", name, want, config)
			}
		}
		if says := strings.Contains(stderr.String(), "yard: another specification has the same REST path"); says != (tc.prefix != "") || says != strings.Contains(config, "endpointPrefix") {
			t.Errorf("%s: %s", name, stderr)
		}
		if strings.Count(config, `name: "crate"`) != 1 || !strings.Contains(stderr.String(), "yard: another specification has a resource crate too, so the one for yard.v1.Crate has to be written") {
			t.Errorf("%s: %s\n%s", name, config, stderr)
		}
		if _, err := kit.New(os.DirFS(dir)); err != nil {
			t.Errorf("%s: the emulator starts with %v", name, err)
		}
		if err := run([]string{"scope", "check", "--dir", dir, "--manifest", plan}, e); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A REST specification with the kind gets what it signs in with too.
func TestInitEmulatorWithSignedJWTs(t *testing.T) {
	flow := strings.Replace(smallSpec, "components:", `components:
  securitySchemes: { o: { type: oauth2, flows: { clientCredentials: { tokenUrl: "https://auth.vendor.invalid/token", scopes: {} } } } }`, 1)
	flow = strings.Replace(flow, "paths:", "security: [{ o: [] }]\npaths:", 1)
	for name, tc := range map[string]struct {
		spec, host, want, note string
	}{
		"Google":                            {smallSpec, "https://things.googleapis.com", `uses: ["bearer","grant"], tokenUrl: "https://oauth2.googleapis.com/token"`, ""},
		"one with an address for tokens":    {flow, "https://api.vendor.invalid", `uses: ["client"], tokenUrl: "https://auth.vendor.invalid/token" }`, "which is a guess, with the token address of the specification"},
		"one without":                       {smallSpec, "https://api.vendor.invalid", contract.TokenURLToWrite, "which is a guess, and has no token address"},
		"a host that only ends like Google": {smallSpec, "https://notgoogleapis.com", contract.TokenURLToWrite, "which is a guess"},
	} {
		plan, online := smallPlan(t, tc.spec, append(slices.Clone(signing), "https://api.vendor.invalid/v2", tc.host)...)
		root, stderr := t.TempDir(), new(output)
		err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."},
			env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stderr, stderr: stderr, transport: online})
		if err != nil {
			t.Errorf("%s: %v\n%s", name, err, stderr)
			continue
		}
		if config := contents(t, root)["emulator/harness.yaml"]; !strings.Contains(config, tc.want) || !strings.Contains(stderr.String(), tc.note) || tc.note == "" && strings.Contains(stderr.String(), "a guess") {
			t.Errorf("%s: %s\n%s", name, config, stderr)
		}
	}
}

func TestInitConformanceOfProtobuf(t *testing.T) {
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	text, err := proposalOf(folder)
	if err != nil {
		t.Fatal(err)
	}
	var proposal struct{ Operations map[string]proposed }
	if err := yaml.Unmarshal(text, &proposal); err != nil || len(proposal.Operations) != 3 || !strings.Contains(string(text), "# A .proto file has no examples") {
		t.Fatalf("got %s, %v", text, err)
	}
	if one := proposal.Operations["depot.v1.Depot/GetCrate"]; one.Object["name"] != "depots/example-depot/crates/example-crate" || !strings.Contains(strings.Join(one.Repairs, " "), "made up") {
		t.Errorf("got %+v", one)
	}
	plan, online := depotPlan(t, "")
	root := pluginRepo(t)
	stdout, stderr := new(output), new(output)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: stdout, stderr: stderr, transport: online}
	if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	dir := filepath.Join(root, "emulator")
	if err := os.RemoveAll(filepath.Join(dir, "conformance")); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"init", "conformance", "--dir", dir}, e); err != nil || !strings.Contains(stdout.String(), "depot.v1.Depot/ListCrates:") || !strings.Contains(contents(t, dir)["conformance/suite_test.go"], "dials e.GRPC") {
		t.Errorf("%v with %s", err, stdout)
	}
}

// A case for the parent alone shows that an emulator follows it, and only a baseline with two of them has one to propose.
func TestTheProposalOfAnotherParent(t *testing.T) {
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	baseline := func(state string) fstest.MapFS {
		return fstest.MapFS{"scenarios/baseline.yaml": {Data: []byte("{ apiVersion: harness.ccf.dev/v1alpha1, kind: Scenario, metadata: { name: baseline, description: x }, clock: \"2026-01-15T12:00:00Z\", state: " + state + " }")}}
	}
	const crates = "crate: [{ parent: depots/north, object: { name: depots/north/crates/a } }"
	for name, tc := range map[string]struct {
		files fs.FS
		want  string // the parent, and whether it has nothing
	}{
		"one that is empty":           {refgrpc.Contract, "depots/south true"},
		"both have crates":            {baseline("{ " + crates + ", { parent: depots/south, object: { name: depots/south/crates/b } }] }"), "depots/south false"},
		"the first one is empty":      {baseline("{ depot: [{ object: { name: depots/a } }, { object: { name: depots/north } }], " + crates + "] }"), "depots/a true"},
		"one parent":                  {baseline("{ depot: [{ object: { name: depots/north } }], " + crates + "] }"), ""},
		"no crate":                    {baseline("{ depot: [{ object: { name: depots/a } }, { object: { name: depots/b } }] }"), ""},
		"no baseline":                 {fstest.MapFS{}, ""},
		"a baseline that is not read": {fstest.MapFS{"scenarios/baseline.yaml": {Data: []byte("{")}}, ""},
	} {
		text, err := otherParents(tc.files, folder)
		if err != nil || (len(text) == 0) != (tc.want == "") {
			t.Errorf("%s: %v with %s", name, err, text)
			continue
		}
		if tc.want == "" {
			continue
		}
		var proposal struct{ Cases any }
		if err := yaml.Unmarshal(text, &proposal); err != nil {
			t.Fatal(err)
		}
		data, _ := yaml.Marshal(proposal.Cases)
		cases, err := contract.ParseCases("other-parent.yaml", data)
		if err != nil || len(cases.Operations) != 2 { // ListCrates and WatchCrates
			t.Errorf("%s: %v with %s", name, err, data)
			continue
		}
		for op, c := range cases.Operations {
			if got := fmt.Sprintf("%v %v", c.Params["parent"], c.Expect.Empty); got != tc.want || c.Expect.Resource != "crate" || c.Expect.Parent != c.Params["parent"] {
				t.Errorf("%s: %s has %+v with %+v", name, op, c, c.Expect)
			}
		}
	}
	// The key of a parent that has a parent itself can begin with a name that the object does not have.
	folder.Config.Resources = append([]contract.Resource{{Name: "region", Key: []string{"name"}}}, folder.Config.Resources...)
	folder.Config.Resources[1].Parent = "region"
	if text, err := otherParents(refgrpc.Contract, folder); err != nil || len(text) > 0 {
		t.Errorf("a parent below another one: %v with %s", err, text)
	}
}

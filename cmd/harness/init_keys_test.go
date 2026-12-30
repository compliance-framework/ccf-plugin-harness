package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// The places of Google's key are not those of a REST or GraphQL API beside a protobuf specification. That one is asked for
// as in a plan with one API.
func TestInitEmulatorWithAKeyBesideProtobuf(t *testing.T) {
	const listThings = `{ id: listThings, spec: rest, use: read, docs: "https://vendor.invalid/docs", pagination: none, errors: [] }, `
	bearer := strings.Replace(smallSpec, "components:", "security: [{ token: [] }]\ncomponents:\n  securitySchemes: { token: { type: http, scheme: bearer } }", 1)
	header := strings.Replace(smallSpec, "components:", "security: [{ key: [] }]\ncomponents:\n  securitySchemes: { key: { type: apiKey, in: header, name: X-Vendor-Key } }", 1)
	for name, tc := range map[string]struct {
		spec, auth string
		waits      bool
	}{
		"nobody says it":        {smallSpec, "kind: api-key", true},
		"beside a token":        {bearer, "kind: bearer, configKeys: [token] }, { kind: api-key", false},
		"the token has no kind": {bearer, "kind: api-key", true},
		"its header is there":   {header, "kind: api-key", false},
	} {
		plan, online := depotPlan(t, "depot.example.com", "kind: bearer", tc.auth, "{ id: depot.v1.Depot/GetCrate", listThings+"{ id: depot.v1.Depot/GetCrate",
			"specs: [", `specs: [{ id: rest, format: openapi, url: "`+vendorRepo+`things.yaml", version: "1", sha256: `+contract.Sum([]byte(tc.spec))+`, licence: MIT, vendored: true }, `)
		online[vendorRepo+"things.yaml"] = tc.spec
		root, out := pluginRepo(t), new(output)
		e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: out, stderr: out, transport: online}
		if err := run([]string{"scope", "check", "--manifest", plan}, e); err != nil {
			t.Errorf("%s: the check of the plan: %v\n%s", name, err, out)
			continue
		}
		if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-things", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--harness", "../.."}, e); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
			continue
		}
		dir := filepath.Join(root, "emulator")
		says := strings.Contains(out.String(), "the plan says api-key, and the specification rest does not say where the key goes")
		_, err := kit.New(os.DirFS(dir))
		if asks := strings.Contains(contents(t, dir)["harness.yaml"], "apiKeyHeaders: { \""+contract.KeyHeaderToWrite); says != tc.waits || asks != tc.waits || (err != nil) != tc.waits {
			t.Errorf("%s: a note: %v, a line to fill in: %v, and the emulator starts with %v\n%s", name, says, asks, err, out)
		}
	}
}

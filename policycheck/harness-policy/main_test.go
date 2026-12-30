package main

import (
	"bytes"
	"encoding/json"
	"io"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/policycheck"
)

func TestRun(t *testing.T) {
	const empty = `{"protocol": 5, "bundles": {}, "documents": {}, "evaluations": []}`
	for name, tc := range map[string]struct {
		args  []string
		in    string
		fails string
	}{
		"version":           {[]string{"version"}, "", ""},
		"a request":         {nil, empty, ""},
		"another word":      {[]string{"help"}, "", "the word version"},
		"no request":        {nil, "", "no request of this version"},
		"a field more":      {nil, `{"protocol": 5, "more": 1}`, "no request of this version"},
		"another protocol":  {nil, strings.Replace(empty, "5", "1", 1), "protocol"},
		"a secret in a bad": {nil, `{"protocol": "secret"}`, "no request of this version"},
	} {
		var out bytes.Buffer
		err := run(t.Context(), tc.args, strings.NewReader(tc.in), &out)
		if tc.fails == "" {
			var about policycheck.About
			if err != nil || json.Unmarshal(out.Bytes(), &about) != nil || about.Protocol != policycheck.Protocol {
				t.Errorf("%s: %v with %s", name, err, out.String())
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.fails) || strings.Contains(err.Error(), "secret") || out.Len() > 0 {
			t.Errorf("%s: %v with %s", name, err, out.String())
		}
	}
	if err := run(t.Context(), nil, strings.NewReader(empty), broken{}); err == nil {
		t.Error("an answer that nobody got is no error")
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestDescribe(t *testing.T) {
	info := func(version string) *debug.BuildInfo {
		return &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}, Main: debug.Module{Version: version}, Deps: []*debug.Module{{Path: "github.com/compliance-framework/api", Version: "v0.23.0"}, {Path: "github.com/open-policy-agent/opa", Version: "v1.23.0"}}}
	}
	for _, tc := range []struct {
		set  string
		info *debug.BuildInfo
		want policycheck.About
	}{
		{"", nil, policycheck.About{Protocol: 5}},
		{"v1.0.0", nil, policycheck.About{Protocol: 5, Version: "v1.0.0"}},
		{"", info("(devel)"), policycheck.About{Protocol: 5, Commit: "abc", Evaluator: "v0.23.0", OPA: "v1.23.0"}},
		{"", info("v1.2.3"), policycheck.About{Protocol: 5, Version: "v1.2.3", Commit: "abc", Evaluator: "v0.23.0", OPA: "v1.23.0"}},
		{"", info("v0.0.0-20260101000000-abcdefabcdef"), policycheck.About{Protocol: 5, Commit: "abc", Evaluator: "v0.23.0", OPA: "v1.23.0"}},
		{"v1.0.0-rc1", info("v1.2.3"), policycheck.About{Protocol: 5, Version: "v1.0.0-rc1", Commit: "abc", Evaluator: "v0.23.0", OPA: "v1.23.0"}},
	} {
		if got := describe(tc.set, tc.info); got != tc.want {
			t.Errorf("%q: got %+v, want %+v", tc.set, got, tc.want)
		}
	}
}

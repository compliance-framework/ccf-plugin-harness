package main

import (
	"runtime/debug"
	"testing"
)

func TestOwnVersion(t *testing.T) {
	t.Parallel()
	installed := &debug.BuildInfo{Main: debug.Module{Path: harnessModule, Version: "v0.2.0"}}
	checkout := &debug.BuildInfo{Main: debug.Module{Path: harnessModule, Version: "(devel)"}}
	other := &debug.BuildInfo{Main: debug.Module{Path: "example.com/other", Version: "v9.0.0"}}
	for _, c := range []struct {
		name, release string
		info          *debug.BuildInfo
		want          string
	}{
		{"the image of a release", "v0.3.0", checkout, "v0.3.0"},
		{"the image of a release candidate", "v0.3.0-rc1", nil, "v0.3.0-rc1"},
		{"a preview", "main-0123456", checkout, "(devel)"},
		{"go install", "", installed, "v0.2.0"},
		{"in another program", "", other, ""},
	} {
		if got := ownVersion(c.release, c.info); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

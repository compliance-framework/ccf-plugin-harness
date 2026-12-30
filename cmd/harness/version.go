package main

import (
	"cmp"
	"flag"
	"fmt"
	"runtime"
	"runtime/debug"
)

// version is set by the release build. A build by `go install` or `go tool` has the module's version
// in its build information instead.
var version string

func runVersion(e env, args []string) error {
	if err := e.parse(flag.NewFlagSet("version", flag.ContinueOnError), args); err != nil {
		return err
	}
	info, _ := debug.ReadBuildInfo()
	fmt.Fprintln(e.stdout, describeBuild(version, info))
	return nil
}

func describeBuild(release string, info *debug.BuildInfo) string {
	var module, commit, modified string
	if info != nil {
		module = info.Main.Version
		for _, s := range info.Settings {
			switch {
			case s.Key == "vcs.revision":
				commit = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				modified = ", modified"
			}
		}
	}
	return fmt.Sprintf("harness %s (commit %s%s, %s %s/%s)", cmp.Or(release, module, "(devel)"),
		cmp.Or(commit, "unknown"), modified, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

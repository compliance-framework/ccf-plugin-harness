// Command harness-policy evaluates policies again for `harness policy check`. It reads a request from its standard input and
// writes the response to its standard output, both JSON; `harness-policy version` says what it is. See policycheck.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"syscall"

	"github.com/compliance-framework/ccf-plugin-harness/policycheck"
)

// version is set by the release build.
var version string

// release is the version of a module that was released. One of a commit is longer.
var release = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness-policy:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	info, _ := debug.ReadBuildInfo()
	about := describe(version, info)
	switch {
	case len(args) == 1 && args[0] == "version":
		return json.NewEncoder(out).Encode(about)
	case len(args) > 0:
		return errors.New("it takes a request on its standard input, or the word version. harness policy check starts it")
	}
	var req policycheck.Request
	dec := json.NewDecoder(in)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return errors.New("the standard input has no request of this version")
	}
	response, err := policycheck.Evaluate(ctx, req)
	if err != nil {
		return err
	}
	response.About = about
	return json.NewEncoder(out).Encode(response)
}

func describe(set string, info *debug.BuildInfo) policycheck.About {
	out := policycheck.About{Protocol: policycheck.Protocol, Version: set}
	if info == nil {
		return out
	}
	if v := info.Main.Version; release.MatchString(v) {
		out.Version = cmp.Or(set, v)
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			out.Commit = setting.Value
		}
	}
	for _, dep := range info.Deps {
		switch dep.Path {
		case "github.com/compliance-framework/api":
			out.Evaluator = dep.Version
		case "github.com/open-policy-agent/opa":
			out.OPA = dep.Version
		}
	}
	return out
}

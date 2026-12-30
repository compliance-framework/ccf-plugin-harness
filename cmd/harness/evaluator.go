package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

// evaluator is the program harness-policy, which is a build of its own.
type evaluator struct {
	path    string
	about   policy.About
	environ []string // the variables by which a program finds the zones of times
}

// findEvaluator looks for harness-policy beside this program and then in PATH, and asks it what it is. It downloads nothing.
func (e env) findEvaluator(ctx context.Context) (*evaluator, error) {
	path := e.harnessPolicy
	if own, err := os.Executable(); path == "" && err == nil {
		if beside, err := exec.LookPath(filepath.Join(filepath.Dir(own), policy.Program)); err == nil {
			path = beside
		}
	}
	if path == "" {
		found, err := exec.LookPath(policy.Program)
		if err != nil {
			return nil, usagef("there is no %s beside this program or in PATH, and it evaluates the policies. In a clone of the harness: go build -C policycheck -o ../bin/ ./harness-policy", policy.Program)
		}
		path = found
	}
	ev := &evaluator{path: path, environ: zones(e.environ)}
	out, err := ev.start(ctx, nil, "version")
	if err != nil {
		return nil, usagef("%s: %w", path, err)
	}
	if err := json.Unmarshal(out, &ev.about); err != nil {
		return nil, usagef("%s does not say its version", path)
	}
	info, _ := debug.ReadBuildInfo()
	own, commit := evaluatorRelease(version, info), commitOf(info)
	fits, sure := compareBuilds(own, commit, ev.about)
	if ev.about.Protocol != policy.Protocol || !fits {
		return nil, usagef("%s is of another version (%s) than this harness (%s): take both from one release, or build both from one commit", path, named(ev.about), named(policy.About{Version: own, Commit: commit, Protocol: policy.Protocol}))
	}
	if !sure {
		fmt.Fprintf(e.stderr, "harness: note: %s is built from another commit (%s) than this harness (%s), so the two can disagree. Build both from one\n", path, cmp.Or(ev.about.Version, ev.about.Commit, "unknown"), commit)
	}
	return ev, nil
}

// compareBuilds says whether an evaluator fits to a harness of a release, or of a commit: one of another release does not, nor
// one that says nothing when the harness is a release. Builds of two commits can fit, and nobody is sure.
func compareBuilds(release, commit string, other policy.About) (fits, sure bool) {
	same := commit != "" && commit == other.Commit
	if release != "" {
		return release == other.Version || other.Version == "" && same, true
	}
	return true, commit == "" || same
}

// commitOf is the commit that a program was built from in a clone, or empty.
func commitOf(info *debug.BuildInfo) string {
	if info != nil {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return s.Value
			}
		}
	}
	return ""
}

// named says which build a program is. Two that are no release differ in the commit or the protocol.
func named(about policy.About) string {
	switch {
	case about.Version != "":
		return about.Version
	case about.Commit != "":
		return fmt.Sprintf("no release, commit %.12s, protocol %d", about.Commit, about.Protocol)
	}
	return fmt.Sprintf("no release, protocol %d", about.Protocol)
}

var releases = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$`)

// evaluatorRelease is the version of a released build, or empty.
func evaluatorRelease(set string, info *debug.BuildInfo) string {
	if set == "" && info != nil && releases.MatchString(info.Main.Version) {
		return info.Main.Version
	}
	return set
}

// evaluate is a policy.Evaluate.
func (ev *evaluator) evaluate(ctx context.Context, req *policy.Request) (*policy.Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	out, err := ev.start(ctx, body)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	var resp policy.Response
	if err := dec.Decode(&resp); err != nil {
		return nil, errors.New(policy.Program + " does not answer in its format")
	}
	return &resp, nil
}

// zones gives the variables by which the agent and its plugins find the zones of times. A policy can name the zone Local, and has
// to get the same one again.
func zones(environ []string) []string {
	return slices.DeleteFunc(slices.Clone(environ), func(entry string) bool {
		return !strings.HasPrefix(entry, "TZ=") && !strings.HasPrefix(entry, "ZONEINFO=")
	})
}

// start runs the program with nothing of the environment but the zones: it needs no more, and what is in one is not for it.
func (ev *evaluator) start(ctx context.Context, in []byte, args ...string) ([]byte, error) {
	var out, wrong bytes.Buffer
	cmd := exec.CommandContext(ctx, ev.path, args...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = append([]string{}, ev.environ...), bytes.NewReader(in), &out, &wrong
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("it was stopped")
		}
		first, _, _ := strings.Cut(strings.TrimSpace(wrong.String()), "\n")
		return nil, fmt.Errorf("%w: %s", err, strings.TrimPrefix(first, policy.Program+": "))
	}
	return out.Bytes(), nil
}

// Package env starts and stops the two Environments, on a task's machine and on a laptop: emulated, an emulator with the proxy
// before it, and ccf-e2e, the whole stack of package e2e/stack.
//
// Everything that it writes is in Root/emu. What it starts is in state.json there, and Down stops that and nothing else.
package env

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// The Environments.
const (
	Emulated = "emulated"
	CCFE2E   = "ccf-e2e"
)

// Where the emulator comes from.
const (
	FromImage  = "image"
	FromSource = "source"
	None       = "none"
)

// Registry is where the organization's images are.
const Registry = "ghcr.io/compliance-framework"

// Options are what `up` is asked for.
type Options struct {
	Mode     string // Emulated or CCFE2E
	Root     string
	Plugin   string
	Commit   string // a commit, a branch or HEAD, whose emulator is wanted
	Emulator string // FromImage, FromSource or None

	EmulatorDir   string // a folder, in the place of the published image or of Root/repo/emulator
	EmulatorImage string // an image, in the place of the published one
	HarnessImage  string // for the proxy of CCFE2E
	HarnessBinary string // the same: a program for Linux
	Harness       string // the version of the harness, when it is a release

	API, Agent string // versions, for CCFE2E
	Level      report.Level
	Engine     string // docker or container; empty is the first one that works
}

// System is the outside that this package works with.
type System struct {
	Environ []string
	Stderr  io.Writer // for what is said to the user
	Self    string    // the path of this program, which is also the proxy
	// Fetch builds the subsets of an emulator's folder that are not committed.
	Fetch func(ctx context.Context, dir string) error

	registry      string        // for tests; empty is Registry
	pullPatience  time.Duration // the same; 0 is 10 minutes
	pullInterval  time.Duration // the same; 0 is 15 seconds
	startPatience time.Duration // the same; 0 is a minute
}

func infraf(format string, args ...any) error {
	return &stack.InfraError{Err: fmt.Errorf(format, args...)}
}

func (s System) say(format string, args ...any) {
	_, _ = fmt.Fprintf(s.Stderr, "harness: "+format+"\n", args...)
}

func (s System) docker() stack.Docker { return stack.Docker{Environ: s.Environ} }

// stopPatience is for a proxy that waits for an answer of 90 seconds and then writes its reports.
const stopPatience = proxy.ClosingTime + 20*time.Second

var (
	pluginRule  = regexp.MustCompile(`^plugin-[a-z0-9-]+$`)
	commitRule  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._/-]*$`)
	versionRule = regexp.MustCompile(`^[0-9A-Za-z_][0-9A-Za-z._-]{0,127}$`)
	imageRule   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._:/@-]*$`)
)

// check refuses what is missing or malformed. It never repeats a value that could be anything.
func (o *Options) check() error {
	if o.Emulator == "" {
		o.Emulator = FromImage
	}
	needsCommit := o.Emulator == FromImage && o.EmulatorDir == "" && o.EmulatorImage == ""
	switch {
	case o.Mode != Emulated && o.Mode != CCFE2E:
		return fmt.Errorf("the Environment is %s or %s", Emulated, CCFE2E)
	case !pluginRule.MatchString(o.Plugin):
		return errors.New("--plugin must be the name of a plugin's repo, such as plugin-example")
	case o.Emulator != FromImage && o.Emulator != FromSource && o.Emulator != None:
		return errors.New("--emulator is image, source or none")
	case o.Mode == CCFE2E && o.Emulator != FromImage:
		return errors.New("ccf-e2e takes the emulator as an image only: leave --emulator out")
	case o.EmulatorDir != "" && o.EmulatorImage != "":
		return errors.New("--emulator-dir and --emulator-image exclude each other")
	case o.EmulatorImage != "" && o.Emulator != FromImage, o.EmulatorDir != "" && o.Emulator == None:
		return fmt.Errorf("--emulator %s has no use for --emulator-dir or --emulator-image", o.Emulator)
	case needsCommit && o.Commit == "":
		return errors.New("--commit is missing: a commit, a branch or HEAD of the plugin's repo. Without a published image give --emulator-dir or --emulator-image")
	case o.Commit != "" && (!commitRule.MatchString(o.Commit) || strings.Contains(o.Commit, "..") || strings.HasSuffix(o.Commit, "/")):
		return errors.New("--commit must be 40 hex digits, the name of a branch, or HEAD")
	}
	for flag, image := range map[string]string{"emulator-image": o.EmulatorImage, "harness-image": o.HarnessImage} {
		if image != "" && !imageRule.MatchString(image) {
			return fmt.Errorf("--%s is no name of an image", flag)
		}
	}
	if o.Mode == Emulated {
		return nil
	}
	if o.HarnessImage != "" && o.HarnessBinary != "" {
		return errors.New("--harness-image and --harness-binary exclude each other")
	}
	for flag, version := range map[string]*string{"api": &o.API, "agent": &o.Agent} {
		if *version == "" {
			return fmt.Errorf("--%s is missing: the released version to test with, such as 1.2.3", flag)
		}
		if !versionRule.MatchString(*version) {
			return fmt.Errorf("--%s is no version, such as 1.2.3", flag)
		}
		*version = imageTag(*version)
	}
	return nil
}

// imageTag is the tag of a released version: v1.2.3 of a repo is 1.2.3 of its image.
func imageTag(version string) string {
	if len(version) > 1 && version[0] == 'v' && version[1] >= '0' && version[1] <= '9' {
		return version[1:]
	}
	return version
}

// up is one start.
type up struct {
	System
	Options
	state *state
	d     stack.Engine
	arch  string // of the containers; empty without containers

	run     string // what the ready address has as contract.RunHeader; empty for the proxy of a stack
	nothing string // the state that the ready address says when there is no emulator
}

// Up starts an Environment and returns when it is ready. What it had started when it fails stays, for a look at it, and Down
// takes it away.
func Up(ctx context.Context, sys System, o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	dir, err := folderOf(o.Root)
	if err != nil {
		return err
	}
	o.Root = filepath.Dir(dir)
	if err := nothingUp(dir); err != nil {
		return err
	}
	u := &up{System: sys, Options: o}
	if u.d, err = stack.EngineOf(o.Engine, sys.Environ); err != nil {
		return err
	}
	if o.Emulator == FromImage {
		var note string
		if u.d, u.arch, note, err = stack.Choose(ctx, o.Engine, sys.Environ); err != nil {
			return err
		}
		u.say("%s", note)
	}
	ports := slices.Concat(proxyPorts, emulatorPorts)
	if o.Mode == CCFE2E {
		ports = append(ports, stackPorts...)
		if err := stack.Taken(ctx, u.d, ""); err != nil {
			return err
		}
	}
	if err := freePorts(ctx, u.d, ports); err != nil {
		return fmt.Errorf("%w. Nothing was started, and nothing was stopped", err)
	}
	image, version, err := u.emulatorImage(ctx) // before anything is written: most of what is wrong shows here
	if err != nil {
		return err
	}
	if o.Mode == CCFE2E {
		if err := u.harnessImage(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(o.Root, 0o755); err != nil {
		return err
	}
	unlock, err := lock(o.Root)
	if err != nil {
		return err
	}
	defer unlock()
	if err := errors.Join(ctx.Err(), nothingUp(dir)); err != nil { // another one could have come up in the meantime
		return err
	}
	if err := prepare(dir); err != nil {
		return err
	}
	u.state = &state{Mode: o.Mode, Engine: u.d.Name(), ID: newID(), Started: time.Now().UTC(), dir: dir}
	if err := u.state.save(); err != nil {
		return err
	}
	if err := u.bringUp(ctx, image, version); err != nil {
		return fmt.Errorf("%w\nWhat was started is still there. harness env down --root %s takes it away", err, o.Root)
	}
	return nil
}

func nothingUp(dir string) error {
	if old, err := readState(dir); err != nil || old != nil {
		return errors.Join(err, fmt.Errorf("%s is there already: an Environment is up, or one did not come up to its end. Take it away first: harness env down --root %s", filepath.Join(dir, stateFile), filepath.Dir(dir)))
	}
	return nil
}

func (u *up) bringUp(ctx context.Context, image, version string) error {
	if u.Mode == CCFE2E {
		return u.startStack(ctx, image, version)
	}
	tools, err := u.tools(ctx, "opa")
	if err != nil {
		return err
	}
	switch u.Emulator {
	case None:
		err = u.startNothing(StateNone)
	case FromSource:
		u.state.Reload = &reload{Source: u.EmulatorDir, LogLevel: u.Level.String()}
		if u.state.Reload.Source == "" {
			u.state.Reload.Source = filepath.Join(u.Root, "repo", "emulator")
		} else if u.state.Reload.Source, err = filepath.Abs(u.EmulatorDir); err != nil {
			return err
		}
		if err = u.state.save(); err == nil {
			err = u.startSource(ctx)
		}
	default:
		err = u.startImage(ctx, image)
	}
	if err != nil {
		return err
	}
	return u.ready(ctx, tools)
}

// ready writes env.sh and says where everything is.
func (u *up) ready(ctx context.Context, tools map[string]string) error {
	if err := u.await(ctx, "the proxy", "proxy", u.askProxy); err != nil {
		return err
	}
	set := map[string]string{}
	if u.nothing == "" {
		var err error
		creds := filepath.Join(u.state.dir, "creds")
		if set, err = stack.Variables(u.state.contractDir(), filepath.Join(creds, "creds.json"), stack.Endpoint, proxy.ModeEndpoint, "client", creds); err != nil {
			return err
		}
	}
	if err := writeEnv(u.state.dir, set, tools); err != nil {
		return err
	}
	switch u.nothing {
	case "":
	case StateBroken:
		u.say("%s is up WITHOUT the emulator, which does not build or ends at once. Repair %s, and start it with harness env reload --root %s", u.Mode, u.state.Reload.Source, u.Root)
		return nil
	default:
		u.say("%s is ready, without an emulator", u.Mode)
		return nil
	}
	u.say("%s is ready. The proxy, in the place of the vendor, is %s/, and the emulator's admin API is %s", u.Mode, stack.Endpoint, stack.EmulatorAdmin)
	u.say("the variables for a client are in %s, and the reports in %s", filepath.Join(u.state.dir, envFile), filepath.Join(u.state.dir, "reports"))
	if u.Mode == CCFE2E {
		u.say("the CCF API is %s. The sign-in of its admin is in %s", stack.API, filepath.Join(u.state.dir, "stack.json"))
	}
	return nil
}

const envFile = "env.sh"

// writeEnv writes the variables for a shell. Only the owner can read it, since it has the emulator's credentials.
func writeEnv(dir string, set, tools map[string]string) error {
	var b strings.Builder
	b.WriteString("# Written by harness env. Read it with: . " + filepath.Join(dir, envFile) + "\n")
	quoted := func(text string) string { return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'" }
	var folders []string
	for _, name := range slices.Sorted(maps.Keys(tools)) {
		if folder := filepath.Dir(tools[name]); strings.HasPrefix(folder, dir) {
			folders = append(folders, folder)
		}
	}
	if len(folders) > 0 {
		b.WriteString("export PATH=" + quoted(strings.Join(folders, ":")) + ":\"$PATH\"\n")
	}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		b.WriteString("export " + name + "=" + quoted(set[name]) + "\n")
	}
	return files.Write(dir, envFile, []byte(b.String()), 0o600)
}

// copyOut copies out of an image. The container that it takes is written down first, as any other.
func (u *up) copyOut(ctx context.Context, image, from, to string) error {
	name := u.state.name("copy")
	if !slices.Contains(u.state.Containers, name) {
		u.state.Containers = append(u.state.Containers, name)
		if err := u.state.save(); err != nil {
			return err
		}
	}
	return u.d.CopyOut(ctx, stack.Copy{Name: name, Start: u.state.ID, Image: image, From: from, To: to})
}

func (u *up) tools(ctx context.Context, names ...string) (map[string]string, error) {
	image := u.HarnessImage
	if image == "" && u.Harness != "" {
		image = u.published("ccf-plugin-harness", imageTag(u.Harness))
	}
	t := stack.Tools{Engine: u.d, Environ: u.Environ, Dir: filepath.Join(u.state.dir, "tools"), Image: image, Log: u.Stderr, CopyOut: u.copyOut}
	return t.Get(ctx, names...)
}

// folderOf gives the absolute Root/emu.
func folderOf(root string) (string, error) {
	if root == "" {
		return "", errors.New("--root is empty")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(root); err == nil { // docker wants the real place, and macOS has links on the way to its temporary folders
		root = real
	}
	if strings.ContainsAny(root, ",:\"\n") {
		return "", errors.New("--root must be a path without a comma, a colon, a quote or a line break: docker reads them as something else")
	}
	return filepath.Join(root, "emu"), nil
}

// prepare makes the folder of the harness ready for a start. The reports and the tools of earlier ones stay.
func prepare(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s is not a folder", dir)
	default:
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(dir, markFile)); err != nil && len(entries) > 0 {
			return fmt.Errorf("%s has files that the harness did not make. Give another --root", dir)
		}
	}
	// Docker would make a missing folder as root.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := files.Write(dir, markFile, []byte("harness env keeps its files here, and removes them.\n"), 0o644); err != nil {
		return err
	}
	if err := clean(dir, "contract"); err != nil {
		return err
	}
	for name, mode := range map[string]fs.FileMode{"creds": 0o700, "contract": 0o755, "reports": 0o755, "bin": 0o755} {
		if err := os.MkdirAll(filepath.Join(dir, name), mode); err != nil {
			return err
		}
	}
	return nil
}

// clean takes away what belongs to one start: everything with a credential, the programs, and more by name.
func clean(dir string, more ...string) error {
	err := stack.CleanSecrets(dir)
	for _, name := range append([]string{"bin", "build", envFile, "." + envFile + ".tmp", "." + stateFile + ".tmp", "ca.pem", "contract.part"}, more...) {
		err = errors.Join(err, os.RemoveAll(filepath.Join(dir, name)))
	}
	return err
}

// notInUse takes the stack for `down`. A harness e2e run that is at work on it needs its credentials.
func notInUse(dir string) (release func() error, err error) {
	release, err = stack.Lock(filepath.Dir(dir), "harness env down")
	if _, busy := errors.AsType[*stack.BusyError](err); busy {
		return nil, infraf("%w. Nothing was stopped", err)
	}
	return release, err
}

// Down stops what `up` started under a root, and nothing else. The reports and the logs stay.
func Down(ctx context.Context, sys System, root string) error {
	dir, err := folderOf(root)
	if err != nil {
		return err
	}
	unlock, err := lock(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer unlock()
	s, err := readState(dir)
	if err != nil {
		return err
	}
	if s == nil {
		if _, err := os.Lstat(filepath.Join(dir, markFile)); err == nil { // the folder is the harness's own, and somebody took that file away
			release, err := notInUse(dir)
			if err != nil {
				return err
			}
			defer func() { _ = release() }()
			if err := clean(dir); err != nil {
				return err
			}
		}
		sys.say("there is no %s, so nothing is stopped. An Environment with another --root needs the same one here", filepath.Join(dir, stateFile))
		return nil
	}
	if s.Project != "" {
		release, err := notInUse(dir)
		if err != nil {
			return err
		}
		defer func() { _ = release() }()
	}
	if err := s.end(ctx, "proxy", "emulator"); err != nil {
		return err
	}
	d, err := stack.EngineOf(s.Engine, sys.Environ)
	if err != nil {
		return err
	}
	for len(s.Containers) > 0 {
		if err := d.RemoveContainer(ctx, s.Containers[0]); err != nil {
			return err
		}
		s.Containers = s.Containers[1:]
		if err := s.save(); err != nil {
			return err
		}
	}
	if s.Project != "" {
		left, err := stack.Down(ctx, d, dir, s.ID)
		if err != nil {
			return err
		}
		if left != "" {
			sys.say("the stack from %s is another one, and is left alone", left)
		}
	}
	for _, image := range s.Images {
		if err := d.RemoveImage(ctx, image); err != nil {
			return err
		}
	}
	if err := clean(dir); err != nil {
		return err
	}
	if err := files.Remove(dir, stateFile); err != nil { // the last thing: until then `down` can be repeated
		return err
	}
	sys.say("%s is down. The reports are still in %s", s.Mode, filepath.Join(dir, "reports"))
	return nil
}

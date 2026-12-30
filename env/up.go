package env

import (
	"cmp"
	"context"
	"crypto/rand"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // it never fails
	return hex.EncodeToString(b)
}

func (u *up) published(repo, tag string) string {
	if u.registry != "" {
		return path.Join(u.registry, repo) + ":" + tag
	}
	return Registry + "/" + repo + ":" + tag
}

// emulatorImage finds the image of the emulator, and gives its name and what it is called in a report. Both are empty when
// there is none, or when it is yet to be built.
func (u *up) emulatorImage(ctx context.Context) (image, version string, err error) {
	switch {
	case u.Emulator != FromImage:
		return "", "", nil
	case u.EmulatorDir != "":
		if info, err := os.Stat(u.EmulatorDir); err != nil || !info.IsDir() {
			return "", "", errors.New("--emulator-dir is no folder")
		}
		return "", "a folder", nil
	case u.EmulatorImage != "":
		if !u.d.HasImage(ctx, u.EmulatorImage) {
			if err := u.d.Pull(ctx, u.EmulatorImage); err != nil {
				return "", "", err
			}
		}
		return u.EmulatorImage, u.EmulatorImage, nil
	}
	tree, err := u.tree(ctx)
	if err != nil {
		return "", "", err
	}
	tag := "tree-" + tree[:12]
	image = u.published(u.Plugin+"-emulator", tag)
	return image, tag, u.pull(ctx, image)
}

var treeRule = regexp.MustCompile(`^[0-9a-f]{40}$`)

// tree asks GitHub for the hash of the folder emulator at a commit.
func (u *up) tree(ctx context.Context) (string, error) {
	program, err := exec.LookPath("gh")
	if err != nil {
		return "", infraf("gh is not installed, and it asks GitHub for the emulator of --commit. Without it give --emulator-dir or --emulator-image")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "api", "repos/compliance-framework/"+u.Plugin+"/git/trees/"+u.Commit)
	cmd.Env = u.Environ
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		said := strings.TrimSpace(stderr.String())
		if slices.ContainsFunc([]string{"HTTP 404", "HTTP 409", "HTTP 422"}, func(status string) bool { return strings.Contains(said, status) }) { // 409 is a repo without a commit
			return "", fmt.Errorf("%s has no commit or branch %s, or there is no such repo that gh can see", u.Plugin, u.Commit)
		}
		return "", infraf("gh cannot ask GitHub: %w: %s", err, said)
	}
	var answer struct {
		Tree []struct{ Path, Type, SHA string } `json:"tree"`
	}
	if err := json.Unmarshal(out, &answer); err != nil {
		return "", infraf("the answer of GitHub is no JSON")
	}
	for _, entry := range answer.Tree {
		if entry.Path == "emulator" && entry.Type == "tree" && treeRule.MatchString(entry.SHA) {
			return entry.SHA, nil
		}
	}
	return "", fmt.Errorf("%s has no emulator at %s: there is no folder of that name", u.Plugin, u.Commit)
}

// pull waits for an image: the merge that publishes it can be minutes old.
func (u *up) pull(ctx context.Context, image string) error {
	if u.d.HasImage(ctx, image) {
		return nil // a tag of a tree never moves
	}
	patience, interval := cmp.Or(u.pullPatience, 10*time.Minute), cmp.Or(u.pullInterval, 15*time.Second)
	waiting, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	var last error
	for first := true; ; first = false {
		err := u.d.Pull(waiting, image)
		if err == nil {
			return nil
		}
		if waiting.Err() == nil || last == nil {
			last = err
		}
		if first && waiting.Err() == nil {
			u.say("%s cannot be pulled yet. Its build can take some minutes, so this tries again for %v", image, patience)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waiting.Done():
			return infraf("%s is not there after %v: %w", image, patience, last)
		case <-time.After(interval):
		}
	}
}

// harnessImage settles which image the proxy of the stack has. With a program it is built later.
func (u *up) harnessImage() error {
	if u.HarnessImage != "" {
		return nil
	}
	if u.HarnessBinary == "" {
		if u.Harness != "" {
			u.HarnessImage = u.published("ccf-plugin-harness", imageTag(u.Harness))
			return nil
		}
		if runsOnLinux(u.Self, u.arch) != nil {
			return errors.New("this harness is no release, so there is no image of it for the proxy. Give --harness-image, or --harness-binary with a build for Linux: CGO_ENABLED=0 GOOS=linux GOARCH=" + u.arch + " go build ./cmd/harness")
		}
		u.HarnessBinary = u.Self
	}
	if err := runsOnLinux(u.HarnessBinary, u.arch); err != nil {
		return fmt.Errorf("--harness-binary: %w. Build it with CGO_ENABLED=0 GOOS=linux GOARCH=%s go build ./cmd/harness", err, u.arch)
	}
	return nil
}

// runsOnLinux wants a program that runs in a container which has nothing else.
func runsOnLinux(program, arch string) error {
	f, err := elf.Open(program)
	if _, ok := errors.AsType[*elf.FormatError](err); ok {
		return errors.New("the file is no program for Linux")
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]; f.Machine != machine {
		return fmt.Errorf("the program is not for %s, which the containers here have", arch)
	}
	for _, part := range f.Progs {
		if part.Type == elf.PT_INTERP {
			return errors.New("the program needs the libraries of a system, and the container has none")
		}
	}
	return nil
}

// startStack starts ccf-e2e.
func (u *up) startStack(ctx context.Context, image, version string) error {
	tools, err := u.tools(ctx, stack.ToolNames...)
	if err != nil {
		return err
	}
	if image == "" {
		if image, err = u.buildImage(ctx); err != nil {
			return err
		}
	}
	if u.HarnessBinary != "" {
		if u.HarnessImage, err = u.wrap(ctx, "proxy", map[string]string{"harness": u.HarnessBinary}, `ENTRYPOINT ["/harness"]`); err != nil {
			return err
		}
	}
	if err := u.copyContract(ctx, image); err != nil {
		return err
	}
	agent := u.published("agent", u.Agent)
	if u.d.NeedsHarness() {
		if agent, err = u.agentImage(ctx, agent); err != nil {
			return err
		}
	}
	s := stack.New(stack.Stack{Root: u.Root, Plugin: u.Plugin, Tools: tools,
		Versions: stack.Versions{Harness: u.harnessVersion(), API: u.API, Agent: u.Agent, Emulator: version},
		Settings: stack.Settings{Start: u.state.ID, User: user(), EmulatorImage: image, HarnessImage: u.HarnessImage, APIImage: u.published("api", u.API), AgentImage: agent, LogLevel: u.Level.String()}}, u.d)
	u.state.Project = stack.Project
	if err := u.state.save(); err != nil {
		return err
	}
	u.say("starts the stack. The first time its images are pulled, which can take minutes")
	if err := s.Start(ctx, u.state.reportsName()); err != nil {
		return err
	}
	return u.ready(ctx, tools)
}

// agentImage is the image of the agent with one program more: /harness, which waits for the files of a run and then starts the
// agent.
func (u *up) agentImage(ctx context.Context, agent string) (string, error) {
	program := u.HarnessBinary
	if program == "" {
		program = filepath.Join(u.state.dir, "bin", "harness-linux")
		if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
			return "", err
		}
		if !u.d.HasImage(ctx, u.HarnessImage) {
			if err := u.d.Pull(ctx, u.HarnessImage); err != nil {
				return "", err
			}
		}
		if err := u.copyOut(ctx, u.HarnessImage, "/harness", program); err != nil {
			return "", fmt.Errorf("the program in the image of the harness: %w", err)
		}
		if err := os.Chmod(program, 0o755); err != nil { // container gives a file that it copies another mode
			return "", err
		}
	}
	return u.imageOf(ctx, "agent", "FROM "+agent, map[string]string{"harness": program}, "")
}

func (u *up) harnessVersion() string {
	if u.Harness != "" {
		return u.Harness
	}
	return "unreleased"
}

func user() string { return fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()) }

// reportsName is the name of a folder for the reports of one proxy. They sort by time.
func (s *state) reportsName() string { return time.Now().UTC().Format("20060102-150405") + "-" + s.ID }

// What the ready address says when there is no emulator. Neither is the "ready" of a proxy.
const (
	StateNone   = "no-emulator"
	StateBroken = "emulator-does-not-build"
)

// startNothing answers at the ready address when there is no emulator.
func (u *up) startNothing(state string) error {
	u.nothing, u.run = state, u.state.ID
	return u.state.start("proxy", u.Self, bare(u.Environ), "env", "no-emulator", "--id", u.state.ID, "--state", state)
}

// brokenError is an emulator whose folder is at fault: it does not build, or the program ends at once.
type brokenError struct{ err error }

func (e *brokenError) Error() string { return e.err.Error() }
func (e *brokenError) Unwrap() error { return e.err }

// startImage starts the emulator in a container, and the proxy as a process.
func (u *up) startImage(ctx context.Context, image string) error {
	var err error
	if image == "" {
		if image, err = u.buildImage(ctx); err != nil {
			return err
		}
	}
	if err := u.copyContract(ctx, image); err != nil {
		return err
	}
	name := u.state.name("emulator")
	u.state.Containers = append(u.state.Containers, name)
	if err := u.state.save(); err != nil {
		return err
	}
	e := stack.Emulator{Name: name, Image: image, User: user(), Creds: filepath.Join(u.state.dir, "creds")}
	if level := stack.EmulatorArgs(u.Level.String()); level != "" {
		e.Args = append(e.Args, level)
	}
	if err := u.d.RunEmulator(ctx, e); err != nil {
		return err
	}
	ask := func(ctx context.Context) error {
		if err := stack.Answers(ctx, stack.EmulatorAdmin+"/info"); err != nil {
			return err
		}
		if err := u.d.Credentials(ctx, name, e.Creds); err != nil {
			return err
		}
		return u.askEmulator(ctx)
	}
	if err := u.await(ctx, "the emulator", name, ask); err != nil {
		return err
	}
	return u.startProxy(u.state.contractDir(), u.Level.String())
}

func (s *state) contractDir() string {
	if s.Reload != nil {
		return s.Reload.Contract
	}
	return filepath.Join(s.dir, "contract")
}

func isFolder(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.IsDir()
}

// startProxy starts this program as the proxy. It does not wait for it.
func (u *up) startProxy(contractDir, level string) error {
	u.run = u.state.reportsName()
	return u.state.start("proxy", u.Self, bare(u.Environ), "proxy", "--contract", contractDir, "--upstream", "http://127.0.0.1:18090",
		"--creds", filepath.Join(u.state.dir, "creds", "creds.json"), "--out", filepath.Join(u.state.dir, "reports", u.run), "--ca-out", filepath.Join(u.state.dir, "ca.pem"),
		"--mode", "endpoint", "--listen", "127.0.0.1:18080", "--forward", "127.0.0.1:18081", "--log-level", level)
}

// bare is the environment for a process that stays. It gets no credential of the user or of the task: an emulator is built
// from a branch that nobody has read yet.
func bare(environ []string) []string {
	var out []string
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains([]string{"PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "LANG", "TZ"}, name) {
			out = append(out, entry)
		}
	}
	return out
}

func (u *up) copyContract(ctx context.Context, image string) error {
	if err := u.copyOut(ctx, image, "/contract/.", filepath.Join(u.state.dir, "contract")); err != nil {
		return fmt.Errorf("the contract files of the emulator's image: %w", err)
	}
	_, err := contract.Open(os.DirFS(filepath.Join(u.state.dir, "contract")))
	return err
}

// buildImage makes an image of an emulator's folder. It builds the program here and not with the folder's Dockerfile, which
// cannot see a harness that go.mod replaces by a checkout.
func (u *up) buildImage(ctx context.Context) (string, error) {
	dir, err := filepath.Abs(u.EmulatorDir)
	if err != nil {
		return "", err
	}
	if dir, err = u.fetched(ctx, dir); err != nil {
		return "", err
	}
	program := filepath.Join(u.state.dir, "bin", "emulator-linux")
	if err := u.build(ctx, dir, program, "GOOS=linux", "GOARCH="+u.arch); err != nil {
		return "", err
	}
	parts := map[string]string{"emulator": program}
	for _, name := range []string{"scope.json", "spec.lock", "harness.yaml", "spec", "scenarios"} {
		parts["contract/"+name] = filepath.Join(dir, name)
	}
	return u.wrap(ctx, "emulator", parts, `ENTRYPOINT ["/emulator", "--listen", "0.0.0.0:18090", "--creds-out", "/creds/creds.json"]`)
}

// wrap makes an image that has some files and nothing else.
func (u *up) wrap(ctx context.Context, what string, parts map[string]string, entry string) (string, error) {
	return u.imageOf(ctx, what, "FROM scratch", parts, entry)
}

// imageOf makes an image of another one and some files. parts are files and folders by their place in it.
func (u *up) imageOf(ctx context.Context, what, from string, parts map[string]string, entry string) (string, error) {
	build := filepath.Join(u.state.dir, "build")
	if err := os.RemoveAll(build); err != nil {
		return "", err
	}
	for to, file := range parts {
		if err := copyTree(file, filepath.Join(build, "files", filepath.FromSlash(to))); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(build, "Dockerfile"), []byte(from+"\nCOPY files/ /\n"+entry+"\n"), 0o644); err != nil {
		return "", err
	}
	image := u.state.name(what)
	u.state.Images = append(u.state.Images, image)
	if err := u.state.save(); err != nil {
		return "", err
	}
	if err := u.d.Build(ctx, image, u.arch, build); err != nil {
		return "", err
	}
	return image, os.RemoveAll(build)
}

// copyTree copies a file or a folder, which every user can read then. It follows no link.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		below, err := filepath.Rel(from, name)
		if err != nil {
			return err
		}
		target := filepath.Join(to, below)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is a link or no regular file", name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644|info.Mode().Perm()&0o111)
	})
}

// fetched gives an emulator's folder with every subset of a specification. When some are missing and the folder is read-only,
// it is a copy in Root/emu.
func (u *up) fetched(ctx context.Context, dir string) (string, error) {
	err := u.Fetch(ctx, dir)
	if !errors.Is(err, fs.ErrPermission) && !errors.Is(err, syscall.EROFS) {
		return dir, err
	}
	copied := filepath.Join(u.state.dir, "contract")
	if err := os.RemoveAll(copied); err != nil {
		return "", err
	}
	if err := copyTree(dir, copied); err != nil {
		return "", err
	}
	return copied, u.Fetch(ctx, copied)
}

// build builds the main package of an emulator's folder. What the compiler says goes to the user.
func (s System) build(ctx context.Context, dir, program string, environ ...string) error {
	compiler, err := exec.LookPath("go")
	if err != nil {
		return infraf("the emulator is built with go, and there is none")
	}
	pkg := "."
	if isFolder(filepath.Join(dir, "cmd")) {
		pkg = "./cmd"
	}
	cmd := exec.CommandContext(ctx, compiler, "build", "-trimpath", "-o", program, pkg)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, append(slices.Concat(s.Environ, []string{"CGO_ENABLED=0"}), environ...), s.Stderr, s.Stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &brokenError{fmt.Errorf("%s does not build: %w", dir, err)}
	}
	return nil
}

// startSource builds the emulator of a folder and starts it with the proxy. Before that folder is there, it starts what
// answers in their place, so that a first build can begin. With one that is broken it does the same: somebody has to be able
// to repair it here.
func (u *up) startSource(ctx context.Context) error {
	if !isFolder(u.state.Reload.Source) {
		return u.startNothing(StateNone)
	}
	program, contractDir, err := u.buildSource(ctx)
	if err == nil {
		err = u.runSource(ctx, program, contractDir)
	}
	if _, ok := errors.AsType[*brokenError](err); !ok {
		return err
	}
	u.say("%v", err)
	return u.standIn(ctx)
}

// standIn takes away what is left of a broken emulator, and answers in its place.
func (u *up) standIn(ctx context.Context) error {
	if err := u.state.end(ctx, "emulator"); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(u.state.dir, "creds")); err != nil { // so that nobody takes them for those of an emulator
		return err
	}
	return u.startNothing(StateBroken)
}

func (u *up) buildSource(ctx context.Context) (program, contractDir string, err error) {
	if contractDir, err = u.fetched(ctx, u.state.Reload.Source); err != nil {
		_, unreachable := errors.AsType[*specs.UnreachableError](err)
		_, unreadable := errors.AsType[*specs.UnreadableError](err)
		if ctx.Err() == nil && !unreachable && !unreadable { // the files of the folder are wrong, and not the network
			err = &brokenError{fmt.Errorf("the specifications of %s: %w", u.state.Reload.Source, err)}
		}
		return "", "", err
	}
	if _, err := contract.Open(os.DirFS(contractDir)); err != nil { // the proxy would refuse them later
		return "", "", &brokenError{fmt.Errorf("the contract files of %s: %w", u.state.Reload.Source, err)}
	}
	program = filepath.Join(u.state.dir, "bin", "emulator-"+u.state.ID)
	next := program + ".next"
	if err := u.build(ctx, contractDir, next); err != nil {
		return "", "", err
	}
	return program, contractDir, nil
}

// runSource puts the program that was built last in its place, and starts it and the proxy.
func (u *up) runSource(ctx context.Context, program, contractDir string) error {
	if err := os.Rename(program+".next", program); err != nil {
		return err
	}
	u.state.Reload.Contract = contractDir
	creds := filepath.Join(u.state.dir, "creds")
	if err := os.RemoveAll(creds); err != nil { // those of the last emulator are worth nothing
		return err
	}
	if err := os.MkdirAll(creds, 0o700); err != nil {
		return err
	}
	args := []string{"--listen", "127.0.0.1:18090", "--creds-out", filepath.Join(creds, "creds.json")}
	if level := stack.EmulatorArgs(u.state.Reload.LogLevel); level != "" {
		args = append(args, level)
	}
	if err := u.state.start("emulator", program, bare(u.Environ), args...); err != nil {
		return err
	}
	if err := u.await(ctx, "the emulator", "emulator", u.askEmulator); err != nil {
		if ctx.Err() != nil || !u.ended(ctx, "emulator") {
			return err
		}
		if err := released(ctx, u.d, emulatorPorts); err != nil { // it is not at fault
			return fmt.Errorf("the emulator could not start: %w", err)
		}
		return &brokenError{err}
	}
	return u.startProxy(contractDir, u.state.Reload.LogLevel)
}

// Reload builds the emulator of `up --emulator source` again and starts it and the proxy anew. When it does not build,
// everything stays as it was. When the new one ends at once, the ready address says that there is none. Both are failures.
func Reload(ctx context.Context, sys System, root string) error {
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
		return fmt.Errorf("there is no %s: nothing is up. Start with harness env up, and give the same --root", filepath.Join(dir, stateFile))
	}
	if s.Reload == nil {
		return errors.New("only an Environment with --emulator source can be loaded again")
	}
	d, err := stack.EngineOf(s.Engine, sys.Environ)
	if err != nil {
		return err
	}
	u := &up{System: sys, Options: Options{Mode: s.Mode, Root: filepath.Dir(dir), Emulator: FromSource}, state: s, d: d}
	if !isFolder(s.Reload.Source) {
		return fmt.Errorf("there is no emulator at %s yet", s.Reload.Source)
	}
	program, contractDir, err := u.buildSource(ctx)
	if err != nil {
		return err
	}
	if err := s.end(ctx, "proxy", "emulator"); err != nil {
		return err
	}
	if err := released(ctx, u.d, slices.Concat(proxyPorts, emulatorPorts)); err != nil {
		return fmt.Errorf("%w. So nothing runs for %s now. When they are free, harness env reload starts it", err, u.Root)
	}
	failed := u.runSource(ctx, program, contractDir)
	if _, ok := errors.AsType[*brokenError](failed); ok {
		if err := u.standIn(ctx); err != nil {
			return errors.Join(failed, err)
		}
	} else if failed != nil {
		return failed
	}
	tools, err := u.tools(ctx, "opa")
	if err != nil {
		return errors.Join(failed, err)
	}
	return errors.Join(failed, u.ready(ctx, tools))
}

// await waits for an answer of a program of this start, which ask knows from others. It ends early when the container or the
// process has ended.
func (u *up) await(ctx context.Context, what, who string, ask func(context.Context) error) error {
	patience := cmp.Or(u.startPatience, time.Minute)
	waiting, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	for {
		err := ask(waiting)
		if u.ended(waiting, who) { // also after a good answer: it can be the last one
			return infraf("%s has ended. The end of its log:\n%s", what, u.logOf(ctx, who))
		}
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waiting.Done():
			return infraf("%s does not answer after %v: %w. The end of its log:\n%s", what, patience, err, u.logOf(ctx, who))
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// askEmulator wants the emulator that wrote the credentials of this start.
func (u *up) askEmulator(ctx context.Context) error {
	_, answer, err := stack.Ask(ctx, stack.EmulatorAdmin+"/info")
	if err != nil {
		return err
	}
	return sameStart(answer, filepath.Join(u.state.dir, "creds", "creds.json"))
}

// sameStart wants an emulator to be the one that wrote a creds.json.
func sameStart(answer []byte, file string) error {
	credentials, err := files.Read(os.DirFS(filepath.Dir(file)), filepath.Base(file)) // with docker the emulator can put a link there
	if err != nil {
		return fmt.Errorf("something answers, and the emulator has not written its credentials: %w", err)
	}
	var info, creds struct{ Instance string } // an older kit has none
	if json.Unmarshal(answer, &info) != nil || json.Unmarshal(credentials, &creds) != nil || info != creds {
		return errors.New("another program answers in its place")
	}
	return nil
}

// askProxy wants the program that this start has put at the ready address, in the state that is right for it.
func (u *up) askProxy(ctx context.Context) error {
	header, answer, err := stack.Ask(ctx, stack.Endpoint+contract.ReadyPath)
	if err != nil {
		return err
	}
	return u.isOwn(header, answer)
}

func (u *up) isOwn(header http.Header, answer []byte) error {
	var is struct{ State string }
	if json.Unmarshal(answer, &is) != nil || is.State != cmp.Or(u.nothing, "ready") || u.run != "" && header.Get(contract.RunHeader) != u.run {
		return errors.New("another program answers in its place")
	}
	return nil
}

// ended tells whether a container or a process of this start has ended.
func (u *up) ended(ctx context.Context, who string) bool {
	for _, p := range u.state.Processes {
		if p.Name == who {
			return !u.state.runs(p)
		}
	}
	if !slices.Contains(u.state.Containers, who) {
		return false // a service of the stack, which was waited for already
	}
	return u.d.Ended(ctx, who)
}

func (u *up) logOf(ctx context.Context, who string) string {
	if slices.Contains(u.state.Containers, who) {
		return u.d.Logs(ctx, who, 15)
	}
	data, _ := os.ReadFile(u.state.log(who))
	return stack.LastLines(string(data), 15)
}

// NoEmulator answers at the ready address in the place of a proxy, until ctx ends. A call of a client fails there.
func NoEmulator(ctx context.Context, id, state string) error {
	if state != StateNone && state != StateBroken {
		return fmt.Errorf("the state is %s or %s", StateNone, StateBroken)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(contract.ReadyPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(contract.RunHeader, id)
		_, _ = w.Write([]byte(`{"state":"` + state + `"}` + "\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "harness: no emulator runs here ("+state+"). When its folder is right, harness env reload starts it", http.StatusServiceUnavailable)
	})
	server := &http.Server{Addr: "127.0.0.1:18080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		return &stack.InfraError{Err: err}
	case <-ctx.Done():
		return server.Close()
	}
}

// StateAt gives the state of an Environment without an emulator. It is empty for one that has an emulator, and when nothing or
// something else answers.
func StateAt(ctx context.Context, ready string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ready, nil)
	if err != nil {
		return ""
	}
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req) // past any proxy
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct{ State string }
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&answer) != nil || answer.State != StateNone && answer.State != StateBroken {
		return ""
	}
	return answer.State
}

package stack

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/parcel"
)

// Container runs Apple's container. Each container is a virtual machine there, and there is no compose, so this starts the
// services of compose.yaml one by one.
//
// Three things are different from docker, and the rest follows from them. No name of a container leads to it without a setting
// of the whole Mac, so the services get each other's addresses. There is no healthcheck, so this asks. And files can be
// copied only while a container runs. So one that needs them before its program begins starts with `harness env wait`, gets
// them by `harness env put`, and what it wrote comes out by `harness env get`. No folder of the Mac is mounted, and there is
// no volume.
type Container struct {
	Environ []string // of the command
}

// oldestContainer is the version that this was made and tried with.
var oldestContainer = [3]int{1, 7, 1}

// Name is container.
func (Container) Name() string { return ContainerEngine }

// Run runs one command and gives what it printed.
func (c Container) Run(ctx context.Context, args ...string) (string, error) {
	return output(ctx, ContainerEngine, c.Environ, args...)
}

var versionText = regexp.MustCompile(`version (\d+)\.(\d+)\.(\d+)`)

// Answers tells whether there is a container that works, and gives the architecture of its containers.
func (c Container) Answers(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	said, err := c.Run(ctx, "--version")
	if err != nil {
		return "", err
	}
	found := versionText.FindStringSubmatch(said)
	if found == nil {
		return "", infraf("the program container on the PATH does not say its version, so it may not be Apple's")
	}
	var version [3]int
	for i := range version {
		version[i], _ = strconv.Atoi(found[i+1])
	}
	if slices.Compare(version[:], oldestContainer[:]) < 0 {
		return "", infraf("container %d.%d.%d is too old: the harness was made for %d.%d.%d and later. Update it from https://github.com/apple/container/releases", version[0], version[1], version[2], oldestContainer[0], oldestContainer[1], oldestContainer[2])
	}
	if _, err := c.Run(ctx, "list", "--quiet"); err != nil {
		return "", infraf("container does not answer. Start it with: container system start. %w", err)
	}
	return runtime.GOARCH, nil // it runs on the processor of the Mac
}

// HasImage tells whether an image is on this machine.
func (c Container) HasImage(ctx context.Context, ref string) bool {
	_, err := c.Run(ctx, "image", "inspect", ref)
	return err == nil
}

// Pull gets an image.
func (c Container) Pull(ctx context.Context, ref string) error {
	_, err := c.Run(ctx, "image", "pull", "--progress", "none", ref)
	return err
}

// Build makes an image of a folder with a Dockerfile. The first build starts the builder of container, which stays.
// With --quiet 1.7.1 makes the image and does not come to its end.
func (c Container) Build(ctx context.Context, tag, arch, dir string) error {
	return built(ctx, ContainerEngine, "container builder status. container builder stop ends it, and the next build starts it again", c.Environ, "build", "--progress", "plain", "--platform", "linux/"+arch, "--tag", tag, dir)
}

// RemoveImage takes an image away. One that is not there any more is no error.
func (c Container) RemoveImage(ctx context.Context, ref string) error {
	_, err := c.Run(ctx, "image", "delete", "--force", ref)
	return err
}

// thing is a container or a network, as list gives it.
type thing struct {
	ID            string
	Configuration struct {
		Labels map[string]string
		Image  struct{ Reference string }
		Ports  []struct{ HostPort, Count int } `json:"publishedPorts"`
	}
	Status struct {
		State    string
		Networks []struct {
			Address string `json:"ipv4Address"`
		}
	}
}

const isRunning = "running"

func (c Container) list(ctx context.Context, args ...string) ([]thing, error) {
	text, err := c.Run(ctx, append(args, "--format", "json")...)
	if err != nil {
		return nil, err
	}
	var out []thing
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, infraf("the list of container cannot be read: %w", err)
	}
	return out, nil
}

// find gives a container by its name, or nil.
func (c Container) find(ctx context.Context, name string) (*thing, error) {
	all, err := c.list(ctx, "list", "--all")
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(all, func(t thing) bool { return t.ID == name }); i >= 0 {
		return &all[i], nil
	}
	return nil, nil //nolint:nilnil // there is none, which is no error
}

// Ended tells whether a container is there and does not run any more.
func (c Container) Ended(ctx context.Context, name string) bool {
	t, err := c.find(ctx, name)
	return err == nil && t != nil && t.Status.State != isRunning
}

// Logs gives the end of what a container said.
func (c Container) Logs(ctx context.Context, name string, lines int) string {
	out, _ := c.Run(ctx, "logs", "-n", strconv.Itoa(lines), name)
	return out
}

// RemoveContainer takes a container away. One that is not there any more is no error.
func (c Container) RemoveContainer(ctx context.Context, name string) error {
	t, err := c.find(ctx, name)
	if err != nil || t == nil {
		return err
	}
	_, err = c.Run(ctx, "delete", "--force", name)
	return err
}

// Publisher names the containers behind a port.
func (c Container) Publisher(ctx context.Context, port int) string {
	all, _ := c.list(ctx, "list")
	var out []string
	for _, t := range all {
		for _, p := range t.Configuration.Ports {
			if port >= p.HostPort && port < p.HostPort+max(p.Count, 1) {
				out = append(out, t.ID)
			}
		}
	}
	return strings.Join(out, " and ")
}

// NeedsHarness is true: the agent gets its files by `harness env put`.
func (Container) NeedsHarness() bool { return true }

// CopyOut copies out of an image. It has to run for that: an emulator stays, and /harness is the program of the harness's own
// image, which can wait.
func (c Container) CopyOut(ctx context.Context, of Copy) error {
	if err := c.RemoveContainer(ctx, of.Name); err != nil { // of a command that was killed
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_ = c.RemoveContainer(ctx, of.Name)
	}()
	args := []string{"run", "--detach", "--progress", "none", "--name", of.Name, "--label", StartLabel + "=" + of.Start, "--memory", "512M", "--user", "0:0", of.Image}
	if of.From == harnessProgram {
		args = append(args, "env", "wait", "/tmp/files", "-")
	}
	if _, err := c.Run(ctx, args...); err != nil {
		return err
	}
	part := of.To + ".part"
	if err := c.copy(ctx, of.Name, strings.TrimSuffix(of.From, "/."), part); err != nil {
		return fmt.Errorf("%w. The end of its log:\n%s", err, c.Logs(ctx, of.Name, 15))
	}
	return replace(part, of.To)
}

// copy copies a file or a folder out of a container that runs. It cannot see a tmpfs.
func (c Container) copy(ctx context.Context, name, from, to string) error {
	if err := os.RemoveAll(to); err != nil { // with a folder that is there the copy would go below it
		return err
	}
	if _, err := c.Run(ctx, "copy", name+":"+from, to); err != nil {
		return err
	}
	return fromContainer(to, from)
}

// RunEmulator starts an emulator on its own.
func (c Container) RunEmulator(ctx context.Context, e Emulator) error {
	_, err := c.Run(ctx, append([]string{"run", "--detach", "--progress", "none", "--name", e.Name, "--memory", "512M", "--user", "0:0", "--publish", "127.0.0.1:18090:18090", e.Image}, e.Args...)...)
	return err
}

// Credentials copies what an emulator wrote to /creds. Only the owner can read the copy.
func (c Container) Credentials(ctx context.Context, name, creds string) error {
	own, err := private(filepath.Dir(creds)) // container gives the copy the modes of the image
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(own) }()
	part := filepath.Join(own, "creds")
	if err := c.copy(ctx, name, "/creds", part); err != nil {
		return err
	}
	if err := onlyForOwner(part); err != nil {
		return err
	}
	return replace(part, creds)
}

// harnessProgram is where the image of the harness has it, and with this engine that of the agent.
const harnessProgram = "/harness"

// containerOf is the name of the container of a service.
func containerOf(service string) string { return Project + "-" + service }

// hosts are the addresses of the services that run, by the names of the services.
func (c Container) hosts(ctx context.Context) (map[string]string, error) {
	all, err := c.list(ctx, "list")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, t := range all {
		service, ours := strings.CutPrefix(t.ID, containerOf(""))
		if !ours || len(t.Status.Networks) == 0 {
			continue
		}
		address, err := netip.ParsePrefix(t.Status.Networks[0].Address)
		if err != nil {
			return nil, infraf("the address of %s cannot be read: %w", t.ID, err)
		}
		out[service] = address.Addr().String()
	}
	return out, nil
}

// services gives those of compose.yaml with the addresses of what runs.
func (c Container) services(ctx context.Context, s *Stack, more map[string]string) (map[string]serviceSpec, error) {
	hosts, err := c.hosts(ctx)
	if err != nil {
		return nil, err
	}
	set := s.values()
	maps.Copy(set, more)
	for name, address := range hosts {
		set["HARNESS_E2E_"+strings.ToUpper(name)+"_HOST"] = address
	}
	return readServices(set)
}

func (c Container) up(ctx context.Context, s *Stack, anew bool, names ...string) error {
	all, err := c.services(ctx, s, nil)
	if err != nil {
		return err
	}
	if !anew {
		names = before(all, names...)
	}
	for _, name := range names {
		t, err := c.find(ctx, containerOf(name))
		if err != nil {
			return err
		}
		if t != nil && t.Status.State == isRunning && !anew {
			continue
		}
		if err := c.remove(ctx, s, name); err != nil {
			return err
		}
		if all, err = c.services(ctx, s, nil); err != nil { // the one before it has its address now
			return err
		}
		if err := c.start(ctx, s, containerOf(name), all[name]); err != nil {
			return err
		}
		if err := c.bring(ctx, containerOf(name), all[name]); err != nil {
			return err
		}
		if err := c.healthy(ctx, name, all[name]); err != nil {
			return err
		}
	}
	return nil
}

// start runs the container of a service. One that needs files waits for them.
func (c Container) start(ctx context.Context, s *Stack, name string, of serviceSpec) error {
	args, forget, err := arguments(s, name, of, "--detach")
	if err != nil {
		return err
	}
	defer forget()
	return stream(ctx, ContainerEngine, c.Environ, Streams{}, args...)
}

// arguments are those of the command that runs the container of a service. Its variables are in a file, which forget takes
// away: when the container runs, nobody reads it any more.
func arguments(s *Stack, name string, of serviceSpec, more ...string) (args []string, forget func(), err error) {
	own := of.Container
	forget = func() {}
	args = append([]string{"run"}, more...)
	args = append(args, "--progress", "none", "--name", name, "--network", Project, "--memory", own.Memory)
	for _, key := range sortedKeys(of.Labels) {
		args = append(args, "--label", key+"="+of.Labels[key])
	}
	for _, port := range of.Ports {
		args = append(args, "--publish", port)
	}
	for _, folder := range of.Tmpfs {
		args = append(args, "--tmpfs", folder)
	}
	if of.ReadOnly && own.Out == "" && own.Files == "" { // its files are in no mount
		args = append(args, "--read-only")
	}
	if own.Root {
		args = append(args, "--user", "0:0")
	}
	command := of.Command
	if len(own.Command) > 0 {
		command = own.Command
	}
	command = append(slices.Clone(command), own.Args...)
	command = append(slices.Clone(of.Entry), command...)
	if own.Files != "" {
		wait := []string{harnessProgram, "env", "wait"}
		if own.Relay != "" {
			wait = append(wait, "--relay="+own.Relay)
		}
		command = slices.Concat(wait, []string{own.Files}, command)
	}
	if len(command) > 0 && (len(of.Entry) > 0 || own.Files != "") {
		args = append(args, "--entrypoint", command[0])
		command = command[1:]
	}
	if len(of.Environment) > 0 {
		var file string
		if file, err = environFile(s.Dir(), of.Environment); err != nil {
			return nil, nil, err
		}
		forget = func() { _ = os.RemoveAll(filepath.Dir(file)) }
		args = append(args, "--env-file", file)
	}
	return append(append(args, of.Image), command...), forget, nil
}

// environFile writes the variables of a container to a file that only its owner can read: the arguments of a program can be
// read by everybody.
func environFile(dir string, set map[string]string) (string, error) {
	own, err := private(dir)
	if err != nil {
		return "", err
	}
	file, err := os.OpenFile(filepath.Join(own, "environ"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", errors.Join(err, os.RemoveAll(own))
	}
	for _, name := range sortedKeys(set) {
		if strings.ContainsAny(set[name], "\r\n") {
			err = errors.Join(err, fmt.Errorf("the variable %s has more than one line", name))
		}
		_, wrote := fmt.Fprintf(file, "%s=%s\n", name, set[name])
		err = errors.Join(err, wrote)
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return "", errors.Join(err, os.RemoveAll(own))
	}
	return file.Name(), nil
}

// bring gives a container that runs the files that it waits for.
func (c Container) bring(ctx context.Context, name string, of serviceSpec) error {
	if of.Container.Files == "" {
		return nil
	}
	var items []parcel.Item
	for _, in := range of.Container.In {
		items = append(items, parcel.Item{From: in.Source, To: in.Target})
	}
	r, w := io.Pipe()
	go func() { _ = w.CloseWithError(parcel.Write(w, items...)) }()
	defer func() { _ = r.Close() }()
	if err := stream(ctx, ContainerEngine, c.Environ, Streams{In: r}, "exec", "--interactive", name, harnessProgram, "env", "put", of.Container.Files); err != nil {
		return fmt.Errorf("the files of %s: %w", name, err)
	}
	return nil
}

// receive opens the parcel that a command writes, in the folder of the stack.
func receive(dir string, send func(io.Writer) error) error {
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := parcel.Open(r, dir)
		_, _ = io.Copy(io.Discard, r) // whoever writes comes to its end
		done <- err
	}()
	err := send(w)
	_ = w.Close()
	if opened := <-done; err == nil {
		err = opened
	}
	return err
}

// healthy waits for a service with a healthcheck. It is the command that compose has the engine run.
func (c Container) healthy(ctx context.Context, name string, of serviceSpec) error {
	check := of.Healthcheck
	if check == nil {
		return nil
	}
	if len(check.Test) != 2 || check.Test[0] != "CMD-SHELL" {
		return fmt.Errorf("compose.yaml: the healthcheck of %s is no CMD-SHELL", name)
	}
	var err error
	for range check.Retries {
		if err = c.one(ctx, time.Duration(check.Timeout), "exec", containerOf(name), "sh", "-c", check.Test[1]); err == nil {
			return nil
		}
		if c.Ended(ctx, containerOf(name)) {
			return infraf("%s has ended", name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(check.Interval)):
		}
	}
	return infraf("%s is not ready: %w", name, err)
}

func (c Container) one(ctx context.Context, patience time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	_, err := c.Run(ctx, args...)
	return err
}

// proxyFiles is the folder of the proxy in its container.
const proxyFiles = "/work/emu"

// endProxy ends the proxy, takes its reports out and stops its container. One that does not run any more has none to give.
func (c Container) endProxy(ctx context.Context, s *Stack) error { return c.stopProxy(ctx, s.Dir()) }

func (c Container) stopProxy(ctx context.Context, dir string) error {
	name := containerOf("proxy")
	t, err := c.find(ctx, name)
	if err != nil || t == nil || t.Status.State != isRunning {
		return err
	}
	if err := c.take(ctx, dir, "--end", proxyFiles, "reports"); err != nil {
		return fmt.Errorf("the reports of the proxy: %w", err)
	}
	return c.one(ctx, time.Minute, "stop", name)
}

func (c Container) proxyReady(ctx context.Context, s *Stack) error {
	if err := c.take(ctx, s.Dir(), proxyFiles, path.Base(AgentCA)); err != nil {
		return fmt.Errorf("the certificate of the proxy: %w", err)
	}
	return nil
}

// take gets files out of the proxy's container.
func (c Container) take(ctx context.Context, dir string, args ...string) error {
	limited, cancel := context.WithTimeout(ctx, takePatience)
	defer cancel()
	err := receive(dir, func(w io.Writer) error {
		return stream(limited, ContainerEngine, c.Environ, Streams{Out: w}, append([]string{"exec", containerOf("proxy"), harnessProgram, "env", "get"}, args...)...)
	})
	if err != nil && limited.Err() != nil && ctx.Err() == nil {
		return infraf("container exec did not give them in %v", takePatience)
	}
	return err
}

// takePatience is for a proxy that ends first. Without it a machine that hangs would hold `down` for ever.
var takePatience = stopPatience

func (c Container) remove(ctx context.Context, _ *Stack, names ...string) error {
	for _, name := range names {
		if err := c.RemoveContainer(ctx, containerOf(name)); err != nil {
			return err
		}
	}
	return nil
}

func (c Container) exec(ctx context.Context, _ *Stack, streams Streams, name string, args ...string) error {
	run := []string{"exec"}
	if streams.In != nil {
		run = append(run, "--interactive")
	}
	return stream(ctx, ContainerEngine, c.Environ, streams, append(append(run, containerOf(name)), args...)...)
}

func (c Container) running(ctx context.Context, _ *Stack, name string) bool {
	t, err := c.find(ctx, containerOf(name))
	return err != nil || t != nil && t.Status.State == isRunning
}

func (c Container) logs(ctx context.Context, _ *Stack, out io.Writer, lines int, names ...string) error {
	for _, name := range names {
		for line := range strings.Lines(c.Logs(ctx, containerOf(name), lines)) {
			if _, err := fmt.Fprintf(out, "%s | %s\n", name, strings.TrimRight(line, "\n")); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c Container) agent(ctx context.Context, s *Stack, name, config string, log io.Writer) (int, error) {
	all, err := c.services(ctx, s, map[string]string{"HARNESS_E2E_AGENT_CONFIG": config})
	if err != nil {
		return 0, err
	}
	args, forget, err := arguments(s, name, all["agent"])
	if err != nil {
		return 0, err
	}
	defer forget()
	done, brought := make(chan struct{}), make(chan error, 1)
	go func() { brought <- c.bringAgent(ctx, name, all["agent"], forget, done) }()
	ran := stream(ctx, ContainerEngine, c.Environ, Streams{Out: log, Err: log}, args...)
	close(done)
	if err := <-brought; err != nil && ctx.Err() == nil {
		return 0, errors.Join(err, ran)
	}
	if ctx.Err() != nil {
		return 0, cmp.Or(ran, ctx.Err())
	}
	// The exit code of the command is the agent's or its own. When it could not start the agent it has removed the container.
	t, err := c.settled(ctx, name)
	if err != nil {
		return 0, cmp.Or(ran, err)
	}
	if t == nil {
		return 0, infraf("the agent did not run: %w", cmp.Or(ran, errors.New("container does not say why")))
	}
	if t.Status.State == isRunning {
		return 0, infraf("the command that runs the agent has ended, and its container still runs after %v: %w", settlePatience, cmp.Or(ran, errors.New("container does not say why")))
	}
	var code interface{ ExitCode() int }
	if errors.As(ran, &code) {
		return code.ExitCode(), nil
	}
	return 0, ran
}

// settlePatience is for the list of container, which can be behind the command that ran a container: with 1.7.1 by 1.4 s on a
// busy Mac.
var settlePatience = 10 * time.Second

// settled gives a container whose command has ended, or nil when there is none. One that still runs after settlePatience is
// given as it is.
func (c Container) settled(ctx context.Context, name string) (*thing, error) {
	for end := time.Now().Add(settlePatience); ; {
		t, err := c.find(ctx, name)
		if err != nil || t == nil || t.Status.State != isRunning || time.Now().After(end) {
			return t, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// bringAgent waits until the agent's container runs, takes the file with its key away, which would be there for the whole run,
// and gives it its files. A container that comes to its end without them did not run. Without files `harness env wait` would
// never end, so a failure takes the container away.
func (c Container) bringAgent(ctx context.Context, name string, of serviceSpec, forget func(), done <-chan struct{}) error {
	for {
		if t, err := c.find(ctx, name); err == nil && t != nil && t.Status.State == isRunning {
			break
		}
		select {
		case <-done:
			return errors.New("the container of the agent did not run")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	forget()
	err := c.bring(ctx, name, of)
	if err != nil {
		err = errors.Join(err, c.RemoveContainer(context.WithoutCancel(ctx), name))
	}
	return err
}

func (c Container) removeAgent(ctx context.Context, name string) error {
	return c.RemoveContainer(ctx, name)
}

func (c Container) agents(ctx context.Context, start string) ([]string, error) {
	all, err := c.list(ctx, "list", "--all")
	var names []string
	for _, t := range all {
		if strings.HasPrefix(t.ID, agentPrefix) && t.Configuration.Labels[StartLabel] == start {
			names = append(names, t.ID)
		}
	}
	return names, err
}

// relayed is the API for the agent: the relay in its container, as compose.yaml has it.
const relayed = "127.0.0.1:18000"

// addresses are private ones, for which the agent's client of registries speaks plain HTTP too.
func (c Container) addresses(ctx context.Context, _ *Stack) (addresses, error) {
	hosts, err := c.hosts(ctx)
	if err != nil {
		return addresses{}, err
	}
	for _, name := range []string{"api", "registry", "proxy"} {
		if hosts[name] == "" {
			return addresses{}, infraf("the %s of the stack does not run", name)
		}
	}
	return addresses{api: relayed, registry: hosts["registry"] + ":5000", proxy: hosts["proxy"] + ":18080"}, nil
}

func (c Container) owners(ctx context.Context) ([]owner, error) {
	networks, err := c.list(ctx, "network", "list")
	if err != nil {
		return nil, err
	}
	containers, err := c.list(ctx, "list", "--all")
	if err != nil {
		return nil, err
	}
	dirs := map[string]string{}
	var out []owner
	for _, t := range networks {
		if dir := t.Configuration.Labels[rootLabel]; dir != "" || t.ID == Project { // that one is in the way, whoever made it
			start := t.Configuration.Labels[StartLabel]
			dirs[start] = dir
			out = append(out, owner{start, dir})
		}
	}
	for _, t := range containers {
		if !strings.HasPrefix(t.ID, containerOf("")) {
			continue
		}
		start := t.Configuration.Labels[StartLabel]
		out = append(out, owner{start, dirs[start]})
	}
	return out, nil
}

// claim makes the network of the stack, which has no way out: nothing in it needs the internet when it runs, and a plugin whose
// client does not take the proxy must not get to the vendor. Its ports are on this machine all the same. A second one of a name
// is an error, and the first one is good only when this start made it: another one can have a way out.
func (c Container) claim(ctx context.Context, start, dir string) error {
	_, err := c.Run(ctx, "network", "create", "--internal", "--label", StartLabel+"="+start, "--label", rootLabel+"="+dir, Project)
	if err == nil {
		return nil
	}
	all, listed := c.list(ctx, "network", "list")
	if listed != nil {
		return err
	}
	for _, t := range all {
		if t.ID == Project {
			return taken(c, []owner{{t.Configuration.Labels[StartLabel], t.Configuration.Labels[rootLabel]}}, start)
		}
	}
	return err
}

func (c Container) takeDown(ctx context.Context, dir, start string) error {
	own := func(args ...string) ([]string, error) {
		all, err := c.list(ctx, args...)
		var names []string
		for _, t := range all {
			if t.Configuration.Labels[StartLabel] == start {
				names = append(names, t.ID)
			}
		}
		return names, err
	}
	containers, err := own("list", "--all")
	if err != nil {
		return err
	}
	var lost error // the stack goes away without them too, and then `down` can be repeated
	if slices.Contains(containers, containerOf("proxy")) {
		lost = c.stopProxy(ctx, dir)
	}
	for _, name := range containers {
		if err := c.RemoveContainer(ctx, name); err != nil {
			return errors.Join(lost, err)
		}
	}
	networks, err := own("network", "list")
	if err != nil || len(networks) == 0 {
		return errors.Join(lost, err)
	}
	_, err = c.Run(ctx, append([]string{"network", "delete"}, networks...)...)
	return errors.Join(lost, err)
}

func (Container) byHand() string {
	return "remove the containers whose names begin with " + Project + " or " + agentPrefix + ", with container delete --force, and then: container network delete " + Project
}

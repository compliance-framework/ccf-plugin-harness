package stack

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// InfraError is something outside of the harness that is missing, does not answer or is in the way: docker, an image, a port.
// It is exit code 3.
type InfraError struct{ Err error }

func (e *InfraError) Error() string { return e.Err.Error() }
func (e *InfraError) Unwrap() error { return e.Err }

func infraf(format string, args ...any) error { return &InfraError{Err: fmt.Errorf(format, args...)} }

// Docker runs the docker command.
type Docker struct {
	Environ []string // of the command
}

// Name is docker.
func (Docker) Name() string { return DockerEngine }

// Run runs one command and gives what it printed.
func (d Docker) Run(ctx context.Context, args ...string) (string, error) {
	return output(ctx, DockerEngine, d.environ(), args...)
}

// Stream runs one command with its files.
func (d Docker) Stream(ctx context.Context, s Streams, args ...string) error {
	return stream(ctx, DockerEngine, d.environ(), s, args...)
}

func (d Docker) environ() []string { return append(slices.Clone(d.Environ), "DOCKER_CLI_HINTS=false") }

// Answers tells whether there is a docker that works, and gives the architecture of its containers, such as arm64.
func (d Docker) Answers(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	arch, err := d.Run(ctx, "version", "--format", "{{.Server.Arch}}")
	if err != nil {
		if _, ran := errors.AsType[*EngineError](err); !ran && ctx.Err() == nil {
			return "", err // there is none
		}
		return "", infraf("docker does not answer. Is it started? %w", err)
	}
	if _, err := d.Run(ctx, "compose", "version", "--short"); err != nil {
		return "", infraf("docker has no compose plugin: %w", err)
	}
	return arch, nil
}

// HasImage tells whether an image is on this machine.
func (d Docker) HasImage(ctx context.Context, ref string) bool {
	_, err := d.Run(ctx, "image", "inspect", "--format", "{{.Id}}", ref)
	return err == nil
}

// Pull gets an image.
func (d Docker) Pull(ctx context.Context, ref string) error {
	_, err := d.Run(ctx, "pull", "--quiet", ref)
	return err
}

// Build makes an image of a folder with a Dockerfile.
func (d Docker) Build(ctx context.Context, tag, arch, dir string) error {
	return built(ctx, DockerEngine, "docker buildx ls", d.Environ, "build", "--quiet", "--platform", "linux/"+arch, "--tag", tag, dir)
}

// RemoveImage takes an image away. One that is not there any more is no error.
func (d Docker) RemoveImage(ctx context.Context, ref string) error {
	_, err := d.Run(ctx, "image", "rm", "--force", ref)
	return unless(err, "No such image")
}

// RemoveContainer takes a container away with its volumes. One that is not there any more is no error.
func (d Docker) RemoveContainer(ctx context.Context, name string) error {
	_, err := d.Run(ctx, "container", "rm", "--force", "--volumes", name)
	return unless(err, "No such container")
}

func unless(err error, said string) error {
	if err != nil && strings.Contains(err.Error(), said) {
		return nil
	}
	return err
}

// RunEmulator starts an emulator on its own.
func (d Docker) RunEmulator(ctx context.Context, e Emulator) error {
	_, err := d.Run(ctx, append([]string{"run", "--detach", "--name", e.Name, "--user", e.User, "--read-only", "--tmpfs", "/tmp", "--publish", "127.0.0.1:18090:18090",
		"--mount", "type=bind,source=" + e.Creds + ",target=/creds", e.Image}, e.Args...)...)
	return err
}

// Credentials does nothing: the emulator has the folder itself.
func (Docker) Credentials(context.Context, string, string) error { return nil }

// NeedsHarness is false: compose mounts the files of the agent.
func (Docker) NeedsHarness() bool { return false }

// Ended tells whether a container is there and does not run any more.
func (d Docker) Ended(ctx context.Context, name string) bool {
	status, err := d.Run(ctx, "inspect", "--format", "{{.State.Status}}", name)
	return err == nil && status != "running" && status != "created"
}

// Logs gives the end of what a container said.
func (d Docker) Logs(ctx context.Context, name string, lines int) string {
	var out strings.Builder
	_ = d.Stream(ctx, Streams{Out: &out, Err: &out}, "logs", "--tail", strconv.Itoa(lines), name)
	return strings.TrimSpace(out.String())
}

// Publisher names the containers behind a port.
func (d Docker) Publisher(ctx context.Context, port int) string {
	out, _ := d.Run(ctx, "ps", "--filter", "publish="+strconv.Itoa(port), "--format", "{{.Names}}")
	return strings.Join(strings.Fields(out), " and ")
}

// compose runs docker compose on the project.
func (d Docker) compose(ctx context.Context, s *Stack, streams Streams, more []string, args ...string) error {
	var environ []string
	for _, entry := range d.Environ {
		if !strings.HasPrefix(entry, "COMPOSE_") { // the user's own files, profiles and names are for other projects
			environ = append(environ, entry)
		}
	}
	for name, value := range s.values() {
		environ = append(environ, name+"="+value)
	}
	return Docker{Environ: append(environ, more...)}.Stream(ctx, streams, append([]string{"compose", "--progress=quiet", "--project-name=" + Project, "--project-directory=" + s.Dir(), "--file=" + filepath.Join(s.Dir(), composeFile), "--env-file=" + os.DevNull}, args...)...)
}

func (d Docker) up(ctx context.Context, s *Stack, anew bool, services ...string) error {
	args := []string{"up", "--detach"}
	if anew {
		args = append(args, "--no-deps", "--force-recreate")
	}
	return d.compose(ctx, s, Streams{}, nil, append(args, services...)...)
}

func (d Docker) endProxy(ctx context.Context, s *Stack) error {
	return d.compose(ctx, s, Streams{}, nil, "stop", fmt.Sprintf("--timeout=%d", int(stopPatience.Seconds())), "proxy")
}

func (Docker) proxyReady(context.Context, *Stack) error { return nil }

func (d Docker) remove(ctx context.Context, s *Stack, services ...string) error {
	return d.compose(ctx, s, Streams{}, nil, append([]string{"rm", "--stop", "--force", "--volumes"}, services...)...)
}

func (d Docker) exec(ctx context.Context, s *Stack, streams Streams, service string, args ...string) error {
	return d.compose(ctx, s, streams, nil, append([]string{"exec", "-T", service}, args...)...)
}

func (d Docker) running(ctx context.Context, s *Stack, service string) bool {
	var ids bytes.Buffer
	return d.compose(ctx, s, Streams{Out: &ids}, nil, "ps", "--status=running", "--quiet", service) != nil || ids.Len() > 0
}

func (d Docker) logs(ctx context.Context, s *Stack, out io.Writer, lines int, services ...string) error {
	return d.compose(ctx, s, Streams{Out: out, Err: out}, nil, append([]string{"logs", "--no-color", fmt.Sprintf("--tail=%d", lines)}, services...)...)
}

func (d Docker) agent(ctx context.Context, s *Stack, name, config string, log io.Writer) (int, error) {
	ran := d.compose(ctx, s, Streams{Out: log, Err: log}, []string{"HARNESS_E2E_AGENT_CONFIG=" + config}, "run", "--no-deps", "--no-TTY", "--name="+name, "agent")
	if ctx.Err() != nil {
		return 0, ran
	}
	// The exit code of compose is the agent's or its own. Docker knows which.
	state, err := d.Run(ctx, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", name)
	if err != nil {
		return 0, cmp.Or(ran, err)
	}
	var status string
	var exitCode int
	if _, err := fmt.Sscan(state, &status, &exitCode); err != nil || status != "exited" {
		return 0, infraf("the agent did not run (%s): %w", state, cmp.Or(ran, errors.New("docker does not say why")))
	}
	return exitCode, nil
}

func (d Docker) removeAgent(ctx context.Context, name string) error {
	_, err := d.Run(ctx, "rm", "--force", "--volumes", name)
	return unless(err, "No such container")
}

func (d Docker) agents(ctx context.Context, start string) ([]string, error) {
	out, err := d.Run(ctx, "ps", "--all", "--filter", "label="+StartLabel+"="+start, "--filter", "name="+agentPrefix, "--format", "{{.Names}}")
	return strings.Fields(out), err
}

// addresses are the names of the services.
func (Docker) addresses(context.Context, *Stack) (addresses, error) {
	return addresses{api: strings.TrimPrefix(AgentAPI, "http://"), registry: AgentRegistry, proxy: strings.TrimPrefix(AgentEndpoint, "http://")}, nil
}

func (d Docker) owners(ctx context.Context) ([]owner, error) {
	containers, err := d.Run(ctx, "ps", "--all", "--filter", "label=com.docker.compose.project="+Project, "--format", `{{.Label "`+StartLabel+`"}}|{{.Label "com.docker.compose.project.working_dir"}}`)
	if err != nil {
		return nil, err
	}
	claims, err := d.Run(ctx, "volume", "ls", "--filter", "label="+rootLabel, "--format", `{{.Label "`+StartLabel+`"}}|{{.Label "`+rootLabel+`"}}`)
	if err != nil {
		return nil, err
	}
	var out []owner
	for line := range strings.Lines(containers + "\n" + claims) {
		if start, dir, found := strings.Cut(strings.TrimSpace(line), "|"); found {
			out = append(out, owner{start, dir})
		}
	}
	return out, nil
}

// claimVolume is an empty volume, which is nowhere mounted. To make a volume is one step for docker, and a second one of that
// name is the first one again. So of two stacks that start at the same time one has it.
const claimVolume = Project + "-claim"

func (d Docker) claim(ctx context.Context, start, dir string) error {
	if _, err := d.Run(ctx, "volume", "create", "--label", StartLabel+"="+start, "--label", rootLabel+"="+dir, claimVolume); err != nil {
		return err
	}
	// Compose can take a network that is there already, and one of somebody else can have a way out.
	there, err := d.Run(ctx, "network", "ls", "--format", `{{.Name}}|{{.Label "`+StartLabel+`"}}`)
	if err != nil {
		return err
	}
	for line := range strings.Lines(there) {
		if name, of, _ := strings.Cut(strings.TrimSpace(line), "|"); name == closedNetwork && of != start {
			return infraf("the network %s is there already, and not from this start. If it is yours: docker network rm %s", name, name)
		}
	}
	return nil
}

// closedNetwork is the network of the agent, as compose names it.
const closedNetwork = Project + "_closed"

func (d Docker) takeDown(ctx context.Context, _, start string) error {
	own := func(args ...string) ([]string, error) {
		out, err := d.Run(ctx, append(args, "--quiet", "--filter", "label="+StartLabel+"="+start)...)
		return strings.Fields(out), err
	}
	containers, err := own("ps", "--all")
	if err != nil {
		return err
	}
	if len(containers) > 0 {
		for _, args := range [][]string{{"stop"}, {"rm", "--force", "--volumes"}} { // the proxy has its own time to write its reports
			if _, err := d.Run(ctx, append(args, containers...)...); unless(err, "No such container") != nil {
				return err
			}
		}
	}
	for _, kind := range []string{"network", "volume"} {
		names, err := own(kind, "ls")
		if err != nil {
			return err
		}
		if len(names) == 0 {
			continue
		}
		if _, err := d.Run(ctx, append([]string{kind, "rm"}, names...)...); err != nil {
			return err
		}
	}
	return nil
}

func (Docker) byHand() string { // the claim is none of compose
	return "docker compose --project-name " + Project + " down --volumes --remove-orphans, and then: docker volume rm " + claimVolume
}

// firstWords are the words before the first flag or value, for a message: an argument can be a secret.
func firstWords(args []string) string {
	var out []string
	for i := 0; i < len(args) && len(out) < 3; i++ {
		switch {
		case args[i] == "compose":
			out = append(out, args[i])
			for i+1 < len(args) && strings.HasPrefix(args[i+1], "--") {
				i++
			}
		case strings.HasPrefix(args[i], "-"):
			return strings.Join(out, " ")
		default:
			out = append(out, args[i])
		}
	}
	return strings.Join(out, " ")
}

// tail keeps the end of what is written to it.
type tail struct{ kept []byte }

const tailSize = 4 << 10

func (t *tail) Write(b []byte) (int, error) {
	t.kept = append(t.kept, b...)
	if over := len(t.kept) - tailSize; over > 0 {
		t.kept = append(t.kept[:0], t.kept[over:]...)
	}
	return len(b), nil
}

func (t *tail) String() string { return string(t.kept) }

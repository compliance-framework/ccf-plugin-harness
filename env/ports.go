package env

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
)

// The fixed ports, with what is behind each. All are below 32768, where Linux begins to take ports for outgoing connections:
// after its end such a connection keeps its port for a minute, and nobody can listen there.
var (
	proxyPorts    = []int{18080, 18081}
	emulatorPorts = []int{18090}
	stackPorts    = []int{18000, 18050}
)

// freePorts wants every port to be free, and says who has the ones that are not. It stops nobody.
func freePorts(ctx context.Context, d stack.Engine, ports []int) error {
	var taken []string
	for _, port := range ports {
		if inUse(port) {
			taken = append(taken, fmt.Sprintf("%d by %s", port, holder(ctx, d, port)))
		}
	}
	if len(taken) == 0 {
		return nil
	}
	return infraf("these ports are in use: %s. The Environments have fixed ports, so one runs at a time", strings.Join(taken, ", "))
}

// released is freePorts for ports whose program was just stopped. The system closes them a little after its end.
func released(ctx context.Context, d stack.Engine, ports []int) error {
	for end := time.Now().Add(3 * time.Second); slices.ContainsFunc(ports, inUse) && time.Now().Before(end) && ctx.Err() == nil; {
		time.Sleep(50 * time.Millisecond)
	}
	return freePorts(ctx, d, ports)
}

// inUse asks in two ways. macOS lets a program listen on 127.0.0.1 beside one that listens on every address, and a
// program that does not answer yet cannot be dialled.
func inUse(port int) bool {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if c, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		_ = c.Close()
		return true
	}
	l, err := net.Listen("tcp", address)
	if err != nil {
		return true
	}
	_ = l.Close()
	return false
}

// holder names the container or the program behind a port.
func holder(ctx context.Context, d stack.Engine, port int) string {
	if names := d.Publisher(ctx, port); names != "" {
		return "the container " + names
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP:"+strconv.Itoa(port), "-sTCP:LISTEN", "-Fpc").Output(); err == nil {
		var pid, name string
		for line := range bytes.Lines(out) {
			switch text := strings.TrimSpace(string(line[1:])); line[0] {
			case 'p':
				pid = text
			case 'c':
				name = text
			}
		}
		if pid != "" {
			return fmt.Sprintf("%s (process %s)", name, pid)
		}
	}
	if out, err := exec.CommandContext(ctx, "ss", "-Hltnp", "sport = :"+strconv.Itoa(port)).Output(); err == nil {
		if _, users, found := strings.Cut(string(out), "users:"); found {
			return strings.TrimSpace(users)
		}
	}
	return "a program that cannot be named from here"
}

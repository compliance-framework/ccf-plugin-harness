package env

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
)

// another gives the options for an Environment beside the one of a test, which is taken away at the end.
func another(t *testing.T, sys System, o Options) Options {
	t.Helper()
	o.Root = t.TempDir()
	t.Cleanup(func() {
		if err := Down(context.Background(), sys, o.Root); err != nil {
			t.Error(err)
		}
	})
	return o
}

func isInfra(err error) bool {
	_, ok := errors.AsType[*stack.InfraError](err)
	return ok
}

// After a reboot the processes of one Environment are gone, and another one has the ports.
func TestLiveReloadBesideAnother(t *testing.T) {
	sys, a, said := live(t)
	a.Emulator, a.EmulatorDir = FromSource, refemu
	ctx := t.Context()
	if err := Up(ctx, sys, a); err != nil {
		t.Fatal(err)
	}
	s, err := readState(filepath.Join(mustRoot(t, a.Root), "emu"))
	if err != nil || len(s.Processes) != 2 {
		t.Fatalf("%+v, %v", s, err)
	}
	for _, p := range s.Processes {
		if err := syscall.Kill(p.PID, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
	}
	for inUse(18080) || inUse(18081) || inUse(18090) { // the kernel closes them a little after the end
		time.Sleep(20 * time.Millisecond)
	}
	b := another(t, sys, a)
	b.Emulator, b.EmulatorDir = None, ""
	if err := Up(ctx, sys, b); err != nil {
		t.Fatal(err)
	}
	said.reset()
	if err := Reload(ctx, sys, a.Root); !isInfra(err) || !strings.Contains(err.Error(), "18080 by ") || strings.Contains(said.String(), "is ready") {
		t.Errorf("reload beside another one: %v\n%s", err, said)
	}
	if got := state200(t); got != `{"state":"no-emulator"}` {
		t.Errorf("the other one: %s", got)
	}
	if err := Down(ctx, sys, b.Root); err != nil {
		t.Fatal(err)
	}
	if err := Reload(ctx, sys, a.Root); err != nil {
		t.Error(err)
	}
	if got := state200(t); got != `{"state":"ready"}` {
		t.Error(got)
	}
}

// A port that another program takes while the emulator is built is no fault of the emulator.
func TestLivePortTakenMeanwhile(t *testing.T) {
	sys, o, said := live(t)
	o.Emulator, o.EmulatorDir = FromSource, refemu
	var other net.Listener
	sys.Fetch = func(context.Context, string) (err error) {
		other, err = net.Listen("tcp", "127.0.0.1:18090")
		return err
	}
	err := Up(t.Context(), sys, o)
	if other != nil {
		_ = other.Close()
	}
	if !isInfra(err) || !strings.Contains(err.Error(), "18090 by ") || strings.Contains(said.String(), "WITHOUT") {
		t.Errorf("got %v\n%s", err, said)
	}
}

// Of two that start at once one is up, and the other one says what is in the way. To take that one away harms nothing.
func TestLiveTwoAtOnce(t *testing.T) {
	sys, a, _ := live(t)
	a.Emulator, a.EmulatorDir = FromSource, refemu
	b := another(t, sys, a)
	up, lost, err := atOnce(t, sys, a, b, 0)
	if !isInfra(err) || !strings.Contains(err.Error(), "in use") {
		t.Errorf("the second one: %v", err)
	}
	if err := Down(t.Context(), sys, lost.Root); err != nil {
		t.Error(err)
	}
	if got := state200(t); got != `{"state":"ready"}` {
		t.Error(got)
	}
	s, err := readState(filepath.Join(mustRoot(t, up.Root), "emu"))
	if err != nil || len(s.Processes) != 2 || !s.runs(s.Processes[0]) || !s.runs(s.Processes[1]) {
		t.Errorf("the one that is up: %+v, %v", s, err)
	}
	if err := Down(t.Context(), sys, up.Root); err != nil {
		t.Fatal(err)
	}
}

// A second command on the root of one that still works says so, and changes nothing.
func TestLiveUpOnALockedRoot(t *testing.T) {
	sys, o, _ := live(t)
	o.Emulator = None
	unlock, err := lock(o.Root)
	if err != nil {
		t.Fatal(err)
	}
	if err := Up(t.Context(), sys, o); !isInfra(err) || !strings.Contains(err.Error(), "another harness env works on ") {
		t.Errorf("got %v", err)
	}
	if entries, err := os.ReadDir(o.Root); err != nil || len(entries) > 0 {
		t.Errorf("it wrote %v, %v", entries, err)
	}
	unlock()
	if err := Up(t.Context(), sys, o); err != nil {
		t.Errorf("after it: %v", err)
	}
}

// atOnce starts two, the second one a little later. It gives the one that is up, the other one, and why that is not up.
func atOnce(t *testing.T, sys System, a, b Options, later time.Duration) (up, lost Options, err error) {
	t.Helper()
	first := make(chan error, 1)
	go func() { first <- Up(t.Context(), sys, a) }()
	time.Sleep(later)
	second := Up(t.Context(), sys, b)
	switch err := <-first; {
	case (err == nil) == (second == nil):
		t.Fatalf("not one of the two is up: %v; %v", err, second)
		return a, b, nil
	case err == nil:
		return a, b, second
	default:
		return b, a, err
	}
}

func TestLiveTwoStacksAtOnce(t *testing.T) {
	sys, a, said := live(t)
	a.Mode, a.EmulatorDir, a.HarnessBinary = CCFE2E, refemu, built.linux
	b := another(t, sys, a)
	up, lost, err := atOnce(t, sys, a, b, 300*time.Millisecond)
	if !isInfra(err) || !strings.Contains(err.Error(), "is there already, from "+mustRoot(t, up.Root)) {
		t.Errorf("the second one: %v", err)
	}
	works := func(when string) {
		t.Helper()
		s, err := stack.Open(t.Context(), up.Root)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if status, answer := body(t, http.MethodGet, stack.API+"/api/admin/risk-templates", token(t, s), nil); status != http.StatusOK {
			t.Errorf("%s: %d %s", when, status, answer)
		}
		if got := state200(t); got != `{"state":"ready"}` {
			t.Errorf("%s: %s", when, got)
		}
	}
	works("beside the other")
	said.reset()
	if err := Down(t.Context(), sys, lost.Root); err != nil || !strings.Contains(said.String(), "left alone") {
		t.Errorf("down of the other: %v\n%s", err, said)
	}
	works("after the other was taken away")
	if err := Down(t.Context(), sys, up.Root); err != nil {
		t.Fatal(err)
	}
	d := engineOf(t, sys)
	if left := slices.Concat(d.containers(t, stack.Project), d.networks(t, stack.Project)); len(left) > 0 {
		t.Errorf("it left %v", left)
	}
	if d.isDocker() { // the other engine has none here
		if out, err := d.run(t.Context(), "volume", "ls", "--quiet", "--filter", "name="+stack.Project); err != nil || out != "" {
			t.Errorf("a volume is left: %s, %v", out, err)
		}
	}
}

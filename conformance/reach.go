package conformance

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/compliance-framework/ccf-plugin-harness/internal/bench"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
)

// Many clients of gRPC try again by themselves until their time is up. One that has a wrong address would take all the time of
// a case, in every case. What is here gives up on it sooner, and keeps the results when go test has no time left.

// waits are how long the driver waits for a client.
type waits struct {
	elsewhere time.Duration // for its first request at the emulator, when it has tried another address
	first     time.Duration // for the same, when nobody knows what it does
	closing   time.Duration // for its Close
}

var usualWaits = waits{elsewhere: 3 * time.Second, first: 10 * time.Second, closing: 5 * time.Second}

// ending is what the end of a run can need: a case that is under way, and the last answers.
const ending = proxy.ClosingTime + 15*time.Second

// lastStart says when the last case can begin, so that the results are written before go test ends the process.
func lastStart(now, end time.Time) time.Time {
	return end.Add(-min(ending, end.Sub(now)/4))
}

// tried is a client of one case that nobody hears of at the emulator: the operation, and the kind of auth.
type tried struct{ op, kind string }

// leftOut says why a case is not run; empty when it is.
func (d *driver[C]) leftOut(c testCase, now time.Time) string {
	if c.fails != "" {
		return ""
	}
	if id := d.missed[tried{c.op, d.kindOf(c)}]; id != "" {
		return "it was not tried, because the client does not reach the emulator: see " + id
	}
	if !d.lastStart.IsZero() && now.After(d.lastStart) {
		return "it was not tried, because go test ends the suite soon: the cases before it took too long, and go test -timeout gives them more"
	}
	return ""
}

func (d *driver[C]) kindOf(c testCase) string {
	if c.auth != "" {
		return c.auth
	}
	return d.kinds()[0]
}

// untilThen is the time that a case has.
func (d *driver[C]) untilThen(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, d.limit)
	if d.lastStart.IsZero() {
		return ctx, cancel
	}
	ctx, cancelBoth := context.WithDeadline(ctx, d.lastStart.Add(time.Second)) // one that begins at the last moment has a moment
	return ctx, func() { cancelBoth(); cancel() }
}

// await runs a part of a case that belongs to the client. ended is false when it still runs, and then nothing that it writes
// may be read. why says that the client was given up, because no request of it came to the emulator.
func (d *driver[C]) await(ctx context.Context, cancel context.CancelFunc, t *transport, f func() error) (err error, ended bool, why string) { //nolint:revive,staticcheck // the error is that of f
	done := make(chan error, 1)
	go func() { done <- guarded(f) }()
	begun := time.Now()
	look := time.NewTicker(min(d.waits.elsewhere, d.waits.first) / 10)
	defer look.Stop()
	for {
		select {
		case err := <-done:
			return err, true, ""
		case <-look.C:
			waited := time.Since(begun)
			if t.arrived.Load() {
				look.Stop()
			} else if waited >= d.waits.first || waited >= d.waits.elsewhere && len(d.Elsewhere()) > 0 {
				why = "nothing of the client came to the emulator in " + strconv.Itoa(max(1, int(waited.Seconds()))) + " seconds"
				cancel()
			}
		case <-ctx.Done():
		}
		if ctx.Err() == nil {
			continue
		}
		select {
		case err := <-done: // it heard of the end
			return err, true, why
		case <-time.After(time.Second):
			return nil, false, why
		}
	}
}

// astray says where a client went that nobody heard of at the emulator, and what to do; empty when there is nothing to say.
func (d *driver[C]) astray(t *transport, err error) string {
	if t.arrived.Load() {
		return ""
	}
	if err != nil && (strings.Contains(err.Error(), "x509: ") || strings.Contains(err.Error(), "tls: ")) {
		return bench.WhyRefused()
	}
	what := ""
	if hosts := d.Elsewhere(); len(hosts) > 0 {
		what = "it tried " + strings.Join(hosts, ", ") + " instead"
	} else if s, ok := status.FromError(err); ok && (s.Code() == codes.Unavailable || s.Code() == codes.Canceled || s.Code() == codes.DeadlineExceeded) {
		what = "it has no connection"
	} else {
		return ""
	}
	return what + ". NewClient has to give the client the address that is in its Endpoint: GRPC for a client of gRPC, and URL or GraphQLURL with Transport for any other"
}

// closed closes a client that has a connection to close, and says what went wrong.
func (d *driver[C]) closed(client any) string {
	closer, ok := client.(io.Closer)
	if !ok || !d.folder.UsesProtobuf() {
		return ""
	}
	done := make(chan error, 1)
	go func() {
		done <- guarded(func() error {
			_ = closer.Close() // nobody asks it any more
			return nil
		})
	}()
	select {
	case err := <-done:
		if p, isPanic := errors.AsType[panicked](err); isPanic {
			return "Close of the client panics: " + said.Value(p.with)
		}
		return ""
	case <-time.After(d.waits.closing):
		return "Close of the client does not end in time"
	}
}

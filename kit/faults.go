package kit

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/ratelimit"
)

// faults are the failures that an emulator was told to play, with what each has done.
type faults struct {
	mu   sync.Mutex
	list []*planted
}

type planted struct {
	contract.Fault
	seen, played int
}

func (f *faults) set(list []contract.Fault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = nil
	for _, one := range list {
		f.list = append(f.list, &planted{Fault: one})
	}
}

func (f *faults) add(list []contract.Fault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, one := range list {
		f.list = append(f.list, &planted{Fault: one})
	}
}

// hits tells whether a fault is for an operation. One for all is for the vendor's API, and not for the token address that
// the harness has beside it.
func hits(f contract.Fault, op string) bool {
	return f.Op == op || f.Op == "*" && op != contract.TokenOperation
}

// due counts a call for every fault that is for its operation, and gives those whose turn it is. Which one
// answers changes nothing in what the others count, so their order in the list does not either.
func (f *faults) due(op string) []*planted {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*planted
	for _, p := range f.list {
		if !hits(p.Fault, op) {
			continue
		}
		if p.seen++; p.seen > p.After {
			out = append(out, p)
		}
	}
	return out
}

// play gives the first of some faults that has one of these kinds and was not played often enough.
func (f *faults) play(due []*planted, kinds ...string) *contract.Fault {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range due {
		if slices.Contains(kinds, p.Kind) && (p.Times == 0 || p.played < p.Times) {
			p.played++
			return &p.Fault
		}
	}
	return nil
}

// longestDelay is below the two minutes that the proxy waits for an answer.
const longestDelay = 90 * time.Second

// checkFaults refuses a fault whose status the operation neither declares nor lists, so that a fault can
// never be the reason for a response violation. A kind that the scope lists counts as documented.
func (w *world) checkFaults(list []contract.Fault) error {
	limits := w.folder.Config.RateLimit
	for i, f := range list {
		at := "faults[" + strconv.Itoa(i) + "]"
		var operations []contract.ScopeOperation
		for _, op := range w.folder.Scope.Operations {
			if hits(f, op.ID) {
				operations = append(operations, op)
			}
		}
		if len(operations) == 0 {
			return &InvalidObjectError{At: at + ".op", Rule: f.Op + " is not in the scope"}
		}
		status, listed := f.Status, slices.Contains(w.folder.Scope.Faults, strings.TrimPrefix(f.Kind, "secondary-"))
		switch f.Kind {
		case "latency":
			if duration(f.Delay) > longestDelay {
				return &InvalidObjectError{At: at + ".delay", Rule: "is longer than " + longestDelay.String() + "; the proxy waits two minutes for an answer"}
			}
			continue
		case contract.FaultDisconnect:
			continue
		case contract.FaultRateLimit:
			if limits == nil {
				return &InvalidObjectError{At: at + ".kind", Rule: contract.ConfigFile + " has no rateLimit"}
			}
			status = limits.Status
		case "secondary-rate-limit":
			if limits == nil || limits.Secondary == nil {
				return &InvalidObjectError{At: at + ".kind", Rule: contract.ConfigFile + " has no secondary rateLimit"}
			}
			status = limits.Secondary.Status
		}
		for _, op := range operations {
			if !listed && !w.declares(op, status) {
				return &InvalidObjectError{At: at + ".status", Rule: fmt.Sprintf("%s does not list the status %d, and the scope does not list the fault", op.ID, status)}
			}
		}
	}
	return nil
}

func (w *world) declares(op contract.ScopeOperation, status int) bool {
	for _, r := range w.routes {
		if c, ok := r.Codec.(interface{ Declares(string, int) bool }); ok && r.Spec == op.Spec {
			return c.Declares(op.ID, status)
		}
	}
	return false
}

// early plays the faults that hit a call before anybody looks at its credential.
func (s *Server) early(ctx context.Context, c *call) *Response {
	if f := s.faults.play(c.due, "latency"); f != nil {
		select {
		case <-time.After(duration(f.Delay)):
		case <-ctx.Done(): // the client has gone
		}
	}
	f := s.faults.play(c.due, contract.FaultDisconnect, contract.FaultServerError)
	if f == nil {
		return nil
	}
	if f.Kind == contract.FaultDisconnect {
		if c.Header.Get("X-Forwarded-Host") == "" {
			panic(http.ErrAbortHandler) // the server cuts the connection
		}
		// Behind the proxy the emulator only says so, and the proxy cuts the client's connection. A
		// connection that ends without a word is an emulator that died.
		return s.played(c, f.Kind, Status(http.StatusBadGateway, "Disconnected"))
	}
	return s.played(c, f.Kind, Status(f.Status, http.StatusText(f.Status)))
}

// late plays the faults that a vendor answers a known credential with.
func (s *Server) late(c *call) *Response {
	f := s.faults.play(c.due, contract.FaultRateLimit, "secondary-rate-limit", "status")
	if f == nil {
		return nil
	}
	limits, now := s.world.folder.Config.RateLimit, s.now()
	switch f.Kind {
	case contract.FaultRateLimit:
		resp := s.played(c, f.Kind, Status(limits.Status, "API rate limit exceeded"))
		c.limit = &ratelimit.State{Limit: ratelimit.Limit, Used: ratelimit.Limit, Reset: now.Add(duration(f.ResetIn))}
		return resp
	case "secondary-rate-limit":
		page, _, _ := strings.Cut(c.operation.Docs, "#")
		resp := s.played(c, f.Kind, &statusError{status: limits.Secondary.Status, docsURL: page + "#" + limits.Secondary.DocumentationURLSuffix,
			message: "You have exceeded a secondary rate limit"})
		resp.Header.Set("Retry-After", strconv.Itoa(int(math.Ceil(duration(f.RetryAfter).Seconds()))))
		return resp
	}
	return s.played(c, f.Kind, Status(f.Status, http.StatusText(f.Status)))
}

// played writes the answer of a fault, and says that it is one.
func (s *Server) played(c *call, kind string, err error) *Response {
	resp := s.vendorError(c, err)
	resp.Header.Set(contract.FaultHeader, kind)
	return resp
}

func duration(text string) time.Duration {
	d, _ := time.ParseDuration(text) // the loader has read it
	return d
}

// limitHeaders tells the client about its budget, under the vendor's names.
func (s *Server) limitHeaders(h http.Header, state *ratelimit.State) {
	limits := s.world.folder.Config.RateLimit
	if state == nil || limits == nil {
		return
	}
	names := limits.Headers
	for name, value := range map[string]string{
		names.Limit: strconv.Itoa(state.Limit), names.Remaining: strconv.Itoa(state.Remaining), names.Used: strconv.Itoa(state.Used),
		// A client may call again from this second on, so it is never one that is too early.
		names.Reset:    strconv.FormatInt(int64(math.Ceil(float64(state.Reset.UnixMilli())/1000)), 10),
		names.Resource: "core",
	} {
		if name != "" {
			h.Set(name, value)
		}
	}
}

func (s *Server) adminFaults(body []byte, _ *http.Request) (any, error) {
	list, err := contract.ParseFaultList(document("faults", body), body)
	if err != nil {
		return nil, err
	}
	if err := s.world.checkFaults(list.Faults); err != nil {
		return nil, err
	}
	s.faults.set(list.Faults)
	return nil, nil
}

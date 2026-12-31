package kit

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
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

// planted lists the faults with how many calls each has hit. The delay of a call is a hit too.
func (f *faults) planted() contract.PlantedFaults {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := contract.PlantedFaults{Faults: []contract.PlantedFault{}}
	for _, p := range f.list {
		out.Faults = append(out.Faults, contract.PlantedFault{Fault: p.Fault, Hits: p.played})
	}
	return out
}

// hits tells whether a fault is for an operation. One for all is for the vendor's API, and not for the token address that
// the harness has beside it.
func hits(f contract.Fault, op string) bool {
	if f.Kind == contract.FaultQueryError && !contract.IsGraphQL(op) {
		return false
	}
	return f.Op == op || f.Op == "*" && op != contract.TokenOperation
}

// due counts a call for every fault that it fits, and gives those whose turn it is. Which one
// answers changes nothing in what the others count, so their order in the list does not either. A document of several
// operations is one call.
func (f *faults) due(fits func(contract.Fault) bool) []*planted {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*planted
	for _, p := range f.list {
		if !fits(p.Fault) {
			continue
		}
		if p.seen++; p.seen > p.After {
			out = append(out, p)
		}
	}
	return out
}

// fits tells whether a fault is for a call: for one of its operations, with the parameters that the fault names.
func (c *call) fits(f contract.Fault) bool {
	return slices.ContainsFunc(c.operations(), func(op string) bool {
		if !hits(f, op) || len(f.Where) == 0 {
			return hits(f, op)
		}
		want := map[string]string{}
		for name, v := range f.Where {
			want[name] = strings.Join(codec.Texts(v), "") // the loader takes one plain value
		}
		return c.selector != nil && c.selector.Fits(op, c.raw, c.match, want)
	})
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
	limits, isMessages := w.folder.Config.RateLimit, func(op contract.ScopeOperation) bool { return w.isMessages(op) || w.aws(op) != nil }
	for i, f := range list {
		at := "faults[" + strconv.Itoa(i) + "]"
		var operations []contract.ScopeOperation
		for _, op := range w.folder.Scope.Operations {
			if hits(f, op.ID) {
				operations = append(operations, op)
			}
		}
		if _, scoped := w.folder.Scope.Operation(f.Op); len(operations) == 0 && f.Kind == contract.FaultQueryError && (scoped || f.Op == "*") {
			return &InvalidObjectError{At: at + ".op", Rule: f.Op + " is no GraphQL operation, and nothing else answers with errors and the status 200"}
		}
		if len(operations) == 0 {
			return &InvalidObjectError{At: at + ".op", Rule: f.Op + " is not in the scope"}
		}
		if err := w.checkWhere(at, f, operations); err != nil {
			return err
		}
		if err := w.checkCode(at, f, operations); err != nil {
			return err
		}
		status, listed := f.Status, slices.Contains(w.folder.Scope.Faults, strings.TrimPrefix(f.Kind, "secondary-"))
		switch f.Kind {
		case "latency":
			if duration(f.Delay) > longestDelay {
				return &InvalidObjectError{At: at + ".delay", Rule: "is longer than " + longestDelay.String() + "; the proxy waits two minutes for an answer"}
			}
			continue
		case contract.FaultDisconnect, contract.FaultQueryError:
			continue
		case contract.FaultRateLimit:
			if limits != nil {
				status = limits.Status
			} else if slices.ContainsFunc(operations, func(op contract.ScopeOperation) bool { return !isMessages(op) }) {
				return &InvalidObjectError{At: at + ".kind", Rule: contract.ConfigFile + " has no rateLimit"}
			}
		case "secondary-rate-limit":
			if slices.ContainsFunc(operations, isMessages) {
				return &InvalidObjectError{At: at + ".kind", Rule: "does not go with a protobuf specification or a Smithy model: gRPC and AWS have one form for a client that calls too often, which rate-limit plays"}
			}
			if limits == nil || limits.Secondary == nil {
				return &InvalidObjectError{At: at + ".kind", Rule: contract.ConfigFile + " has no secondary rateLimit"}
			}
			status = limits.Secondary.Status
		}
		for _, op := range operations {
			status := status
			if aws := w.aws(op); aws != nil {
				e := faultOfAWS(&f)
				sent, err := aws.Seal(op.ID, nil, e.status, nil, map[string]any{"message": e.message, "code": e.code})
				if err != nil {
					return &InvalidObjectError{At: at + map[bool]string{true: ".status", false: ".code"}[f.Code == ""], Rule: err.Error()}
				}
				status = sent.Status
			} else if isMessages(op) {
				status = faultOf(&f).status
			}
			if !listed && !w.declares(op, status) {
				return &InvalidObjectError{At: at + ".status", Rule: fmt.Sprintf("%s does not list the status %d, and the scope does not list the fault", op.ID, status)}
			}
		}
	}
	return nil
}

// checkCode refuses a code that no answer would have.
func (w *world) checkCode(at string, f contract.Fault, operations []contract.ScopeOperation) error {
	for _, op := range operations {
		switch {
		case f.Code == "":
		case w.isMessages(op):
			if code, ok := grpcwire.CodeNamed(f.Code); !ok || code == grpcwire.OK || code.HTTP() != f.Status {
				return &InvalidObjectError{At: at + ".code", Rule: fmt.Sprintf("is no code of gRPC with the status %d", f.Status)}
			}
		case w.aws(op) != nil: // checkFaults asks the model
		default:
			if why := w.hides(op, f.Status, f.Code); why != "" {
				return &InvalidObjectError{At: at + ".code", Rule: why}
			}
		}
	}
	return nil
}

// hides tells why an error of an operation would not show its code; empty when it does. The template has to have a place for
// it, and so has the schema that the operation can have for the status.
func (w *world) hides(op contract.ScopeOperation, status int, code string) string {
	envelope, ok := w.folder.Config.Envelope(op.Spec)
	if !ok || !contract.HasCode(envelope.Template) {
		return "the errorEnvelope of " + op.Spec + " in " + contract.ConfigFile + " has no {{.Code}}"
	}
	data, err := envelope.Body(status, code, "-", "")
	var body any
	if err != nil || json.Unmarshal(data, &body) != nil {
		return "" // vendorError has the same template, and says so
	}
	for _, r := range w.routes {
		if c, ok := r.Codec.(specification); ok && r.Spec == op.Spec {
			if _, body = c.ErrorForm(op.ID, status, body, nil); !holds(body, code) {
				return fmt.Sprintf("has no place in the form that %s has for the status %d", op.ID, status)
			}
			break
		}
	}
	return ""
}

// holds tells whether a text is in a value of JSON, also as a number.
func holds(v any, text string) bool {
	switch v := v.(type) {
	case map[string]any:
		return slices.ContainsFunc(slices.Collect(maps.Values(v)), func(one any) bool { return holds(one, text) })
	case []any:
		return slices.ContainsFunc(v, func(one any) bool { return holds(one, text) })
	case nil:
		return false
	}
	return strings.Contains(fmt.Sprint(v), text)
}

// checkWhere refuses a parameter that an operation of the fault does not have: such a fault would never hit it, and
// nobody would hear of it.
func (w *world) checkWhere(at string, f contract.Fault, operations []contract.ScopeOperation) error {
	for _, name := range slices.Sorted(maps.Keys(f.Where)) {
		for _, op := range operations {
			has, ok := w.takes(op, name)
			if ok {
				continue
			}
			slices.Sort(has)
			rule := "is no parameter of " + op.ID + ", which has " + cmp.Or(strings.Join(slices.Compact(has), ", "), "none")
			if f.Op == "*" {
				rule += ". With op: \"*\" every operation needs it"
			}
			return &InvalidObjectError{At: at + ".where." + name, Rule: rule}
		}
	}
	return nil
}

func (w *world) takes(op contract.ScopeOperation, name string) (has []string, ok bool) {
	for _, r := range w.routes {
		if c, isOne := r.Codec.(codec.Selector); isOne && r.Spec == op.Spec {
			return c.Selects(op.ID, name)
		}
	}
	return nil, false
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
	if c.aws() != nil {
		return s.played(c, f.Kind, faultOfAWS(f))
	}
	if c.messages != nil {
		return s.played(c, f.Kind, faultOf(f))
	}
	return s.played(c, f.Kind, Coded(f.Status, f.Code, http.StatusText(f.Status)))
}

// late plays the faults that a vendor answers a known credential with.
func (s *Server) late(c *call) *Response {
	f := s.faults.play(c.due, contract.FaultRateLimit, "secondary-rate-limit", "status", contract.FaultQueryError)
	if f == nil {
		return nil
	}
	if c.aws() != nil {
		return s.played(c, f.Kind, faultOfAWS(f))
	}
	if c.messages != nil {
		return s.played(c, f.Kind, faultOf(f))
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
	case contract.FaultQueryError:
		resp, _ := finished(JSON(http.StatusOK, map[string]any{"data": nil, "errors": []any{map[string]any{"message": "Something went wrong while executing your query"}}}))
		resp.Header.Set(contract.FaultHeader, f.Kind)
		return resp
	}
	return s.played(c, f.Kind, Coded(f.Status, f.Code, http.StatusText(f.Status)))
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

func (s *Server) adminPlanted([]byte, *http.Request) (any, error) { return s.faults.planted(), nil }

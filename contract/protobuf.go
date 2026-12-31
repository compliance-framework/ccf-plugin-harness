package contract

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/httprule"
)

// NotBuiltError is a part of the harness that a folder needs and that is not there yet. Whoever comes to such a place
// gives this error, so that nothing reports a success for what nobody looked at.
type NotBuiltError struct{ What string }

func (e *NotBuiltError) Error() string { return "the harness does not have " + e.What + " yet" }

// NotBuilt makes one.
func NotBuilt(what string) error { return &NotBuiltError{what} }

// UsesProtobuf tells whether a folder has a protobuf specification.
func (f *Folder) UsesProtobuf() bool {
	for _, s := range f.Specs {
		if s.Format == FormatProtobuf {
			return true
		}
	}
	return false
}

// limitsAreKnown tells whether every specification has one form for a client that calls too often, as gRPC and AWS do, so that
// harness.yaml has nothing to say of it.
func (f *Folder) limitsAreKnown() bool {
	for id, s := range f.Specs {
		if !hasErrorForm(s.Format) && id != TokenSpec {
			return false
		}
	}
	return len(f.Specs) > 0
}

// checkCall says why a method cannot be in a scope.
func (f *Folder) checkCall(op ScopeOperation, add func(why string)) {
	if entry, _ := f.Specs[op.Spec].Index.Operation(op.ID); entry.Stream == StreamClient || entry.Stream == StreamBidi {
		add("takes a stream of requests, which the harness does not support: it has single calls and streams of answers")
	}
	if op.Pagination != PaginationNone && op.Pagination != PaginationCursor {
		add(fmt.Sprintf("has the pagination %s, and a protobuf specification has %s or %s", op.Pagination, PaginationCursor, PaginationNone))
	}
}

// call is a request that a route leads to.
type call struct {
	route        Route
	op, method   string
	path         string // as the specification has it
	host         string // what an address of the vendor has before it
	own          string // what the proxy's own address has there
	isREST       bool   // of a protobuf specification
	scoped       bool
	atHost, here *httprule.Template
}

// calls lists those of a route that have a path of REST, or of GraphQL.
func (f *Folder) calls(r Route) []call {
	spec := f.Specs[r.Spec]
	if spec == nil {
		return nil
	}
	var out []call
	add := func(op, method, path string, scoped bool) {
		one := call{route: r, op: op, method: method, path: path, host: r.BasePath, own: strings.TrimSuffix(r.EndpointPrefix, "/") + r.BasePath, isREST: spec.Format == FormatProtobuf, scoped: scoped}
		one.atHost, one.here = templateOf(one.host+path, one.isREST), templateOf(one.own+path, one.isREST)
		if one.atHost != nil && one.here != nil { // the loader refuses a form that cannot be read
			out = append(out, one)
		}
	}
	if spec.Format == FormatGraphQL {
		add("the calls", http.MethodPost, r.Path, true)
		return out
	}
	for _, op := range spec.Index.Operations {
		_, scoped := f.Scope.Operation(op.ID)
		if spec.Format != FormatProtobuf {
			if r.LeadsTo(op.Path) {
				add(op.ID, op.Method, op.Path, scoped)
			}
			continue
		}
		for _, form := range op.REST {
			add(op.ID, form.Method, form.Path, scoped)
		}
	}
	return out
}

// templateOf reads a path. One of another format than protobuf has variables that are one segment, or a part of it.
func templateOf(path string, isREST bool) *httprule.Template {
	if !isREST {
		parts := strings.Split(path, "/")
		for i, part := range parts {
			if strings.ContainsAny(part, "{}*=:?#% ") {
				parts[i] = "*"
			}
		}
		path = strings.Join(parts, "/")
	}
	t, err := httprule.Parse(path)
	if err != nil {
		return nil
	}
	return t
}

// shareRESTPath gives each two calls of two specifications that have one path at one address, when one of them is protobuf.
// When neither of the two operations is in the scope it makes no difference which it is. The paths of gRPC have the service's
// name in them, and nobody shares one.
func (f *Folder) shareRESTPath(found func(other, one call, onHost bool)) {
	if !f.UsesProtobuf() {
		return
	}
	var all []call
	for _, r := range f.Config.Routes {
		mine := f.calls(r)
		for _, one := range mine {
			for _, other := range all {
				if other.route.Spec == r.Spec || other.method != one.method || !other.scoped && !one.scoped || !other.isREST && !one.isREST {
					continue
				}
				if slices.ContainsFunc(r.Hosts, func(host string) bool { return slices.Contains(other.route.Hosts, host) }) && other.atHost.Overlaps(one.atHost) {
					found(other, one, true)
				} else if other.here.Overlaps(one.here) && (other.own == one.own || !other.isREST || !one.isREST) { // of two of protobuf the longer prefix is meant
					found(other, one, false)
				}
			}
		}
		all = append(all, mine...)
	}
}

// checkRESTPaths refuses two such specifications: a call of the path would be judged by whichever comes first.
func (f *Folder) checkRESTPaths(add func(format string, args ...any)) {
	f.shareRESTPath(func(other, one call, onHost bool) {
		which := func(before, after string) string {
			return fmt.Sprintf("%s: %s of %s and %s of %s have one REST path, %s %s and %s", ConfigFile, other.op, other.route.Spec, one.op, one.route.Spec, one.method, before+other.path, after+one.path)
		}
		if onHost {
			add("%s, on one host: nothing tells them apart, so only one of the two specifications can be in the folder", which(other.host, one.host))
			return
		}
		spec := prefixed(other, one)
		add("%s, at the proxy's address: give the route of one an endpointPrefix, such as { spec: %s, endpointPrefix: /%s, ... }", which(other.own, one.own), spec, spec)
	})
}

// NeedEndpointPrefix names the specifications whose routes need one, so that nobody takes a call of them for one of another.
func (f *Folder) NeedEndpointPrefix() (specs []string) {
	f.shareRESTPath(func(other, one call, onHost bool) {
		if spec := prefixed(other, one); !onHost && !slices.Contains(specs, spec) {
			specs = append(specs, spec)
		}
	})
	return specs
}

// prefixed is the specification that gets the prefix: the later one, or the one of protobuf, because a client of gRPC does not
// have the prefix in its address.
func prefixed(other, one call) string {
	if one.isREST {
		return one.route.Spec
	}
	return other.route.Spec
}

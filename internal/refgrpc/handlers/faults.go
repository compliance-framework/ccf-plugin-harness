package handlers

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/broken"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// A fault breaks the emulator's fidelity on purpose, to show that the harness finds it. The failures that a vendor
// documents are another thing, and are set over the admin API.
type fault struct {
	name string
	op   string
	// handler is what answers the operation in the place of the right one; nil for no handler at all.
	handler kit.Handler
}

// None is the name of no fault.
const None = "none"

var faults = []fault{
	{"field-undeclared", "GetCrate", sent(getCrate, func(resp *codec.Response) { // the field 100, with the number 1
		resp.Body = grpcwire.Frame(nil, append(slices.Clone(resp.Body[5:]), 0xa0, 0x06, 0x01))
	})},
	{"wrong-enum", "GetCrate", changed(getCrate, func(_ *kit.Request, crate kit.Object) { crate["state"] = 9 })},
	{"no-status", "GetCrate", sent(getCrate, func(resp *codec.Response) { resp.Trailer = nil })},
	{"error-details", "GetCrate", sent(getCrate, func(resp *codec.Response) {
		notFound, _ := grpcwire.CodeNamed("NOT_FOUND")
		details, _ := proto.Marshal(&statuspb.Status{Code: int32(grpcwire.Unavailable), Message: "another"}) // it has no text that is not UTF-8
		resp.Body, resp.Trailer = nil, http.Header{}
		resp.Trailer.Set(grpcwire.StatusTrailer, fmt.Sprint(int(notFound)))
		resp.Trailer.Set(grpcwire.MessageTrailer, "Not Found")
		resp.Trailer.Set(grpcwire.DetailsTrailer, base64.RawStdEncoding.EncodeToString(details))
	})},
	{"status-undeclared", "GetCrate", func(*kit.Request) (*kit.Response, error) { return nil, kit.Code("ABORTED", "Try again") }},
	{"same-token", "ListCrates", changed(listCrates, func(r *kit.Request, page kit.Object) {
		if token := r.Body["pageToken"]; token != nil {
			page["nextPageToken"] = token
		}
	})},
	{"page-too-long", "ListCrates", func(r *kit.Request) (*kit.Response, error) {
		delete(r.Body, "pageSize")
		return listCrates(r)
	}},
	{"default-forgotten", "GetCrate", changed(getCrate, func(_ *kit.Request, crate kit.Object) { delete(crate, "sealed") })},
	{"filter-ignored", "ListCrates", func(r *kit.Request) (*kit.Response, error) {
		delete(r.Body, "state")
		return listCrates(r)
	}},
	{"handler-missing", "WatchCrates", nil},
}

// changed answers as a handler does, with a change to the object.
func changed(h kit.Handler, change func(*kit.Request, kit.Object)) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		resp, err := h(r)
		if err == nil {
			change(r, resp.Body.(kit.Object))
		}
		return resp, err
	}
}

// sent answers as a handler does, with a change to what is sent.
func sent(h kit.Handler, change func(*codec.Response)) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		resp, err := h(r)
		if err == nil {
			resp.Body = broken.Answer{Body: resp.Body, Break: change}
		}
		return resp, err
	}
}

// Faults lists the names that With takes.
func Faults() []string {
	names := []string{None}
	for _, f := range faults {
		names = append(names, f.name)
	}
	return names
}

// With gives a Register with one fault in it.
func With(name string) (func(*kit.Server), error) {
	if name == None {
		return Register, nil
	}
	i := slices.IndexFunc(faults, func(f fault) bool { return f.name == name })
	if i < 0 {
		return nil, fmt.Errorf("%q is no fault; there are %s", name, strings.Join(Faults(), ", "))
	}
	return func(s *kit.Server) {
		for op, h := range all {
			if op == service+faults[i].op {
				h = faults[i].handler
			}
			if h != nil {
				s.Handle(op, h)
			}
		}
	}, nil
}

// Package hostmap finds the specification that answers for an address. The proxy and the emulator use the
// same one, so they cannot disagree.
package hostmap

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Map has the routes of a contract, the most specific first.
type Map []Route

// Route is an address of the vendor with the codec of its specification.
type Route struct {
	contract.Route
	Codec codec.Codec
}

// New makes the map of a contract folder.
func New(folder *contract.Folder) (Map, error) {
	codecs := map[string]codec.Codec{}
	var out Map
	for _, r := range folder.Config.Routes {
		if codecs[r.Spec] == nil {
			c, err := newCodec(folder, r.Spec)
			if err != nil {
				return nil, err
			}
			codecs[r.Spec] = c
		}
		out = append(out, Route{r, codecs[r.Spec]})
	}
	slices.SortStableFunc(out, func(a, b Route) int {
		// A path before a prefix, and the longer one first.
		return cmp.Or(cmp.Compare(len(b.Path), len(a.Path)), cmp.Compare(len(b.EndpointPrefix+b.BasePath+b.Prefix), len(a.EndpointPrefix+a.BasePath+a.Prefix)))
	})
	return out, nil
}

func newCodec(folder *contract.Folder, id string) (codec.Codec, error) {
	if format := folder.Specs[id].Format; format != contract.FormatOpenAPI {
		return nil, fmt.Errorf("the specification %s has the format %s, which harness does not read yet", id, format)
	}
	return openapi.New(folder, id)
}

// Find gives the route of an escaped path, and the path as the specification has it. host is empty when the
// client uses the proxy's own address, and only then a route's endpointPrefix is part of the path.
func (m Map) Find(host, path string) (r *Route, vendorPath string) {
	for i := range m {
		r := &m[i]
		if host != "" && !slices.Contains(r.Hosts, host) {
			continue
		}
		vendorPath := path
		if before := r.Before(host); before != "" {
			rest, ok := below(path, before)
			if !ok {
				continue
			}
			vendorPath = rest
		}
		if r.Path != "" {
			if strings.TrimSuffix(vendorPath, "/") == r.Path {
				return r, vendorPath
			}
		} else if _, ok := below(vendorPath, r.Prefix); ok {
			return r, vendorPath
		}
	}
	return nil, path
}

// Before is what a client's address has before the paths of the specification.
func (r Route) Before(host string) string {
	if host == "" {
		return strings.TrimSuffix(r.EndpointPrefix, "/") + r.BasePath
	}
	return r.BasePath
}

// below tells whether a path is a prefix or continues it with a slash, and gives what follows.
func below(path, prefix string) (rest string, ok bool) {
	prefix = strings.TrimSuffix(prefix, "/")
	rest, ok = strings.CutPrefix(path, prefix)
	if !ok || rest != "" && rest[0] != '/' {
		return "", false
	}
	return cmp.Or(rest, "/"), true
}

// Near says which operation a call that none has is likely to be: a client can forget what the vendor's addresses begin
// with, or have it twice. It is empty when nothing speaks for one.
func (m Map) Near(host string, req codec.Request) string {
	whole := req.Path
	for _, r := range m {
		before := r.Before(host)
		if before == "" || host != "" && !slices.Contains(r.Hosts, host) {
			continue
		}
		how := "without " + before
		if rest, ok := below(whole, before); ok {
			if req.Path, ok = below(rest, before); !ok {
				continue
			}
			how = "with " + before + " twice"
		} else {
			req.Path = whole
		}
		if match := r.Codec.Identify(&req); match.Status != codec.Unknown {
			field := "basePath"
			if r.BasePath == "" {
				field = "endpointPrefix"
			}
			return "this is " + match.Op + " " + how + ", which " + field + " in " + contract.ConfigFile + " puts before its path"
		}
	}
	return ""
}

// Mapped tells whether a host is one of the vendor's.
func (m Map) Mapped(host string) bool {
	return slices.ContainsFunc(m, func(r Route) bool { return slices.Contains(r.Hosts, host) })
}

// Hosts lists the vendor's hosts.
func (m Map) Hosts() []string {
	var out []string
	for _, r := range m {
		out = append(out, r.Hosts...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

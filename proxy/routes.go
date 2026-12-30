package proxy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// routes is the host map: which specification answers for an address. The most specific is first.
type routes []route

type route struct {
	contract.Route
	codec codec.Codec
}

func newRoutes(folder *contract.Folder) (routes, error) {
	codecs := map[string]codec.Codec{}
	var out routes
	for _, r := range folder.Config.Routes {
		if codecs[r.Spec] == nil {
			c, err := newCodec(folder, r.Spec)
			if err != nil {
				return nil, err
			}
			codecs[r.Spec] = c
		}
		out = append(out, route{r, codecs[r.Spec]})
	}
	slices.SortStableFunc(out, func(a, b route) int {
		// A path before a prefix, and the longer one first.
		return cmp.Or(cmp.Compare(len(b.Path), len(a.Path)), cmp.Compare(len(b.EndpointPrefix+b.Prefix), len(a.EndpointPrefix+a.Prefix)))
	})
	return out, nil
}

func newCodec(folder *contract.Folder, id string) (codec.Codec, error) {
	if format := folder.Specs[id].Format; format != contract.FormatOpenAPI {
		return nil, fmt.Errorf("the specification %s has the format %s, which the proxy does not read yet", id, format)
	}
	return openapi.New(folder, id)
}

// find gives the route of an escaped path, and the path as the vendor knows it. host is empty when the
// client uses the proxy's own address, and only then a route's endpointPrefix is part of the path.
func (rs routes) find(host, path string) (r *route, vendorPath string) {
	for i := range rs {
		r := &rs[i]
		vendorPath := path
		if host == "" {
			rest, ok := below(path, r.EndpointPrefix)
			if !ok {
				continue
			}
			vendorPath = rest
		} else if !slices.Contains(r.Hosts, host) {
			continue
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

// below tells whether a path is a prefix or continues it with a slash, and gives what follows.
func below(path, prefix string) (rest string, ok bool) {
	prefix = strings.TrimSuffix(prefix, "/")
	rest, ok = strings.CutPrefix(path, prefix)
	if !ok || rest != "" && rest[0] != '/' {
		return "", false
	}
	return cmp.Or(rest, "/"), true
}

// mapped tells whether a host is one of the vendor's.
func (rs routes) mapped(host string) bool {
	return slices.ContainsFunc(rs, func(r route) bool { return slices.Contains(r.Hosts, host) })
}

func (rs routes) hosts() []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Hosts...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

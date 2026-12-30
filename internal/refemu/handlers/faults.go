package handlers

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// A fault breaks the emulator's fidelity on purpose, to show that the harness finds it. The failures
// that the vendor documents are another thing, and are set over the admin API.
type fault struct {
	name string
	op   string
	// handler is what answers the operation in the place of the right one; nil for no handler at all.
	handler kit.Handler
	// fields are for GraphQL: the resolvers in the place of the right ones. One that is nil is not there.
	fields map[string]kit.Resolver
}

// None is the name of no fault.
const None = "none"

var faults = []fault{
	{name: "field-missing", op: "orgs/get", handler: changed(getOrganization, func(org kit.Object) { delete(org, "url") })},
	{name: "wrong-type", op: "orgs/get", handler: changed(getOrganization, func(org kit.Object) { org["followers"] = "0" })},
	{name: "wrong-enum", op: "teams/list", handler: func(r *kit.Request) (*kit.Response, error) {
		resp, err := listTeams(r)
		if err != nil {
			return nil, err
		}
		for _, team := range resp.Body.([]kit.Object) {
			team["type"] = "other"
		}
		return resp, nil
	}},
	{name: "field-undeclared", op: "orgs/get", handler: changed(getOrganization, func(org kit.Object) { org["is_example"] = true })},
	{name: "status-undeclared", op: "orgs/get", handler: func(*kit.Request) (*kit.Response, error) { return nil, kit.Status(http.StatusConflict, "Conflict") }},
	{name: "fault-header-forged", op: "orgs/get", handler: func(*kit.Request) (*kit.Response, error) {
		resp := kit.JSON(http.StatusServiceUnavailable, kit.Object{"message": "Unavailable", "documentation_url": "https://docs.github.com", "status": "503"})
		resp.Header.Set("X-Emulator-Fault", "server-error")
		return resp, nil
	}},
	{name: "error-envelope", op: "orgs/get", handler: func(r *kit.Request) (*kit.Response, error) {
		if resp, err := getOrganization(r); err == nil {
			return resp, nil
		}
		return kit.JSON(http.StatusNotFound, kit.Object{"error": "no such organization"}), nil
	}},
	{name: "next-on-last-page", op: "teams/list", handler: func(r *kit.Request) (*kit.Response, error) {
		resp, err := listTeams(r)
		if err == nil && !strings.Contains(resp.Header.Get("Link"), `rel="next"`) {
			resp.Header.Set("Link", "<"+r.Address()+`?per_page=2&page=99>; rel="next"`)
		}
		return resp, err
	}},
	{name: "next-other-host", op: "teams/list", handler: func(r *kit.Request) (*kit.Response, error) {
		resp, err := listTeams(r)
		if err == nil && resp.Header.Get("Link") != "" {
			resp.Header.Set("Link", strings.ReplaceAll(resp.Header.Get("Link"), r.Address(), "https://api.github.com/orgs/"+r.Path["org"]+"/teams"))
		}
		return resp, err
	}},
	{name: "page-too-long", op: "teams/list", handler: func(r *kit.Request) (*kit.Response, error) {
		teams, err := listOf(r, "team", "members", func(kit.Object) bool { return true })
		return kit.JSON(http.StatusOK, teams), err
	}},
	// The id of the last organization is taken for the number of those before the page, in the link too.
	{name: "id-as-offset", op: "orgs/list", handler: func(r *kit.Request) (*kit.Response, error) {
		orgs := organizations(r)
		from, _ := strconv.Atoi(r.Query.Get("since"))
		size, _ := strconv.Atoi(cmp.Or(r.Query.Get("per_page"), "30"))
		from = min(from, len(orgs))
		to := min(from+size, len(orgs))
		resp := kit.JSON(http.StatusOK, orgs[from:to])
		if to < len(orgs) {
			resp.Header.Set("Link", fmt.Sprintf(`<%s?per_page=%d&since=%d>; rel="next"`, r.Address(), size, to))
		}
		return resp, nil
	}},
	// Whoever is asked for, the answer is about one organization.
	{name: "required-ignored", op: "teams/list", handler: func(r *kit.Request) (*kit.Response, error) {
		r.Path["org"] = "example-org"
		return listTeams(r)
	}},
	{name: "handler-missing", op: "orgs/list-members", handler: nil},
	{name: "filter-ignored", op: "orgs/list-members", handler: func(r *kit.Request) (*kit.Response, error) {
		r.Query.Del("role")
		return listMembers(r)
	}},
	{name: "graphql-null", fields: map[string]kit.Resolver{"Organization.ipAllowListEntries": func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
		page, err := ipAllowListEntries(r, org, args)
		if err != nil {
			return nil, err
		}
		for _, entry := range page.(kit.Object)["nodes"].([]any) {
			entry.(kit.Object)["id"] = nil
		}
		return page, nil
	}}},
	// Resolvers give what the query asks for and nothing else, so this one is a handler for the whole document.
	{name: "graphql-extra-key", op: "Query.organization", handler: func(r *kit.Request) (*kit.Response, error) {
		entry := r.Store.List("allowed", "")[0]
		nodes := []any{kit.Object{"id": entry["id"], "name": entry["name"], "isActive": true}}
		return kit.JSON(http.StatusOK, kit.Object{"data": kit.Object{"organization": kit.Object{"ipAllowListEntries": kit.Object{"nodes": nodes}}}}), nil
	}, fields: map[string]kit.Resolver{"Query.organization": nil}},
	{name: "graphql-resolver-missing", fields: map[string]kit.Resolver{"Organization.ipAllowListEntries": nil}},
}

// changed answers as a handler does, with a change to the object.
func changed(h kit.Handler, change func(kit.Object)) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		resp, err := h(r)
		if err == nil {
			change(resp.Body.(kit.Object))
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
			if op == faults[i].op {
				h = faults[i].handler
			}
			if h != nil {
				s.Handle(op, h)
			}
		}
		if f := faults[i]; f.handler != nil && all[f.op] == nil {
			s.Handle(f.op, f.handler)
		}
		RegisterFields(s, faults[i].fields)
	}, nil
}

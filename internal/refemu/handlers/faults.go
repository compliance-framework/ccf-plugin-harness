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
}

// None is the name of no fault.
const None = "none"

var faults = []fault{
	{"field-missing", "orgs/get", changed(getOrganization, func(org kit.Object) { delete(org, "url") })},
	{"wrong-type", "orgs/get", changed(getOrganization, func(org kit.Object) { org["followers"] = "0" })},
	{"wrong-enum", "teams/list", func(r *kit.Request) (*kit.Response, error) {
		resp, err := listTeams(r)
		if err != nil {
			return nil, err
		}
		for _, team := range resp.Body.([]kit.Object) {
			team["type"] = "other"
		}
		return resp, nil
	}},
	{"field-undeclared", "orgs/get", changed(getOrganization, func(org kit.Object) { org["is_example"] = true })},
	{"status-undeclared", "orgs/get", func(*kit.Request) (*kit.Response, error) { return nil, kit.Status(http.StatusConflict, "Conflict") }},
	{"fault-header-forged", "orgs/get", func(*kit.Request) (*kit.Response, error) {
		resp := kit.JSON(http.StatusServiceUnavailable, kit.Object{"message": "Unavailable", "documentation_url": "https://docs.github.com", "status": "503"})
		resp.Header.Set("X-Emulator-Fault", "server-error")
		return resp, nil
	}},
	{"error-envelope", "orgs/get", func(r *kit.Request) (*kit.Response, error) {
		if resp, err := getOrganization(r); err == nil {
			return resp, nil
		}
		return kit.JSON(http.StatusNotFound, kit.Object{"error": "no such organization"}), nil
	}},
	{"next-on-last-page", "teams/list", func(r *kit.Request) (*kit.Response, error) {
		resp, err := listTeams(r)
		if err == nil && !strings.Contains(resp.Header.Get("Link"), `rel="next"`) {
			resp.Header.Set("Link", "<"+r.Address()+`?per_page=2&page=99>; rel="next"`)
		}
		return resp, err
	}},
	{"next-other-host", "teams/list", func(r *kit.Request) (*kit.Response, error) {
		resp, err := listTeams(r)
		if err == nil && resp.Header.Get("Link") != "" {
			resp.Header.Set("Link", strings.ReplaceAll(resp.Header.Get("Link"), r.Address(), "https://api.github.com/orgs/"+r.Path["org"]+"/teams"))
		}
		return resp, err
	}},
	{"page-too-long", "teams/list", func(r *kit.Request) (*kit.Response, error) {
		teams, err := listOf(r, "team", "members", func(kit.Object) bool { return true })
		return kit.JSON(http.StatusOK, teams), err
	}},
	// The id of the last organization is taken for the number of those before the page, in the link too.
	{"id-as-offset", "orgs/list", func(r *kit.Request) (*kit.Response, error) {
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
	{"required-ignored", "teams/list", func(r *kit.Request) (*kit.Response, error) {
		r.Path["org"] = "example-org"
		return listTeams(r)
	}},
	{"handler-missing", "orgs/list-members", nil},
	{"filter-ignored", "orgs/list-members", func(r *kit.Request) (*kit.Response, error) {
		r.Query.Del("role")
		return listMembers(r)
	}},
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
	}, nil
}

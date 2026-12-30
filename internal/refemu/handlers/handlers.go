// Package handlers answers the operations of the reference emulator.
package handlers

import (
	"maps"
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// all has the handler of every scoped operation. The token exchange is the kit's own.
var all = map[string]kit.Handler{
	"orgs/get":          getOrganization,
	"orgs/list":         listOrganizations,
	"orgs/list-members": listMembers,
	"teams/list":        listTeams,
	"repos/get-content": getContent,
}

// All gives the handlers by operation, for a test that changes one.
func All() map[string]kit.Handler { return maps.Clone(all) }

// Register adds the handlers and the resolvers to an emulator.
func Register(s *kit.Server) {
	for op, h := range all {
		s.Handle(op, h)
	}
	RegisterFields(s, nil)
}

func getOrganization(r *kit.Request) (*kit.Response, error) {
	org, ok := r.Store.Get("organization", r.Path["org"])
	if !ok {
		return nil, kit.NotFound()
	}
	return kit.JSON(http.StatusOK, r.Store.Public("organization", org)), nil
}

// simple are the fields of an organization in a list.
var simple = []string{"login", "id", "node_id", "url", "repos_url", "events_url", "hooks_url", "issues_url", "members_url", "public_members_url", "avatar_url", "description"}

func organizations(r *kit.Request) []kit.Object {
	out := []kit.Object{}
	for _, org := range r.Store.List("organization", "") {
		shown := kit.Object{}
		for _, name := range simple {
			shown[name] = org[name]
		}
		out = append(out, shown)
	}
	return out
}

func listOrganizations(r *kit.Request) (*kit.Response, error) { return kit.Page(r, organizations(r)) }

// listOf gives the objects of an organization that a condition holds for, as the vendor shows them.
func listOf(r *kit.Request, resource, area string, holds func(kit.Object) bool) ([]kit.Object, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return nil, kit.NotFound()
	}
	if !r.Actor.Can(area, "read") {
		return nil, kit.Forbidden()
	}
	out := []kit.Object{}
	for _, object := range r.Store.List(resource, r.Path["org"]) {
		if holds(object) {
			out = append(out, r.Store.Public(resource, object))
		}
	}
	return out, nil
}

func listMembers(r *kit.Request) (*kit.Response, error) {
	role, filter := r.Query.Get("role"), r.Query.Get("filter")
	members, err := listOf(r, "member", "members", func(m kit.Object) bool {
		// Everybody here has a second factor, and a secure one, so the other filters find nobody.
		return (role == "" || role == "all" || role == m["role"]) && (filter == "" || filter == "all")
	})
	if err != nil {
		return nil, err
	}
	return kit.Page(r, members)
}

func listTeams(r *kit.Request) (*kit.Response, error) {
	kind := r.Query.Get("team_type")
	teams, err := listOf(r, "team", "members", func(t kit.Object) bool { return kind == "" || kind == "all" || kind == t["type"] })
	if err != nil {
		return nil, err
	}
	return kit.Page(r, teams)
}

func getContent(r *kit.Request) (*kit.Response, error) {
	file, ok := r.Store.Get("content", r.Path["owner"]+"/"+r.Path["repo"]+"/"+r.Path["path"])
	if ref := r.Query.Get("ref"); !ok || ref != "" && ref != "main" { // the only branch
		return nil, kit.NotFound()
	}
	if !r.Actor.Can("contents", "read") {
		return nil, kit.Forbidden()
	}
	return kit.JSON(http.StatusOK, r.Store.Public("content", file)), nil
}

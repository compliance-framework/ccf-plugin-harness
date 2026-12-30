package handlers

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
)

// fields has the resolvers of the GraphQL API. Query.node is the kit's own.
var fields = map[string]kit.Resolver{
	"Query.organization":              organization,
	"Organization.ipAllowListEntries": ipAllowListEntries,
	"Organization.teams":              teams,
}

// RegisterFields adds the resolvers to an emulator, with others for some fields. One that is nil leaves its field out.
func RegisterFields(s *kit.Server, others map[string]kit.Resolver) {
	all := maps.Clone(fields)
	maps.Copy(all, others)
	for coordinate, resolve := range all {
		if resolve != nil {
			s.Field(coordinate, resolve)
		}
	}
}

// organization shows a stored object of the REST API as GraphQL has it.
func organization(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
	org, ok := r.Store.Get("organization", args["login"].(string))
	if !ok {
		return nil, kit.FieldError(fmt.Sprintf("Could not resolve to an Organization with the login of '%s'.", args["login"]), map[string]any{"type": "NOT_FOUND"})
	}
	return kit.Object{"id": org["node_id"], "databaseId": org["id"], "login": org["login"], "name": org["name"], "description": org["description"],
		"url": org["html_url"], "createdAt": org["created_at"], "updatedAt": org["updated_at"]}, nil
}

// bounded wants the size of a page, which GitHub does of every connection, and no schema says.
func bounded(field string, args map[string]any) error {
	if args["first"] == nil && args["last"] == nil {
		return kit.FieldError("You must provide a `first` or `last` value to properly paginate the `"+field+"` connection.", map[string]any{"type": "MISSING_PAGINATION_BOUNDARIES"})
	}
	for _, name := range []string{"first", "last"} {
		if n, _ := args[name].(int); n > 100 {
			return kit.FieldError(fmt.Sprintf("Requesting %d records on the `%s` connection exceeds the `%s` limit of 100 records.", n, field, name), map[string]any{"type": "EXCESSIVE_PAGINATION"})
		}
	}
	return nil
}

// sorted puts objects in the order that orderBy asks for. by has the stored field of each value of its enum.
func sorted(objects []kit.Object, orderBy any, by map[string]string) {
	order, _ := orderBy.(map[string]any)
	name := by[fmt.Sprint(order["field"])]
	if name == "" {
		return
	}
	slices.SortStableFunc(objects, func(a, b kit.Object) int {
		out := cmp.Compare(fmt.Sprint(a[name]), fmt.Sprint(b[name]))
		if order["direction"] == "DESC" {
			return -out
		}
		return out
	})
}

func ipAllowListEntries(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
	if err := bounded("ipAllowListEntries", args); err != nil {
		return nil, err
	}
	entries := r.Store.List("allowed", org["login"].(string))
	sorted(entries, args["orderBy"], map[string]string{"ALLOW_LIST_VALUE": "allowListValue", "CREATED_AT": "createdAt"})
	return gql.Connection(entries, args)
}

var privacy = map[any]string{"closed": "VISIBLE", "secret": "SECRET"}

func teams(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
	if err := bounded("teams", args); err != nil {
		return nil, err
	}
	if !r.Actor.Can("members", "read") {
		return nil, kit.FieldError("Resource not accessible by this credential", map[string]any{"type": "FORBIDDEN"})
	}
	if args["userLogins"] != nil {
		return nil, errors.New("nothing is stored of who is in a team")
	}
	stored := slices.DeleteFunc(r.Store.List("team", org["login"].(string)), func(t kit.Object) bool {
		query, _ := args["query"].(string)
		text := strings.ToLower(fmt.Sprint(t["name"], " ", t["slug"]))
		return args["privacy"] != nil && args["privacy"] != privacy[t["privacy"]] ||
			args["notificationSetting"] != nil && strings.ToLower(args["notificationSetting"].(string)) != t["notification_setting"] ||
			args["rootTeamsOnly"] == true && t["parent"] != nil ||
			args["ldapMapped"] == true || // no team is
			args["role"] == "ADMIN" || // and the viewer is a member of each
			!strings.Contains(text, strings.ToLower(query))
	})
	sorted(stored, args["orderBy"], map[string]string{"NAME": "name"})
	out := make([]kit.Object, len(stored))
	for i, t := range stored {
		out[i] = kit.Object{"id": t["node_id"], "databaseId": t["id"], "slug": t["slug"], "name": t["name"], "description": t["description"],
			"privacy": privacy[t["privacy"]], "notificationSetting": strings.ToUpper(fmt.Sprint(t["notification_setting"])), "url": t["html_url"]}
	}
	return gql.Connection(out, args)
}

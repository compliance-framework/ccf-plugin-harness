package madeup

import (
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Schema is the GraphQL API of the made-up vendor: organizations with their teams, and those with their members.
const Schema = `
type Query {
  org(login: String!): Org
  orgs(first: Int, after: String, last: Int, before: String): OrgConnection!
  node(id: ID!): Node
  search(text: String): [Owner!]!
  version: String!
}
type Mutation { addTeam(org: String!, name: String!, kind: Kind = OPEN): AddTeamPayload, dropTeam(id: ID!): Boolean }
type AddTeamPayload { team: Team }
interface Node { id: ID! }
union Owner = Org | User
enum Kind { OPEN SECRET }
scalar DateTime
type Org implements Node {
  id: ID!
  login: String!
  plan: String
  seats: Int!
  createdAt: DateTime
  avatar(size: Int): String
  owner: User
  teams(first: Int, after: String, last: Int, before: String, kind: Kind): TeamConnection!
  guests(first: Int, after: String): UserConnection!
}
type Team implements Node { id: ID!, name: String!, kind: Kind!, members(first: Int, after: String): UserConnection! }
type User implements Node { id: ID!, login: String!, boss: User }
type OrgConnection { nodes: [Org], edges: [OrgEdge], pageInfo: PageInfo!, totalCount: Int! }
type OrgEdge { cursor: String!, node: Org }
type TeamConnection { nodes: [Team], edges: [TeamEdge], pageInfo: PageInfo!, totalCount: Int! }
type TeamEdge { cursor: String!, node: Team }
type UserConnection { nodes: [User], pageInfo: PageInfo!, totalCount: Int! }
type PageInfo { hasNextPage: Boolean!, hasPreviousPage: Boolean!, startCursor: String, endCursor: String }
`

// GraphQL is a vendor that has nothing else. The operations are those of the scope; without any it is Query.org with
// its teams and their members. The baseline has the objects of which the scope lists the fields.
func GraphQL(operations ...contract.ScopeOperation) Vendor {
	if operations == nil {
		operations = []contract.ScopeOperation{{ID: "Query.org", Pagination: contract.PaginationConnection, Fields: []string{"Org.teams", "Team.members"}, Errors: []int{401}}}
	}
	var fields []string
	for _, op := range operations {
		fields = append(fields, op.Fields...)
	}
	resources, state := "  - { name: org, schema: Org, key: [login] }\n", `
  org: [{ object: { id: { $id: acme }, login: acme, plan: pro, seats: 5, createdAt: "2026-01-01T00:00:00Z" } }, { object: { id: { $id: other }, login: other, plan: null, seats: 1, createdAt: null } }],`
	if slices.Contains(fields, "Org.teams") {
		resources += "  - { name: team, schema: Team, key: [name], parent: org }\n"
		state += `
  team: [{ parent: acme, repeat: 3, object: { id: { $id: "acme/team-{{n}}" }, name: "team-{{n}}", kind: OPEN } }, { parent: acme, object: { id: { $id: acme/hidden }, name: hidden, kind: SECRET } }],`
		if slices.Contains(fields, "Team.members") {
			resources += "  - { name: user, schema: User, key: [login], parent: team }\n"
			state += `
  user: [{ parent: acme/team-1, repeat: 3, object: { id: { $id: "acme/team-1/user-{{n}}" }, login: "user-{{n}}" } }],`
		}
	}
	return Vendor{GraphQL: Schema, Operations: operations, More: "resources:\n" + resources, Baseline: "{" + state + "\n}"}
}

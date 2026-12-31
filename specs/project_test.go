package specs

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const planCommit = "3333333333333333333333333333333333333333"

// plan reads the plan of the contract's fixtures, after some changes of its text.
func plan(t *testing.T, changes ...string) Plan {
	t.Helper()
	data, err := os.ReadFile("../contract/testdata/good/github-settings.scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for i := 0; i < len(changes); i += 2 {
		if !strings.Contains(text, changes[i]) {
			t.Fatalf("%q is not in the plan", changes[i])
		}
		text = strings.Replace(text, changes[i], changes[i+1], 1)
	}
	m, err := contract.ParseManifest("scope.yaml", []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return Plan{Manifest: m, Commit: planCommit, SHA256: contract.Sum([]byte(text))}
}

func project(t *testing.T, plan Plan, have *contract.Scope, operations *[]string) *contract.Scope {
	t.Helper()
	s, err := Project(plan, have, operations)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ids(s *contract.Scope) []string {
	out := []string{}
	for _, op := range s.Operations {
		out = append(out, op.ID)
	}
	return out
}

func TestProjectTheWholePlan(t *testing.T) {
	data, err := contract.JSON(project(t, plan(t), nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "github-settings.scope.golden.json", data)
}

// The REST part of the plan: its GraphQL operation is taken out.
func restPart(t *testing.T, changes ...string) Plan {
	p := plan(t, changes...)
	p.Emulator.Operations = slices.DeleteFunc(p.Emulator.Operations, func(op contract.ManifestOperation) bool { return contract.IsGraphQL(op.ID) })
	return p
}

func TestProjectIssueByIssue(t *testing.T) {
	p := restPart(t)
	first := project(t, p, nil, &[]string{"teams/list", "orgs/get"})
	if got := ids(first); !slices.Equal(got, []string{"orgs/get", "teams/list"}) {
		t.Errorf("the first issue gives %v, and the order is the plan's", got)
	}
	if !slices.Equal(first.Auth, []string{"pat"}) || first.Requests.TokenExchange != nil {
		t.Errorf("auth is %v with %v, although nothing answers the App's exchange yet", first.Auth, first.Requests)
	}
	second := project(t, p, first, &[]string{"orgs/list-members", "code-security/get-default-configurations", "apps/create-installation-access-token"})
	if whole := project(t, p, nil, nil); !reflect.DeepEqual(second, whole) {
		t.Errorf("two issues give\n%+v\nand the whole plan\n%+v", second, whole)
	}
	// An issue with nothing but the setup names no operation.
	if got := project(t, p, first, &[]string{}); !reflect.DeepEqual(got, first) {
		t.Errorf("an empty list gives %+v", got)
	}
	if got := project(t, p, nil, &[]string{}); len(got.Operations) != 0 {
		t.Errorf("an empty list on nothing gives %+v", got)
	}
}

// A plan without sign-in is not one whose App waits for its exchange.
func TestProjectWithoutAuth(t *testing.T) {
	p := restPart(t)
	app := p.Vendor.Auth[slices.IndexFunc(p.Vendor.Auth, func(a contract.ManifestAuth) bool { return a.Kind == contract.AuthGitHubApp })]
	for name, tc := range map[string]struct {
		auth       []contract.ManifestAuth
		operations *[]string
		pending    []string
	}{
		"no kind":              {nil, &[]string{"orgs/get"}, nil},
		"an App that waits":    {[]contract.ManifestAuth{app}, &[]string{"orgs/get"}, []string{contract.AuthGitHubApp}},
		"an App with a token":  {[]contract.ManifestAuth{app}, &[]string{"orgs/get", app.Exchange}, nil},
		"an App beside others": {[]contract.ManifestAuth{app, {Kind: contract.AuthPAT}}, &[]string{"orgs/get"}, nil},
	} {
		if p.Vendor.Auth = tc.auth; tc.auth == nil {
			p.Emulator.Operations = slices.DeleteFunc(slices.Clone(p.Emulator.Operations), func(op contract.ManifestOperation) bool { return op.Use == contract.UseAuth })
		} else {
			p.Emulator.Operations = restPart(t).Emulator.Operations
		}
		if got := project(t, p, nil, tc.operations); !slices.Equal(got.AuthPending, tc.pending) {
			t.Errorf("%s: %v waits", name, got.AuthPending)
		}
	}
}

func TestProjectAnAmendedPlan(t *testing.T) {
	first := project(t, restPart(t), nil, &[]string{"orgs/get", "teams/list"})
	changed := restPart(t, "#list-teams", "#moved")
	got := project(t, changed, first, &[]string{"orgs/list-members"})
	if op, _ := got.Operation("teams/list"); !strings.HasSuffix(op.Docs, "#list-teams") {
		t.Errorf("an operation that no issue names was changed: %s", op.Docs)
	}
	if op, _ := project(t, changed, first, &[]string{"teams/list"}).Operation("teams/list"); !strings.HasSuffix(op.Docs, "#moved") {
		t.Errorf("an operation that the issue names was not changed: %s", op.Docs)
	}
	dropped := restPart(t)
	dropped.Emulator.Operations = slices.DeleteFunc(dropped.Emulator.Operations, func(op contract.ManifestOperation) bool { return op.ID == "teams/list" })
	if got := ids(project(t, dropped, first, &[]string{})); !slices.Equal(got, []string{"orgs/get"}) {
		t.Errorf("an operation that the plan dropped is still there: %v", got)
	}
}

func TestProjectRefuses(t *testing.T) {
	other := project(t, plan(t), nil, nil)
	other.Plugin = "plugin-other"
	noEmulator := plan(t)
	noEmulator.Emulator = nil
	for want, call := range map[string]func() (*contract.Scope, error){
		"the plan has no operation orgs/sso": func() (*contract.Scope, error) { return Project(plan(t), nil, &[]string{"orgs/sso"}) },
		"the scope is of plugin-other":       func() (*contract.Scope, error) { return Project(plan(t), other, nil) },
		"has no emulator":                    func() (*contract.Scope, error) { return Project(noEmulator, nil, nil) },
		"sigv4 is how clients of AWS sign in, and the plan has no specification of the format smithy": func() (*contract.Scope, error) {
			return Project(plan(t, "kind: pat,", "kind: sigv4,"), nil, nil)
		},
	} {
		if _, err := call(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

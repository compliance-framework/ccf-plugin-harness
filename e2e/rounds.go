package e2e

import (
	"maps"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// planRounds puts each scenario in the first round where it conflicts with nothing, in the order given.
func planRounds(list []*scenario) [][]*scenario {
	var rounds [][]*scenario
	for _, s := range list {
		i := slices.IndexFunc(rounds, func(round []*scenario) bool {
			return !slices.ContainsFunc(round, func(other *scenario) bool { return conflict(s, other) })
		})
		if i < 0 {
			i = len(rounds)
			rounds = append(rounds, nil)
		}
		rounds[i] = append(rounds[i], s)
	}
	return rounds
}

// conflict tells whether two scenarios cannot hold at the same time.
func conflict(a, b *scenario) bool {
	switch {
	case a.check.PolicyPackage() == b.check.PolicyPackage() && maps.Equal(a.doc.Check.Subject, b.doc.Check.Subject): // one policy sends one evidence for a subject
		return true
	case a.doc.TokenLife != "" && b.doc.TokenLife != "" && a.doc.TokenLife != b.doc.TokenLife:
		return true
	case slices.ContainsFunc(a.doc.Auth, func(x contract.ScenarioActor) bool {
		return slices.ContainsFunc(b.doc.Auth, func(y contract.ScenarioActor) bool { return x.Token == y.Token })
	}):
		return true
	case disturbs(a, b) || disturbs(b, a):
		return true
	}
	return slices.ContainsFunc(a.writes, func(x kit.Write) bool { return slices.ContainsFunc(b.writes, x.Conflicts) })
}

// disturbs tells whether a fault of one scenario hits an operation that the other's check decides by, or for which the other
// has a fault too.
func disturbs(a, b *scenario) bool {
	return slices.ContainsFunc(a.doc.Faults, func(f contract.Fault) bool {
		return f.Op == "*" || slices.Contains(b.reads, f.Op) || slices.ContainsFunc(b.doc.Faults, func(g contract.Fault) bool { return g.Op == f.Op || g.Op == "*" })
	})
}

// expectations is what expectations.json has: each scenario in its round.
func expectations(rounds [][]*scenario) []contract.Expectation {
	out := []contract.Expectation{}
	for i, round := range rounds {
		for _, s := range round {
			out = append(out, contract.Expectation{Round: i + 1, Check: s.check.ID, Repo: s.check.Repo, Policy: s.check.PolicyPackage(),
				Labels: s.doc.Check.Subject, Expect: s.outcome, Scenario: s.file})
		}
	}
	return out
}

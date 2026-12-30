package proxy

import (
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// classify gives the verdict: the first of the fixed tests that holds, in this order.
func classify(status codec.MatchStatus, gap bool, findings []contract.Finding) contract.Verdict {
	failed := func(side string) bool {
		for _, f := range findings {
			if f.Level == contract.LevelFail && strings.HasPrefix(f.Kind, side) {
				return true
			}
		}
		return false
	}
	switch {
	case status == codec.Unknown:
		return contract.UnknownOperation
	case status == codec.Unscoped:
		return contract.UnscopedOperation
	case gap:
		return contract.NotImplemented
	case failed("req."):
		return contract.RequestViolation
	case failed("res."):
		return contract.ResponseViolation
	}
	return contract.OK
}

// levels adds to findings what the bar says of them.
func levels(findings []codec.Finding) []contract.Finding {
	var out []contract.Finding
	for _, f := range findings {
		out = append(out, contract.Finding{Kind: f.Kind, Level: contract.TheBar().Level(f.Kind), At: f.At, Rule: f.Rule})
	}
	return out
}

package proxy

import (
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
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

// refuses tells whether a status that the specification does not declare is how the kit refuses a request that breaks the
// specification: 401 for its credential, and 400 or 422 for the rest where the operation declares neither. Then the
// finding of the request is the reason, and a second one would send somebody to look for a mistake in the emulator.
func refuses(c codec.Codec, e *report.Exchange, status int) bool {
	broken := func(kinds ...string) bool {
		return slices.ContainsFunc(e.Findings, func(f contract.Finding) bool { return slices.Contains(kinds, f.Kind) })
	}
	if status == http.StatusUnauthorized {
		return broken(contract.ReqAuthShape)
	}
	declares, ok := c.(interface{ Declares(string, int) bool })
	return ok && (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) &&
		!declares.Declares(e.Match.Op, http.StatusBadRequest) && !declares.Declares(e.Match.Op, http.StatusUnprocessableEntity) &&
		broken(contract.ReqParamInvalid, contract.ReqParamMissing, contract.ReqHeaderMissing, contract.ReqBodyInvalid)
}

// levels adds to findings what the bar says of them.
func levels(findings []codec.Finding) []contract.Finding {
	var out []contract.Finding
	for _, f := range findings {
		out = append(out, contract.Finding{Kind: f.Kind, Level: contract.TheBar().Level(f.Kind), At: f.At, Rule: f.Rule})
	}
	return out
}

// overLimit gives the name of the limit of the harness that a message is over, by the findings of its codec; empty for none.
func overLimit(findings []codec.Finding) string {
	for _, f := range findings {
		if f.Kind == codec.OverLimit {
			return f.Rule
		}
	}
	return ""
}

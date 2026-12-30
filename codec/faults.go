package codec

import "github.com/compliance-framework/ccf-plugin-harness/contract"

// PlannedFault tells whether the status of an answer is that of a fault which the scope lists. The header of a fault
// comes from the program that is being judged, so it counts only for a kind in the scope, and only with a status that
// the kind can have.
func PlannedFault(config *contract.Config, inScope map[string]bool, resp *Response) bool {
	limit := config.RateLimit
	switch resp.Header.Get(contract.FaultHeader) {
	case "rate-limit":
		return inScope[contract.FaultRateLimit] && limit != nil && resp.Status == limit.Status
	case "secondary-rate-limit":
		return inScope[contract.FaultRateLimit] && limit != nil && limit.Secondary != nil && resp.Status == limit.Secondary.Status
	case "server-error":
		return inScope[contract.FaultServerError] && resp.Status >= 500 && resp.Status <= 599
	}
	return false
}

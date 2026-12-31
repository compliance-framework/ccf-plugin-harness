// Package aws helps the handlers of services of AWS.
package aws

import (
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// InRegion keeps the objects of the region that a request was signed for: each has its region in its ARN, which stands in a
// member such as CertificateArn. A service answers for one region, and one address stands for all of them.
func InRegion(r *kit.Request, member string, objects []kit.Object) (out []kit.Object) {
	for _, one := range objects {
		if arn, _ := one[member].(string); Region(arn) == r.Region {
			out = append(out, one)
		}
	}
	return out
}

// Region is the one in an ARN; empty for what is in none.
func Region(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	return parts[3]
}

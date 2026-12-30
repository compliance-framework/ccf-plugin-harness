package proxy

import (
	"net/http"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// recordedAuth says how a request presents its credential. The scheme is written only when it is one
// that is known, because a credential without a scheme would stand in its place.
func recordedAuth(h http.Header, c *Credentials, scope *contract.Scope) contract.RecordedAuth {
	scheme, value := codec.Authorization(h)
	out := contract.RecordedAuth{Scheme: scheme, WellFormed: len(codec.CheckAuth(h, false)) == 0}
	if out.WellFormed && !slices.Contains(c.foreign(&codec.Request{Header: h}, []string{"Authorization"}), "header/authorization") {
		out.Kind = c.kind(h, scope)
	}
	if scheme+value != "" && !slices.Contains([]string{"bearer", "token", "basic", "digest", "aws4-hmac-sha256"}, scheme) {
		out.Scheme = "other"
	}
	return out
}

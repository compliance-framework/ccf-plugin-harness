package proxy

import (
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// recordedAuth says how a request presents its credential. The scheme is written only when it is one
// that is known, because a credential without a scheme would stand in its place.
func recordedAuth(req *codec.Request, op string, c *Credentials, folder *contract.Folder) contract.RecordedAuth {
	h := req.Header
	scheme, value := codec.Authorization(h)
	out := contract.RecordedAuth{Scheme: scheme, WellFormed: len(checkAuth(req, op, folder.SignIn)) == 0}
	if out.WellFormed && len(c.foreign(&codec.Request{Header: codec.WithParams(h, req.RawQuery, folder.SignIn)}, folder.SignIn, codec.AuthHeaders(folder.SignIn))) == 0 && (!isTokenCall(op, folder.SignIn) || len(c.foreignClient(req)) == 0) {
		out.Kind = c.kind(req, op, folder)
	}
	if scheme+value != "" && !slices.Contains([]string{"bearer", "token", "basic", "digest", "aws4-hmac-sha256"}, scheme) {
		out.Scheme = "other"
	}
	return out
}

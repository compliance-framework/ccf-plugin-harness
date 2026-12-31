package report

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// alwaysHidden are the headers that hold a credential whatever the plan says.
func alwaysHidden() map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Goog-Api-Key", "X-Amz-Security-Token", "X-Goog-Iam-Authorization-Token", "X-Goog-Iap-Jwt-Assertion"} {
		out[http.CanonicalHeaderKey(name)] = true
	}
	return out
}

// unread has what is written in the place of a body that nobody can read; nil for one that can be. Nothing would tell where
// a credential stands in it.
type unread struct{ request, answer any }

// seen is an exchange whose bodies are JSON and whose status is that of HTTP, so that everything here reads it as it reads
// one over REST. The headers stay as they were sent.
func (e Exchange) seen() (Exchange, unread) {
	var out unread
	call := grpcwire.IsCall(e.Request.Header.Get("Content-Type"))
	if e.Viewer == nil && !call {
		return e, out
	}
	request, answer := *e.Request, e.Response
	request.Body = nil
	if answer != nil {
		empty := *answer
		empty.Body, answer = nil, &empty
	}
	if e.Viewer != nil {
		shown, back := e.Viewer.View(e.Match.Op, e.Request, e.Response)
		request.RawQuery = shown.RawQuery
		if request.Body = shown.Body; answer != nil {
			answer.Status, answer.Body = back.Status, back.Body
		}
	}
	replaced := func(before, after []byte) any {
		if len(before) == 0 || after != nil {
			return nil
		}
		return fmt.Sprintf("[%d bytes that cannot be shown]", len(before))
	}
	out.request = replaced(e.Request.Body, request.Body)
	if answer != nil {
		out.answer = replaced(e.Response.Body, answer.Body)
	}
	e.Request, e.Response = &request, answer
	return e, out
}

// withTrailers are the headers of an answer together with what came after its body.
func withTrailers(resp *codec.Response) http.Header {
	if len(resp.Trailer) == 0 {
		return resp.Header
	}
	out := resp.Header.Clone()
	if out == nil {
		out = http.Header{}
	}
	maps.Copy(out, resp.Trailer)
	return out
}

// readable gives the values of a header without the escapes that gRPC and Google's clients put into some, so that a
// credential in one is found. What is binary is not shown: the details of an error stand in the body as JSON.
func readable(name string, values []string) []string {
	name = strings.ToLower(name)
	var plain func(string) string
	switch {
	case strings.HasSuffix(name, "-bin"):
		plain = func(string) string { return "[binary]" }
	case name == strings.ToLower(grpcwire.MessageTrailer):
		plain = grpcwire.DecodeText
	case name == "x-goog-request-params":
		plain = func(v string) string {
			if text, err := url.PathUnescape(v); err == nil {
				return text
			}
			return v
		}
	default:
		return values
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = plain(v)
	}
	return out
}

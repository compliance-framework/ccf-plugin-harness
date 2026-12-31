package conformance

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// link is an address of the next page that an answer has. A client library can take a number out of it and build its own
// request, and then nobody sees that the address itself leads nowhere.
type link struct {
	place   string // such as the header Link, or /links/next
	address *url.URL
	why     string // it cannot be called as it stands; empty: it can
	skip    bool   // and that is no mistake that is known
	answer  exchange
	err     error
}

// withoutLinks is an outcome without the calls that went to links.
func (o *outcome) withoutLinks() *outcome {
	out := *o
	out.calls = slices.DeleteFunc(slices.Clone(o.calls), func(call exchange) bool { return call.link })
	out.records = slices.DeleteFunc(slices.Clone(o.records), func(r *contract.Record) bool {
		return slices.ContainsFunc(o.calls, func(call exchange) bool { return call.link && call.seq == r.Seq })
	})
	return &out
}

// asLink marks a request that goes to a link.
type asLink struct{}

// linksOf finds the addresses of the next page in an answer: in its Link header, and beside the list in a field whose
// name has next in it.
func linksOf(page exchange, expect *contract.CaseExpect) (out []*link) {
	add := func(place, text string) {
		if u, err := url.Parse(text); err == nil && (u.Scheme == "https" || u.Scheme == "http" || strings.HasPrefix(text, "/") || strings.HasPrefix(text, "?")) {
			out = append(out, &link{place: place, address: page.sent.URL.ResolveReference(u)})
		}
	}
	for one := range strings.SplitSeq(page.header.Get("Link"), ",") {
		if target, isNext := strings.CutSuffix(strings.TrimSpace(one), `>; rel="next"`); isNext {
			add("in the Link header", strings.TrimPrefix(target, "<"))
		}
	}
	_, beside, err := itemsIn(page.body, expect)
	if err != nil {
		return out
	}
	var walk func(at string, isNext bool, v any)
	walk = func(at string, isNext bool, v any) {
		fields, _ := v.(map[string]any)
		if in, isLevel := v.(level); isLevel {
			fields = in
		}
		for _, name := range sortedKeys(fields) {
			walk(at+"/"+oas.Escape(name), isNext || strings.Contains(strings.ToLower(name), "next"), fields[name])
		}
		if text, ok := v.(string); ok && isNext {
			add("at "+at, text)
		}
	}
	walk("", false, beside)
	return out
}

// check says why a link cannot be called. client is the address of the page that has it.
func (l *link) check(routes hostmap.Map, client *url.URL) {
	if l.address.Scheme != client.Scheme || l.address.Host != client.Host {
		l.why = "leads to another host than the one that the client called: Address of a kit.Request has the right one"
		return
	}
	known := func(path string) bool {
		route, vendorPath := routes.Find("", path)
		return route != nil && route.Codec.Identify(&codec.Request{Method: http.MethodGet, Path: vendorPath}).Status != codec.Unknown
	}
	if !known(l.address.EscapedPath()) {
		// Some vendors give a path that begins behind an address that the client has.
		for _, r := range routes {
			if known(r.Before("") + l.address.EscapedPath()) {
				l.why, l.skip = "begins without what the vendor's addresses have before it, so nothing tells how a client completes it", true
				return
			}
		}
		l.why = "has a path that no operation has"
	}
}

// followLinks calls every link of the first page once, as it stands.
func (d *driver[C]) followLinks(ctx context.Context, c *caller, op contract.ScopeOperation, expect *contract.CaseExpect) ([]*link, error) {
	if d.protos[op.Spec] != nil || d.aws[op.Spec] != nil { // its next page is a token, and a token can look like an address
		return nil, nil
	}
	routes, err := hostmap.New(d.folder)
	if err != nil {
		return nil, err
	}
	calls := c.sent()
	i := slices.IndexFunc(calls, func(call exchange) bool {
		route, path := routes.Find("", call.sent.URL.EscapedPath())
		return route != nil && route.Codec.Identify(&codec.Request{Method: call.sent.Method, Path: path}).Op == op.ID
	})
	if i < 0 {
		return nil, nil // which is told of the case
	}
	first := calls[i]
	links := linksOf(first, expect)
	for _, l := range links {
		if l.check(routes, first.sent.URL); l.why != "" {
			continue
		}
		before := len(c.sent())
		l.err = c.open(context.WithValue(ctx, asLink{}, true), first.sent, l.address)
		for _, call := range c.sent()[before:] {
			if call.link {
				l.answer = call
			}
		}
	}
	return links, nil
}

// leads compares what a link gives with the second page, which the client got in its own way.
func (l *link) leads(second exchange, expect *contract.CaseExpect) (reason, note string) {
	const what = "the link to the next page %s %s"
	switch {
	case l.skip:
		return "", fmt.Sprintf(what+", and it was not called", l.place, l.why)
	case l.why != "":
		return fmt.Sprintf(what, l.place, l.why), ""
	case l.err != nil:
		return fmt.Sprintf(what+": %s", l.place, "does not lead there, when it is called as it stands", errorText(l.err)), ""
	}
	want, _, err := itemsIn(second.body, expect)
	if err != nil {
		return err.Error(), ""
	}
	if got, _, err := itemsIn(l.answer.body, expect); err != nil || !equalValue(got, want) {
		return fmt.Sprintf(what, l.place, "leads to other objects than the next page has, when it is called as it stands"), ""
	}
	return "", ""
}

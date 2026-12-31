package conformance

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/smithy"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The cases of a service of AWS are those of a REST API, on the plain form of its messages. What differs is here: a request
// is signed for a region, its parameters are the members of its input, and an error is known by its code.

// region is the one that the requests of a file are signed for.
func (f caseFile) region() string {
	if f.Region != "" {
		return f.Region
	}
	return contract.DefaultRegion
}

// near are the files with the region of cases.yaml. What another file asks for can be there in its own region only.
func (d *driver[C]) near() []caseFile {
	return slices.DeleteFunc(slices.Clone(d.files), func(f caseFile) bool { return f.region() != d.files[0].region() })
}

func (d *driver[C]) checkRegions() error {
	for _, file := range d.files {
		if file.Region != "" && !d.folder.SignIn.Has(contract.AuthSigV4) {
			return &contract.InvalidError{File: file.path(), Problems: []contract.Problem{{At: "region", Message: "is for a service of AWS, whose clients sign for one"}}}
		}
	}
	return nil
}

// ofAWS gives an exchange the plain form, and the status that HTTP has for an error.
func (e *exchange) ofAWS(c *smithy.Codec, asked *codec.Request, answer *codec.Response) {
	op := c.Identify(asked).Op
	sent, seen := c.View(op, asked, answer)
	e.asks, e.request, e.status, e.body = sent.Body, asked, seen.Status, seen.Body
	e.query, _ = url.ParseQuery(c.Query(op, asked)) // it was just written
}

var keyOfSignature = regexp.MustCompile(`Credential=[^/, ]+/`)

// spoilSignature puts another key in the place of the one that signed.
func spoilSignature(r *http.Request, key string) {
	if value := r.Header.Get("Authorization"); value != "" {
		r.Header.Set("Authorization", keyOfSignature.ReplaceAllLiteralString(value, "Credential="+key+"/"))
	}
}

// signed makes a call of a service of AWS without a client library.
func (d *driver[C]) signed(ctx context.Context, t *transport, auth Auth, op contract.ScopeOperation, params map[string]any) (Output, error) {
	c := d.aws[op.Spec]
	built, err := c.Build(op.ID, params)
	if err != nil {
		return Output{}, ownError(err.Error())
	}
	resp, err := d.deliver(ctx, t, auth, op, built)
	if err != nil {
		return Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Output{}, err
	}
	var e exchange
	if e.ofAWS(c, built, &codec.Response{Status: resp.StatusCode, Header: resp.Header, Body: body}); e.failed() {
		return Output{}, statusError(e.status)
	}
	paging := c.Paging(op.ID)
	if paging.Next == "" {
		return Output{}, nil
	}
	v, err := decoded(e.body)
	if err != nil {
		return Output{}, errNoJSON
	}
	return Output{Next: valueFor(paging.Cursor, at(v, paging.Next))}, nil
}

// regionCases show that a handler looks at the region that a request is signed for: another region has something else, or
// nothing. An emulator that gives every region the same breaks no specification.
func (d *driver[C]) regionCases(op contract.ScopeOperation) []testCase {
	written, there := d.files[0].Operations[op.ID]
	if d.aws[op.Spec] == nil || !d.folder.SignIn.Has(contract.AuthSigV4) || op.Use != contract.UseRead || !there || d.isUnchecked(op.ID, contract.SignedRegion) {
		return nil
	}
	here, other := d.files[0].region(), contract.DefaultRegion
	if here == other {
		other = "eu-west-1"
	}
	for _, file := range slices.Backward(d.files) {
		if _, has := file.Operations[op.ID]; has && file.region() != here {
			other = file.region()
		}
	}
	return []testCase{{id: op.ID + "/effect/" + contract.SignedRegion, op: op.ID,
		run: func(ctx context.Context, c *caller) error {
			if _, err := c.in(ctx, here, op.ID, written.Params); err != nil {
				return err
			}
			_, _ = c.in(ctx, other, op.ID, written.Params) // the judge sees what it was
			return nil
		},
		judge: func(o *outcome) string {
			if reason := allOK(o, op.ID); reason != "" {
				return reason
			}
			_, calls := o.of(op.ID)
			if o.err != nil || len(calls) != 2 {
				return "the request of cases.yaml has no answer: " + errorText(o.err)
			}
			if calls[1].failed() {
				return ""
			}
			var have [2]any
			for i, call := range calls {
				have[i], _ = decoded(call.body)
				if written.Expect == nil {
					continue
				}
				if items, err := d.objects(op, d.placed(op, call.status, written.Expect), call); err == nil {
					have[i] = items // without the token of a page, which can be another one each time
				}
			}
			if !equalValue(have[0], have[1]) {
				return ""
			}
			return "a request that is signed for " + other + " gets the same as one for " + here + ". A handler finds the region in r.Region. When the service has the same in every region, as IAM has, the operation lists " + contract.SignedRegion + " under unchecked with the reason"
		}}}
}

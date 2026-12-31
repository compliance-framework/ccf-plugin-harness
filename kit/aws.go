package kit

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/codec/smithy"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/auth"
)

// aws is the codec of a call to a service of AWS; nil for any other.
func (c *call) aws() *smithy.Codec {
	out, _ := c.messages.(*smithy.Codec)
	return out
}

// aws gives the codec of an operation of AWS; nil for any other.
func (w *world) aws(op contract.ScopeOperation) *smithy.Codec {
	for _, r := range w.routes {
		if c, ok := r.Codec.(*smithy.Codec); ok && r.Spec == op.Spec {
			return c
		}
	}
	return nil
}

// authenticateSigned finds who signed a call, and for which region.
func (s *Server) authenticateSigned(c *call, aws *smithy.Codec) (err error) {
	c.Actor, c.Region, err = s.issuer.AuthenticateSigned(c.raw, aws.Signing(), s.now())
	if e, ok := errors.AsType[*auth.SignatureError](err); ok {
		code := map[auth.SignatureReason]string{auth.NoSignature: smithy.NoSignature, auth.BrokenSignature: smithy.BrokenSignature, auth.UnknownKey: smithy.UnknownKey, auth.WrongSignature: smithy.WrongSignature}[e.Reason]
		return Coded(http.StatusUnauthorized, code, e.Why)
	}
	return err
}

// sealAWS writes an error of a service of AWS.
func (c *call) sealAWS(aws *smithy.Codec, e *statusError) (*Response, error) {
	if e.details != nil {
		return nil, misfit("details", "an error of AWS has no details as gRPC has them: give its members to kit.Coded")
	}
	out, err := aws.Seal(c.Op, c.raw, e.status, nil, map[string]any{"message": e.message, "code": e.code, "members": e.members})
	if err != nil {
		return nil, misfit("code", err.Error())
	}
	return carried(out, nil), nil
}

// errorOfAWS writes an error, also of a call of which nobody knows the operation. why is what is wrong with the emulator.
func (s *Server) errorOfAWS(c *call, aws *smithy.Codec, e *statusError, why string) *Response {
	plain := func(status int, message string) *Response {
		mediaType, body := aws.Refusal(status, message)
		return &Response{Status: status, Header: http.Header{"Content-Type": {mediaType}}, data: body}
	}
	if e.status == http.StatusNotImplemented { // no service of AWS has it, and its clients try a 500 again
		return plain(e.status, e.message)
	}
	resp, err := c.sealAWS(aws, e)
	if err != nil {
		s.log(fmt.Sprintf("an error of %s cannot be sent: %v", c.Op, err))
		resp, why = plain(http.StatusInternalServerError, "Server Error"), "code"
	}
	if why != "" {
		resp.Header.Set(contract.ErrorHeader, why)
	}
	return resp
}

// faultOfAWS is the error that AWS has for a fault.
func faultOfAWS(f *contract.Fault) *statusError {
	if f.Kind == contract.FaultRateLimit {
		return &statusError{status: http.StatusTooManyRequests, code: smithy.Throttled, message: "Rate exceeded"}
	}
	return &statusError{status: f.Status, code: f.Code, message: http.StatusText(f.Status)}
}

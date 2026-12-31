package auth

import (
	"net/url"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sigv4"
)

// SignatureError is why a signed request is refused.
type SignatureError struct {
	Reason SignatureReason
	Why    string // for the client, without a value of the request
}

func (e *SignatureError) Error() string { return e.Why }

// SignatureReason tells apart what AWS has different errors for.
type SignatureReason int

// The reasons.
const (
	NoSignature SignatureReason = iota
	BrokenSignature
	UnknownKey
	WrongSignature
)

// AuthenticateSigned finds who signed a request in the way of AWS, and for which region. service is what signatures call the
// service. now is the real time, by which clients sign.
func (i *Issuer) AuthenticateSigned(req *codec.Request, service string, now time.Time) (who Actor, region string, err error) {
	refused := func(reason SignatureReason, why string) (Actor, string, error) {
		return Actor{}, "", &SignatureError{reason, why}
	}
	if req.Header.Get("Authorization") == "" {
		return refused(NoSignature, "Missing Authentication Token")
	}
	s, err := sigv4.Parse(req.Header)
	if err != nil {
		return refused(BrokenSignature, "The request signature does not conform to AWS standards: Authorization "+err.Error())
	}
	id, secret := i.aws.AccessKeyID, i.aws.SecretAccessKey
	if s.KeyID != id {
		i.mu.Lock()
		a, isActor := i.actors[s.KeyID]
		i.mu.Unlock()
		if !isActor {
			return refused(UnknownKey, "The security token included in the request is invalid.")
		}
		who, secret = a, s.KeyID
	}
	base, err := url.Parse(req.Base)
	if err != nil {
		return refused(BrokenSignature, "The address of the request cannot be read")
	}
	switch {
	case req.Header.Get(sigv4.TokenHeader) != "": // the emulator's keys do not run out
		return refused(UnknownKey, "The security token included in the request is invalid.")
	case s.Service != service:
		return refused(WrongSignature, "Credential should be scoped to correct service: '"+service+"'.")
	case !sigv4.Current(req.Header, now):
		return refused(WrongSignature, "Signature expired: the time of the request is more than 5 minutes from now")
	case !s.Fits(sigv4.Request{Method: req.Method, Host: base.Host, Path: base.EscapedPath() + req.Path, RawQuery: req.RawQuery, Header: req.Header, Body: req.Body}, secret):
		return refused(WrongSignature, "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method.")
	}
	return who, s.Region, nil
}

func mintAWS() *contract.CredsAWS {
	return &contract.CredsAWS{AccessKeyID: mint(), SecretAccessKey: mint()}
}

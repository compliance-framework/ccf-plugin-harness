// Package sigv4 reads and makes the signatures with which the clients of AWS sign in, version 4.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The words of the protocol.
const (
	Algorithm   = "AWS4-HMAC-SHA256"
	Scheme      = "aws4-hmac-sha256" // Algorithm, as the scheme of an Authorization header in lower case
	DateHeader  = "X-Amz-Date"
	TokenHeader = "X-Amz-Security-Token" // of a credential that runs out
	hashHeader  = "X-Amz-Content-Sha256"
	unsigned    = "UNSIGNED-PAYLOAD"
	dateForm    = "20060102T150405Z"
	tolerance   = 5 * time.Minute // AWS takes a signature for as long, before and after
)

// Signature is what an Authorization header says.
type Signature struct {
	KeyID, Date, Region, Service string
	Signed                       []string // the headers, in lower case
	Value                        string
}

var (
	parts      = regexp.MustCompile(`^Credential=([^, ]+), *SignedHeaders=([^, ]+), *Signature=([0-9a-f]{64})$`)
	credential = regexp.MustCompile(`^(.+)/([0-9]{8})/([^/]+)/([^/]+)/aws4_request$`)
)

// KeyID gives the id of the key in the value of an Authorization header with this scheme, also of one that is wrong
// otherwise.
func KeyID(value string) string {
	_, rest, _ := strings.Cut(value, "Credential=")
	if end := strings.IndexAny(rest, ", /"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// Parse reads the headers of a request. Its errors say what is wrong with them, without a value.
func Parse(h http.Header) (*Signature, error) {
	lines := h.Values("Authorization")
	switch {
	case len(lines) == 0:
		return nil, errors.New("is missing")
	case len(lines) > 1:
		return nil, errors.New("is there more than once")
	}
	value, ok := strings.CutPrefix(lines[0], Algorithm+" ")
	if !ok {
		return nil, errors.New("does not begin with " + Algorithm)
	}
	found := parts.FindStringSubmatch(strings.TrimSpace(value))
	if found == nil {
		return nil, errors.New("does not have Credential, SignedHeaders and Signature as a signature of AWS has them")
	}
	scope := credential.FindStringSubmatch(found[1])
	if scope == nil {
		return nil, errors.New("has a Credential without the key, the date, the region, the service and aws4_request")
	}
	s := &Signature{KeyID: scope[1], Date: scope[2], Region: scope[3], Service: scope[4], Signed: strings.Split(found[2], ";"), Value: found[3]}
	for _, name := range []string{"host", strings.ToLower(DateHeader)} {
		if !slices.Contains(s.Signed, name) {
			return nil, fmt.Errorf("does not sign the header %s", name)
		}
	}
	for name := range h { // or else somebody on the way could change it
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-amz-") && !slices.Contains(s.Signed, lower) {
			return nil, fmt.Errorf("does not sign the header %s", lower)
		}
	}
	if t, err := time.Parse(dateForm, h.Get(DateHeader)); err != nil || t.Format("20060102") != s.Date {
		return nil, errors.New("has another date than " + DateHeader + ", or that one has none")
	}
	return s, nil
}

// Request is what a signature is made of.
type Request struct {
	Method, Host string
	Path         string // escaped, as it was sent
	RawQuery     string
	Header       http.Header
	Body         []byte
}

// Current tells whether the date of a request is near enough to a time.
func Current(h http.Header, now time.Time) bool {
	t, err := time.Parse(dateForm, h.Get(DateHeader))
	return err == nil && now.Sub(t).Abs() <= tolerance
}

// Fits tells whether a secret made the signature of a request.
func (s *Signature) Fits(r Request, secret string) bool {
	return subtle.ConstantTimeCompare([]byte(s.Value), []byte(s.make(r, secret))) == 1
}

// Sign adds the headers of a signature to a request that has none.
func Sign(r Request, keyID, secret, region, service string, now time.Time) {
	r.Header.Set(DateHeader, now.UTC().Format(dateForm))
	s := &Signature{KeyID: keyID, Date: now.UTC().Format("20060102"), Region: region, Service: service, Signed: []string{"host"}}
	for name := range r.Header {
		if lower := strings.ToLower(name); lower == "content-type" || strings.HasPrefix(lower, "x-amz-") {
			s.Signed = append(s.Signed, lower)
		}
	}
	slices.Sort(s.Signed)
	r.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s/%s/%s/aws4_request, SignedHeaders=%s, Signature=%s", Algorithm, keyID, s.Date, region, service, strings.Join(s.Signed, ";"), s.make(r, secret)))
}

func (s *Signature) make(r Request, secret string) string {
	sum := func(data []byte) string {
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:])
	}
	mac := func(key []byte, text string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(text))
		return h.Sum(nil)
	}
	var headers strings.Builder
	for _, name := range s.Signed {
		values := slices.Clone(r.Header.Values(name))
		switch name {
		case "host":
			values = []string{r.Host}
		case "content-length": // Go keeps it apart
			values = []string{strconv.Itoa(len(r.Body))}
		}
		for i, value := range values {
			values[i] = strings.Join(strings.Fields(value), " ")
		}
		headers.WriteString(name + ":" + strings.Join(values, ",") + "\n")
	}
	body := sum(r.Body)
	if r.Header.Get(hashHeader) == unsigned {
		body = unsigned
	}
	path := r.Path
	if s.Service != "s3" { // every other service has a path escaped twice
		steps := strings.Split(path, "/")
		for i := range steps {
			steps[i] = escape(steps[i])
		}
		path = strings.Join(steps, "/")
	}
	if path == "" {
		path = "/"
	}
	whole := strings.Join([]string{r.Method, path, query(r.RawQuery), headers.String(), strings.Join(s.Signed, ";"), body}, "\n")
	scope := s.Date + "/" + s.Region + "/" + s.Service + "/aws4_request"
	key := mac(mac(mac(mac([]byte("AWS4"+secret), s.Date), s.Region), s.Service), "aws4_request")
	return hex.EncodeToString(mac(key, strings.Join([]string{Algorithm, r.Header.Get(DateHeader), scope, sum([]byte(whole))}, "\n")))
}

// query sorts the parameters, and escapes them in AWS's way.
func query(raw string) string {
	var pairs [][2]string
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		pairs = append(pairs, [2]string{again(name), again(value)})
	}
	slices.SortFunc(pairs, func(a, b [2]string) int { return slices.Compare(a[:], b[:]) })
	out := make([]string, len(pairs))
	for i, pair := range pairs {
		out[i] = pair[0] + "=" + pair[1]
	}
	return strings.Join(out, "&")
}

func again(text string) string {
	if plain, err := url.QueryUnescape(text); err == nil {
		text = plain
	}
	return escape(text)
}

func escape(text string) string { return strings.ReplaceAll(url.QueryEscape(text), "+", "%20") }

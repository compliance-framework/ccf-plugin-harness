package smithy

import (
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/awsmodel"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// misfit is a value that a protocol cannot have in its place.
type misfit struct{ at, rule string }

// plain reads a message as awsJson has it. The names are those of the model already; a time is a number of seconds, unless the
// model wants a text. A message without a body is an empty one. What does not fit comes out as it is, and is reported; the
// message is nil when it is no object at all.
func (c *Codec) plain(ref awsmodel.Ref, body []byte) (message []byte, wrong []misfit) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return []byte("{}"), nil
	}
	v, err := codec.Decode(body)
	if err != nil {
		return nil, []misfit{{"body", "is not JSON"}}
	}
	if _, isObject := v.(object); !isObject {
		return nil, []misfit{{"body", "is no object"}}
	}
	v = c.each(ref, v, "", func(at string, s *awsmodel.Shape, form string, v any) any {
		out, ok := fromWire(form, v)
		if !ok {
			wrong = append(wrong, misfit{at, "is no time as the protocol has it: " + forms[form]})
		}
		return out
	})
	message, _ = json.Marshal(v) // it came from JSON
	return message, wrong
}

// written writes a message of the plain form as awsJson has it.
func (c *Codec) written(ref awsmodel.Ref, message []byte) (body []byte, wrong *misfit) {
	v, err := codec.Decode(message)
	if err != nil {
		return nil, &misfit{"body", "is not JSON"}
	}
	v = c.each(ref, v, "", func(at string, s *awsmodel.Shape, form string, v any) any {
		out, ok := toWire(form, v)
		if !ok && wrong == nil {
			wrong = &misfit{at, "is no time as RFC 3339 has it, such as 2026-01-15T12:00:00Z"}
		}
		return out
	})
	if wrong != nil {
		return nil, wrong
	}
	body, _ = json.Marshal(v)
	return body, nil
}

// The forms of a time that a model can want.
const (
	seconds  = "epoch-seconds"
	dateTime = "date-time"
	httpDate = "http-date"
)

var forms = map[string]string{seconds: "a number of seconds since 1970", dateTime: "a text as RFC 3339 has it", httpDate: "a text as in a header of HTTP"}

// each gives a value with every time in it changed. It does not judge anything else: that is done by the description.
func (c *Codec) each(ref awsmodel.Ref, v any, at string, change func(at string, s *awsmodel.Shape, form string, v any) any) any {
	s := c.model.Shape(ref.Target)
	switch v := v.(type) {
	case nil:
		return nil
	case object:
		out := object{}
		for name, field := range v {
			in, known := s.Members[name]
			if s.Type == "map" {
				in, known = s.Value, true
			}
			if out[name] = field; known {
				out[name] = c.each(in, field, at+"/"+oas.Escape(name), change)
			}
		}
		return out
	case []any:
		if s.Type != "list" && s.Type != "set" {
			return v
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = c.each(s.Member, item, at+"/"+strconv.Itoa(i), change)
		}
		return out
	}
	if s.Type != "timestamp" {
		return v
	}
	form := seconds
	for _, traits := range []object{s.Traits, ref.Traits} {
		if own, ok := traits[core+"timestampFormat"].(string); ok {
			form = own
		}
	}
	return change(at, s, form, v)
}

// fromWire gives a time as RFC 3339 has it.
func fromWire(form string, v any) (any, bool) {
	switch v := v.(type) {
	case json.Number:
		if form != seconds {
			return v, false
		}
		exact, ok := new(big.Rat).SetString(v.String())
		if !ok || len(v) > 30 {
			return v, false
		}
		nanos := new(big.Int).Quo(new(big.Int).Mul(exact.Num(), big.NewInt(1e9)), exact.Denom())
		if !nanos.IsInt64() { // the years 1678 to 2262
			return v, false
		}
		return time.Unix(0, nanos.Int64()).UTC().Format(time.RFC3339Nano), true
	case string:
		t, err := time.Parse(map[string]string{dateTime: time.RFC3339, httpDate: "Mon, 02 Jan 2006 15:04:05 GMT"}[form], v)
		if form == seconds || err != nil {
			return v, false
		}
		return t.UTC().Format(time.RFC3339Nano), true
	}
	return v, false
}

// toWire is the way back.
func toWire(form string, v any) (any, bool) {
	text, _ := v.(string)
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return v, false
	}
	switch form {
	case dateTime:
		return t.UTC().Format(time.RFC3339Nano), true
	case httpDate:
		return t.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), true
	}
	number := strconv.FormatInt(t.Unix(), 10)
	if nanos := t.Nanosecond(); nanos > 0 && t.Unix() >= 0 {
		number += "." + strings.TrimRight(strconv.Itoa(1e9 + nanos)[1:], "0")
	}
	return json.Number(number), true
}

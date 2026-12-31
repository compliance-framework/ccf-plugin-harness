package graphql

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// CheckResponse implements codec.Codec. GraphQL tells of errors with the status 200, so an answer is judged by its
// body: what the query asks for is there and nothing else, a null stands only where the schema allows one, and an
// error leads to a null.
func (c *Codec) CheckResponse(req *codec.Request, m codec.Match, resp *codec.Response) []codec.Finding {
	if m.Status != codec.Scoped {
		return nil
	}
	f := &findings{}
	switch {
	case resp.Status == http.StatusOK:
		c.checkAnswer(f, req, resp)
	case c.expected(m, resp):
		c.checkEnvelope(f, resp)
	default:
		f.add(contract.ResStatusUndeclared, "status", "is not declared")
	}
	for _, name := range c.config.RequiredResponseHeaders {
		if resp.Header.Get(name) == "" {
			f.add(contract.ResHeaderMissing, "header/"+name, "is missing")
		}
	}
	return f.list
}

type findings struct{ list []codec.Finding }

func (f *findings) add(kind, at, rule string) {
	if one := (codec.Finding{Kind: kind, At: at, Rule: rule}); len(f.list) < maxFindings && !slices.Contains(f.list, one) {
		f.list = append(f.list, one)
	}
}

// expected tells whether a status that is not 200 is known: the plan lists it for one of the operations, or it is that
// of a fault that the scope lists.
func (c *Codec) expected(m codec.Match, resp *codec.Response) bool {
	for id := range strings.SplitSeq(m.Op, "+") {
		if slices.Contains(c.operations[id].Errors, resp.Status) {
			return true
		}
	}
	return codec.PlannedFault(c.config, c.faults, resp)
}

func (c *Codec) checkAnswer(f *findings, req *codec.Request, resp *codec.Response) {
	if media := resp.Header.Get("Content-Type"); !codec.IsJSON(media) {
		f.add(contract.ResContentType, "header/content-type", "is not JSON")
		return
	}
	v, err := codec.Decode(resp.Body)
	answer, isObject := v.(map[string]any)
	if err != nil || !isObject {
		f.add(contract.ResBodyInvalid, "body", "is no JSON object")
		return
	}
	for _, name := range slices.Sorted(maps.Keys(answer)) {
		if !slices.Contains([]string{"data", "errors", "extensions"}, name) {
			f.add(contract.ResBodyInvalid, "/"+name, "is no part of an answer of GraphQL")
		}
	}
	data, hasData := answer["data"]
	list, hasErrors := answer["errors"]
	checkErrors(f, list, hasErrors, data)
	switch {
	case !hasData && !hasErrors:
		f.add(contract.ResBodyInvalid, "body", "has neither data nor errors")
	case hasData && data == nil && !hasErrors:
		f.add(contract.ResBodyInvalid, "/data", "is null, and errors does not say why")
	case data != nil:
		if j := c.judge(f, req); j != nil {
			j.data(data)
		}
	}
}

// checkErrors looks at the errors of an answer. The specification of GraphQL lets a field that failed be null, or the
// nearest thing above it that can be: so the path of an error leads to a null.
func checkErrors(f *findings, list any, there bool, data any) {
	if !there {
		return
	}
	errs, isList := list.([]any)
	if !isList || len(errs) == 0 {
		f.add(contract.ResBodyInvalid, "/errors", "must be a list that is not empty")
		return
	}
	for i, one := range errs {
		at := "/errors/" + strconv.Itoa(i)
		e, _ := one.(map[string]any)
		if _, isText := e["message"].(string); !isText {
			f.add(contract.ResBodyInvalid, at+"/message", "must be a text")
		}
		path, hasPath := e["path"]
		if !hasPath || path == nil {
			continue
		}
		steps, isList := path.([]any)
		if !isList || len(steps) == 0 {
			f.add(contract.ResBodyInvalid, at+"/path", "must be a list that is not empty")
		} else if data != nil && !leadsToNull(data, steps) {
			f.add(contract.ResBodyInvalid, at+"/path", "does not lead to a null")
		}
	}
}

func leadsToNull(v any, steps []any) bool {
	for _, step := range steps {
		switch in := v.(type) {
		case nil:
			return true
		case map[string]any:
			name, _ := step.(string)
			value, there := in[name]
			if !there {
				return false
			}
			v = value
		case []any:
			n, _ := step.(json.Number)
			i, err := strconv.Atoi(n.String())
			if err != nil || i < 0 || i >= len(in) {
				return false
			}
			v = in[i]
		default:
			return false
		}
	}
	return v == nil
}

// checkEnvelope compares an error of the transport, such as a 401, with the template that harness.yaml has for it. A
// GraphQL schema says nothing of such an error, so the template is all there is: the body has its fields and no
// others, and its texts with something in the place of a placeholder.
func (c *Codec) checkEnvelope(f *findings, resp *codec.Response) {
	form, ok := c.config.Envelope(c.id)
	if !ok {
		return
	}
	v, err := codec.Decode(resp.Body)
	if err != nil {
		f.add(contract.ResErrorEnvelope, "body", "is not JSON")
		return
	}
	compare(f, form.Template, v, resp.Status, "")
}

var placeholder = regexp.MustCompile(`\{\{\.(Message|Code|DocsURL|Status)\}\}`)

func compare(f *findings, template, value any, status int, at string) {
	wrong := func(rule string) {
		if at == "" {
			at = "body"
		}
		f.add(contract.ResErrorEnvelope, at, rule)
	}
	switch template := template.(type) {
	case map[string]any:
		fields, isObject := value.(map[string]any)
		if !isObject {
			wrong("must be an object")
			return
		}
		for _, name := range slices.Sorted(maps.Keys(template)) {
			if field, there := fields[name]; there {
				compare(f, template[name], field, status, at+"/"+oas.Escape(name))
			} else {
				f.add(contract.ResErrorEnvelope, at+"/"+oas.Escape(name), "is missing")
			}
		}
		for _, name := range slices.Sorted(maps.Keys(fields)) {
			if _, there := template[name]; !there {
				f.add(contract.ResErrorEnvelope, at+"/"+oas.Escape(name), "is not in the template")
			}
		}
	case []any:
		list, isList := value.([]any)
		if !isList || len(template) > 0 && len(list) == 0 {
			wrong("must be a list with an item")
			return
		}
		for i, item := range list {
			if len(template) > 0 {
				compare(f, template[0], item, status, at+"/"+strconv.Itoa(i))
			}
		}
	case string:
		text, isText := value.(string)
		if n, isNumber := value.(json.Number); isNumber && template == "{{.Status}}" {
			text, isText = n.String(), true
		}
		var pattern strings.Builder
		rest := 0
		for _, at := range placeholder.FindAllStringSubmatchIndex(template, -1) {
			pattern.WriteString(regexp.QuoteMeta(template[rest:at[0]]))
			if template[at[2]:at[3]] == "Status" {
				pattern.WriteString(strconv.Itoa(status))
			} else {
				pattern.WriteString("(?s:.*)")
			}
			rest = at[1]
		}
		pattern.WriteString(regexp.QuoteMeta(template[rest:]))
		if re, err := regexp.Compile("^" + pattern.String() + "$"); err != nil || !isText || !re.MatchString(text) {
			wrong("is not as the template has it")
		}
	default:
		if fmt.Sprint(template) != fmt.Sprint(value) {
			wrong("is not as the template has it")
		}
	}
}

package contract

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Config is emulator/harness.yaml: what the vendor documents and its specifications leave out.
type Config struct {
	APIVersion              string                  `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind                    string                  `json:"kind" enum:"HarnessConfig" doc:"What the file is"`
	Routes                  []Route                 `json:"routes" doc:"The host map: which specification answers for which address. Empty while the scope has no operation"`
	ErrorEnvelope           ErrorEnvelope           `json:"errorEnvelope,omitzero" doc:"The form of the errors, for each specification that errorEnvelopes does not name"`
	ErrorEnvelopes          map[string]SpecEnvelope `json:"errorEnvelopes,omitempty" keys:"slug" doc:"By specification, for a vendor whose products have errors of different forms"`
	RateLimit               *RateLimit              `json:"rateLimit,omitempty" doc:"Needed when the scope lists the fault rate-limit"`
	RequiredResponseHeaders []string                `json:"requiredResponseHeaders" list:"unique" rule:"header" doc:"Headers that every answer of the vendor has"`
	UndeclaredParams        []UndeclaredParam       `json:"undeclaredParams" doc:"Query parameters that the vendor documents outside its specification"`
	Answers                 []DescribedAnswer       `json:"answers,omitempty" doc:"Good answers whose body an OpenAPI specification leaves out, or has wrong"`
	Corrections             []Correction            `json:"corrections,omitempty" doc:"Single schemas that an OpenAPI specification has wrong, such as that of one field"`
	APIKeyHeaders           map[string]string       `json:"apiKeyHeaders,omitempty" keys:"header" doc:"For the auth api-key, where the specification does not say it: each header that carries a key, with what stands before the key, which is mostly nothing"`
	APIKeyParams            []string                `json:"apiKeyParams,omitempty" list:"nonempty unique" rule:"text" doc:"The same for a key in the query: the names of its parameters"`
	BasicAuth               BasicAuth               `json:"basicAuth,omitzero" doc:"For the auth basic, where the vendor takes a key in the place of the user, or a signature in the place of the password"`
	OAuth2                  OAuth2                  `json:"oauth2,omitzero" doc:"For the auth oauth2-client-credentials: where a client gets its token, and what the vendor wants for it"`
	JWTBearer               *JWTBearer              `json:"jwtBearer,omitempty" doc:"For the auth jwt-bearer: what the vendor takes a signed JWT for, and what a client gets"`
	Resources               []Resource              `json:"resources,omitempty" doc:"What the emulator stores"`
	Pages                   map[string]PageParams   `json:"pages,omitempty" keys:"operation" doc:"By operation, the parameters of its pages, where their names do not tell what they hold"`
	OptionalSlashes         []OptionalSlash         `json:"optionalSlashes,omitempty" doc:"Operations that the vendor answers with and without a slash at the end of the path, whichever of the two its specification has"`
}

// Route sends the calls of one address to a specification. It has a prefix or a path, but for a protobuf
// specification, which knows its own paths and has neither.
type Route struct {
	Spec           string   `json:"spec" rule:"slug" doc:"The id of a specification in spec.lock"`
	Hosts          []string `json:"hosts" list:"nonempty unique" rule:"host" doc:"The vendor's hosts that the specification describes. Forward mode answers for them"`
	Prefix         string   `json:"prefix,omitempty" rule:"path" doc:"Every path below it"`
	Path           string   `json:"path,omitempty" rule:"path" doc:"This path only"`
	BasePath       string   `json:"basePath,omitempty" rule:"path" doc:"What the vendor's address has before the paths of the specification, such as /v2, when its servers do not say it"`
	EndpointPrefix string   `json:"endpointPrefix,omitempty" rule:"path" doc:"What the proxy's address has before the path, when two hosts share one"`
}

// ErrorEnvelope is the body of the vendor's errors.
type ErrorEnvelope struct {
	Schema   string            `json:"schema" rule:"text" doc:"A schema of the specification, as #/components/schemas/<name>"`
	Template any               `json:"template" doc:"The body of every error, such as { errors: [\"{{.Message}}\"] }. {{.Message}}, {{.Code}}, {{.DocsURL}} and {{.Status}} are filled in, in every text of it; it is no Go template. A text that is {{.Status}} or {{.Code}} alone becomes a number where the schema wants one"`
	Codes    map[string]string `json:"codes,omitempty" keys:"status" rule:"errorcode" doc:"By status, what the vendor writes for {{.Code}} when a handler or a fault names no code, such as { 403: access_denied }. A status that is not here has its usual name without spaces, such as NotFound"`
}

// SpecEnvelope is the error envelope of one specification, or the word that there is none.
type SpecEnvelope struct {
	Schema   string            `json:"schema,omitempty" rule:"text" doc:"As for errorEnvelope. A GraphQL specification has none: there the body has to be as the template has it"`
	Template any               `json:"template,omitempty" doc:"As for errorEnvelope"`
	Codes    map[string]string `json:"codes,omitempty" keys:"status" rule:"errorcode" doc:"As for errorEnvelope"`
	None     bool              `json:"none,omitempty" doc:"The vendor gives its errors no form, so nothing judges their bodies beside the operation's own schema"`
}

// FormatOf gives the format of a specification, or nothing when it is not known yet.
type FormatOf func(spec string) string

// hasErrorForm tells whether all specifications of a format have one form for their errors.
func hasErrorForm(format string) bool { return format == FormatProtobuf || format == FormatSmithy }

// Fits tells what a specification's own envelope has wrong for the format of the specification.
func (e SpecEnvelope) Fits(format string) error {
	switch {
	case hasErrorForm(format) && (e.None || e.Schema != "" || e.Template != nil || e.Codes != nil):
		return fmt.Errorf("a %s specification takes none, because %s gives every error the same form", format, map[string]string{FormatProtobuf: "gRPC", FormatSmithy: "the protocol of a service of AWS"}[format])
	case e.None || e.Template == nil:
	case format == FormatGraphQL && e.Schema != "":
		return errors.New("a GraphQL specification has no such schema: give the template alone")
	case format == FormatOpenAPI && e.Schema == "":
		return errors.New("schema is missing, and only a GraphQL specification needs none")
	}
	return nil
}

// Envelope gives the form of a specification's errors. ok is false for one that has none.
func (c *Config) Envelope(spec string) (envelope ErrorEnvelope, ok bool) {
	if own, named := c.ErrorEnvelopes[spec]; named {
		return ErrorEnvelope{Schema: own.Schema, Template: own.Template, Codes: own.Codes}, !own.None
	}
	return c.ErrorEnvelope, c.ErrorEnvelope.Schema != ""
}

// ErrorBody writes an error of the vendor: in the form of a specification's errors, or with a message alone
// when there is none. code is empty when nobody named one.
func (c *Config) ErrorBody(spec string, status int, code, message, docsURL string) ([]byte, error) {
	if spec == TokenSpec {
		return JSON(map[string]string{"error": TokenErrorCode(status), "error_description": message})
	}
	if e, ok := c.Envelope(spec); ok {
		return e.Body(status, code, message, docsURL)
	}
	return JSON(map[string]string{"message": message})
}

// RateLimit says how the vendor tells a client that it calls too often.
type RateLimit struct {
	Headers struct {
		Limit     string `json:"limit" rule:"header" doc:"The name of the header with how many calls a client has for each window"`
		Remaining string `json:"remaining" rule:"header" doc:"The header with how many of them are left"`
		Reset     string `json:"reset" rule:"header" doc:"The header with when the window ends, in seconds since 1970"`
		Used      string `json:"used,omitempty" rule:"header" doc:"The header with how many calls were made, when the vendor has one"`
		Resource  string `json:"resource,omitempty" rule:"header" doc:"The header with the name of the budget, when the vendor has several. The kit says core"`
	} `json:"headers" doc:"The names of the headers with the budget of a client. The kit writes them"`
	Status    int                 `json:"status" min:"400" max:"599" doc:"The status of an answer to a client that has used up its budget"`
	Secondary *SecondaryRateLimit `json:"secondary,omitempty" doc:"A second limit without a budget, for a vendor that has one. The fault secondary-rate-limit needs it"`
}

// SecondaryRateLimit is a limit that has no budget in the headers.
type SecondaryRateLimit struct {
	Status                 int    `json:"status" min:"400" max:"599" doc:"The status of such an answer, which comes with Retry-After"`
	DocumentationURLSuffix string `json:"documentationUrlSuffix" rule:"text" doc:"The part behind # in the documentation address of such an error, by which a client can tell it from the other limit"`
}

// BasicAuth says what a client puts into the header of HTTP's Basic. Without it that is a user and a password.
type BasicAuth struct {
	KeyAs    string `json:"keyAs,omitempty" enum:"user" doc:"The key is the user"`
	User     string `json:"user,omitempty" enum:"key" doc:"With password: signed, the user is the key that a client signs its requests with"`
	Password string `json:"password,omitempty" rule:"text" doc:"With keyAs, what the vendor wants beside the key, such as X; empty when it wants nothing. With user: key it is signed: a signature, which the harness does not check"`
}

// IsSigned tells whether the password is a signature of the request.
func (b BasicAuth) IsSigned() bool { return b.User == "key" }

// DescribedAnswer is the body of a good answer that the specification leaves out, or has wrong.
type DescribedAnswer struct {
	Op     string `json:"op" rule:"operation" doc:"The operation that answers so"`
	Status int    `json:"status" min:"200" max:"299" doc:"The status of the answer. The specification has it"`
	Name   string `json:"name" rule:"text" doc:"The name of the schema, which none of the specification has: letters, digits, . - and _. A resource can have it as #/components/schemas/<name>"`
	Schema any    `json:"schema" doc:"What the body is, as a schema of OpenAPI. It can refer to those of the specification that the subset has"`
	Docs   string `json:"docs" rule:"url" doc:"Where the vendor documents the answer"`
	// Instead is no switch, so that nobody replaces what a specification says without a word.
	Instead string `json:"instead,omitempty" rule:"text" doc:"Only where the specification has a body for it: what is wrong there, such as: has one rule, and the vendor sends a list of them. The schema then stands in its place"`
}

var schemaName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func (c *Config) checkAnswers(p *problems) {
	answers, names := map[string]bool{}, map[string]bool{}
	for i, a := range c.Answers {
		at := indexed("answers", i)
		if !schemaName.MatchString(a.Name) {
			p.add(at+".name", "must be letters, digits, . - and _")
		}
		if schema, ok := a.Schema.(map[string]any); !ok || len(schema) == 0 {
			p.add(at+".schema", "must be an object, and not empty")
		}
		answer := fmt.Sprintf("%s with the status %d", a.Op, a.Status)
		if answers[answer] {
			p.add(at, "%s is there twice", answer)
		}
		if names[a.Name] {
			p.add(at+".name", "%s is there twice", a.Name)
		}
		answers[answer], names[a.Name] = true, true
	}
}

// Correction puts a schema in the place of one that a specification has wrong. An answer that is wrong as a whole is a
// DescribedAnswer.
type Correction struct {
	Spec    string `json:"spec" rule:"slug" doc:"The id of the specification in spec.lock"`
	At      string `json:"at" rule:"text" doc:"Where the wrong schema is, as a JSON pointer below the schemas of the specification, such as #/components/schemas/<name>/properties/<field>, and with /items at its end for the items of a list. It goes for all that uses the schema"`
	Schema  any    `json:"schema" doc:"What is right, as a schema of OpenAPI. It can refer to those of the specification that the subset has"`
	Instead string `json:"instead" rule:"text" doc:"What is wrong, such as: is a text, and the vendor sends a number"`
	Docs    string `json:"docs" rule:"url" doc:"Where the vendor documents it"`
}

const schemasPointer = "#/components/schemas/"

func (c *Config) checkCorrections(p *problems) {
	seen := map[string]bool{}
	for i, one := range c.Corrections {
		at := indexed("corrections", i)
		if rest, ok := strings.CutPrefix(one.At, schemasPointer); !ok || rest == "" || strings.HasSuffix(rest, "/") {
			p.add(at+".at", "must be the pointer of a schema, below %s", schemasPointer)
		}
		if schema, ok := one.Schema.(map[string]any); !ok || len(schema) == 0 {
			p.add(at+".schema", "must be an object, and not empty")
		}
		if place := one.Spec + " " + one.At; seen[place] {
			p.add(at, "%s is there twice", one.At)
		} else {
			seen[place] = true
		}
	}
}

// UndeclaredParam is a query parameter that is accepted although the specification lacks it.
type UndeclaredParam struct {
	Op   string `json:"op" rule:"operation" doc:"The operation that takes it"`
	Name string `json:"name" rule:"text" doc:"The name of the parameter"`
	Docs string `json:"docs" rule:"url" doc:"Where the vendor documents it"`
}

// OptionalSlash is an operation whose path may have a slash at its end or not.
type OptionalSlash struct {
	Op   string `json:"op" rule:"operation" doc:"The operation, of an OpenAPI specification"`
	Docs string `json:"docs" rule:"url" doc:"Where the vendor documents it, or where its client library calls it so"`
}

// Resource is a collection of the emulator's store. It is in a file and not in the emulator's code, so
// that a scenario can be checked by whoever has the contract files.
type Resource struct {
	Name   string   `json:"name" rule:"label" doc:"How scenarios, cases and handlers call it, such as team"`
	Schema string   `json:"schema,omitempty" rule:"text" doc:"The schema of its objects, as #/components/schemas/<name>, or a GraphQL type, or the full name of a protobuf message, or the id of a shape of a Smithy model, such as com.amazonaws.acm#CertificateDetail. A resource that is only the parent of others, and that no operation of the scope answers with, needs none"`
	Key    []string `json:"key" list:"nonempty unique" doc:"The fields that name an object; they are joined with /"`
	Parent string   `json:"parent,omitempty" rule:"label" doc:"The resource that its objects belong to. An object's key is then its parent's, a / and its own. The name of a protobuf message can begin with its parent's already, such as depots/north/crates/c-1, and is the key then"`
	Own    []string `json:"own,omitempty" list:"nonempty unique" doc:"Fields that the schema does not have. Only handlers read them, and no answer may hold them"`
}

// PageParams names the query parameters of an operation's pages, and says what each of them holds: a number can
// be an offset or an id, and nothing in a specification tells which. The usual names are known, such as page,
// offset and cursor. As soon as one of the first four is given here, only those given count.
type PageParams struct {
	Page    string `json:"page,omitempty" rule:"text" doc:"Holds the number of the page"`
	Offset  string `json:"offset,omitempty" rule:"text" doc:"Holds how many items come before the page"`
	Cursor  string `json:"cursor,omitempty" rule:"text" doc:"Holds a text that the page before gave, and that means nothing to a client"`
	LastID  string `json:"lastId,omitempty" rule:"text" doc:"Holds the id of the last item that the client has. With numbers the next items are those with a larger id: a vendor that lists the newest first is not served by this, and its handler cuts the list itself"`
	IDField string `json:"idField,omitempty" rule:"text" doc:"The field of an item that has the id for lastId (default: id)"`
	Size    string `json:"size,omitempty" rule:"text" doc:"Holds how many items a page has"`
	First   *int   `json:"first,omitempty" min:"0" max:"1" doc:"The number of the first page, where the specification does not show it: 0 or 1 (default: 1)"`
	Next    string `json:"next,omitempty" rule:"pointer" doc:"Where an answer has what leads to the next page, as a JSON pointer such as /meta/page/after: the value for the parameter, or an address with it. The conformance suite follows it when it has no client library"`
}

func (p PageParams) check(add func(at, format string, args ...any)) {
	if p.IDField != "" && p.LastID == "" {
		add("idField", "belongs to lastId")
	}
	seen := map[string]string{}
	for _, one := range [][2]string{{"page", p.Page}, {"offset", p.Offset}, {"cursor", p.Cursor}, {"lastId", p.LastID}, {"size", p.Size}} {
		if one[1] == "" {
			continue
		}
		if other := seen[one[1]]; other != "" {
			add(one[0], "%s is the parameter of %s", one[1], other)
		}
		seen[one[1]] = one[0]
	}
}

// ParseConfig reads a harness.yaml where no specification is protobuf.
func ParseConfig(name string, data []byte) (*Config, error) { return parse[Config](name, data) }

// ParseConfigOf reads a harness.yaml by the formats of its specifications. What depends on one that is not known stays
// for Config.Check.
func ParseConfigOf(name string, data []byte, format FormatOf) (*Config, error) {
	type unchecked Config // has no check of its own
	v, err := parse[unchecked](name, data)
	if err != nil {
		return nil, err
	}
	c := (*Config)(v)
	return c, c.Check(name, format)
}

// Check judges a configuration by the formats of its specifications.
func (c *Config) Check(name string, format FormatOf) error {
	if p := c.checkFor(format); len(p) > 0 {
		return &InvalidError{File: name, Problems: p}
	}
	return nil
}

const schemaPointer = "#/components/schemas/"

func (c *Config) check() []Problem {
	return c.checkFor(func(string) string { return FormatOpenAPI }) // GraphQL has the same rules here
}

func (c *Config) checkFor(format FormatOf) []Problem {
	var p problems
	switch b := c.BasicAuth; {
	case b == BasicAuth{}:
	case (b.KeyAs == "") == (b.User == ""):
		p.add("basicAuth", "must have keyAs or user, and not both")
	case b.IsSigned() && b.Password != "signed":
		p.add("basicAuth.password", "must be signed, because user is key")
	}
	c.OAuth2.check(&p)
	c.JWTBearer.check(&p)
	c.checkAnswers(&p)
	c.checkCorrections(&p)
	for i, r := range c.Routes {
		at := indexed("routes", i)
		switch f := format(r.Spec); {
		case f == FormatProtobuf && r.Prefix+r.Path+r.BasePath != "":
			p.add(at, "%s is a protobuf specification, which knows its own paths: it takes no prefix, path or basePath", r.Spec)
		case f == FormatProtobuf || f == "" && r.Prefix+r.Path == "":
		case (r.Prefix == "") == (r.Path == ""):
			p.add(at, "must have a prefix or a path, and not both")
		}
		if r.BasePath == "/" {
			p.add(at+".basePath", "must be left out when nothing stands before the paths of the specification")
		}
		for _, own := range []string{"/_emu", "/_harness"} {
			if path := r.EndpointPrefix + r.BasePath + r.Path + r.Prefix; path == own || strings.HasPrefix(path, own+"/") {
				p.add(at, "%s is the harness's own", own)
			}
		}
		for j, other := range c.Routes[:i] {
			if r.Spec != other.Spec && r.knowsPaths(format) && other.knowsPaths(format) {
				continue // Folder.check compares their paths
			}
			if r.EndpointPrefix+r.BasePath+" "+r.Path+" "+r.Prefix == other.EndpointPrefix+other.BasePath+" "+other.Path+" "+other.Prefix {
				p.add(at, "has the address of %s: give each an endpointPrefix of its own", indexed("routes", j))
			}
		}
	}
	resources := map[string]bool{}
	for i, r := range c.Resources {
		at := indexed("resources", i)
		if resources[r.Name] {
			p.add(at+".name", "%s is there twice", r.Name)
		}
		if r.Parent != "" && !resources[r.Parent] { // so there is no circle either
			p.add(at+".parent", "%s is not a resource before this one", r.Parent)
		}
		resources[r.Name] = true
	}
	for _, op := range slices.Sorted(maps.Keys(c.Pages)) {
		c.Pages[op].check(func(at, format string, args ...any) { p.add("pages."+op+"."+at, format, args...) })
	}
	c.checkEnvelopes(&p, format)
	return p
}

// knowsPaths tells whether the specification of a route can say which paths are its own.
func (r Route) knowsPaths(format FormatOf) bool {
	f := format(r.Spec)
	return f == FormatProtobuf || f == "" && r.Prefix+r.Path == ""
}

// checkEnvelopes wants the form of the errors of every specification, or the word that it has none: a
// check that is left out without a word would look like one that passed.
func (c *Config) checkEnvelopes(p *problems, format FormatOf) {
	routed, hasDefault := map[string]bool{}, c.ErrorEnvelope.Schema != "" || c.ErrorEnvelope.Template != nil
	for _, r := range c.Routes {
		if _, named := c.ErrorEnvelopes[r.Spec]; !named && !hasDefault && !routed[r.Spec] && !hasErrorForm(format(r.Spec)) && format(r.Spec) != "" {
			p.add("errorEnvelopes", "%s has no error envelope: name its schema and template, or say none: true", r.Spec)
		}
		routed[r.Spec] = true
	}
	if hasDefault {
		c.ErrorEnvelope.check(p, "errorEnvelope")
	}
	for _, id := range slices.Sorted(maps.Keys(c.ErrorEnvelopes)) {
		e, at := c.ErrorEnvelopes[id], "errorEnvelopes."+id
		switch {
		case !routed[id]:
			p.add(at, "is no specification of routes")
		case e.None && (e.Schema != "" || e.Template != nil || e.Codes != nil):
			p.add(at, "must have none, or schema and template, and not both")
		case !e.None && e.Schema == "" && e.Template != nil:
			e.checkTemplate(p, at) // right for GraphQL, which the lock tells
		case !e.None:
			ErrorEnvelope{Schema: e.Schema, Template: e.Template, Codes: e.Codes}.check(p, at)
		}
	}
}

func (e ErrorEnvelope) check(p *problems, at string) {
	name, ok := strings.CutPrefix(e.Schema, schemaPointer)
	if !ok || name == "" || strings.ContainsAny(name, "/~") {
		p.add(at+".schema", "must be %s<name>", schemaPointer)
	}
	SpecEnvelope{Template: e.Template, Codes: e.Codes}.checkTemplate(p, at)
}

func (e SpecEnvelope) checkTemplate(p *problems, at string) {
	fields, isObject := e.Template.(map[string]any)
	list, isList := e.Template.([]any)
	if !isObject && !isList || len(fields)+len(list) == 0 {
		p.add(at+".template", "must be an object or a list, and not empty")
	}
	if e.Codes != nil && !HasCode(e.Template) {
		p.add(at+".codes", "goes nowhere: the template has no {{.Code}}")
	}
	plain := strings.NewReplacer("{{.Message}}", "", "{{.Code}}", "", "{{.DocsURL}}", "", "{{.Status}}", "")
	eachText(e.Template, at+".template", func(at, text string) string {
		if strings.Contains(plain.Replace(text), "{{") {
			p.add(at, "may hold {{.Message}}, {{.Code}}, {{.DocsURL}} and {{.Status}}, and nothing else in {{ }}")
		}
		return text
	})
}

// eachText gives a JSON value with each of its texts replaced.
func eachText(v any, at string, replace func(at, text string) string) any {
	switch v := v.(type) {
	case string:
		return replace(at, v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = eachText(item, indexed(at, i), replace)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			out[key] = eachText(v[key], at+"."+key, replace)
		}
		return out
	}
	return v
}

// HasCode tells whether the template of an error has a place for the vendor's code.
func HasCode(template any) (has bool) {
	eachText(template, "", func(_, text string) string {
		has = has || strings.Contains(text, "{{.Code}}")
		return text
	})
	return has
}

// Body writes an error of the vendor. Without a code it has the one of its status.
func (e ErrorEnvelope) Body(status int, code, message, docsURL string) ([]byte, error) {
	code = cmp.Or(code, e.Codes[strconv.Itoa(status)], strings.ReplaceAll(http.StatusText(status), " ", ""), strconv.Itoa(status))
	values := strings.NewReplacer("{{.Message}}", message, "{{.Code}}", code, "{{.DocsURL}}", docsURL, "{{.Status}}", strconv.Itoa(status))
	return JSON(eachText(e.Template, "", func(_, text string) string { return values.Replace(text) }))
}

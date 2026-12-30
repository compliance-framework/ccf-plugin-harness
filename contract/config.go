package contract

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Config is emulator/harness.yaml: what the vendor documents and its specifications leave out.
type Config struct {
	APIVersion              string                  `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1"`
	Kind                    string                  `json:"kind" enum:"HarnessConfig"`
	Routes                  []Route                 `json:"routes" doc:"The host map: which specification answers for which address. Empty while the scope has no operation"`
	ErrorEnvelope           ErrorEnvelope           `json:"errorEnvelope,omitzero" doc:"The form of the errors, for each specification that errorEnvelopes does not name"`
	ErrorEnvelopes          map[string]SpecEnvelope `json:"errorEnvelopes,omitempty" keys:"slug" doc:"By specification, for a vendor whose products have errors of different forms"`
	RateLimit               *RateLimit              `json:"rateLimit,omitempty" doc:"Needed when the scope lists the fault rate-limit"`
	RequiredResponseHeaders []string                `json:"requiredResponseHeaders" list:"unique" rule:"header" doc:"Headers that every answer of the vendor has"`
	UndeclaredParams        []UndeclaredParam       `json:"undeclaredParams" doc:"Query parameters that the vendor documents outside its specification"`
}

// Route sends the calls of one address to a specification. It has a prefix or a path.
type Route struct {
	Spec           string   `json:"spec" rule:"slug"`
	Hosts          []string `json:"hosts" list:"nonempty unique" rule:"host"`
	Prefix         string   `json:"prefix,omitempty" rule:"path" doc:"Every path below it"`
	Path           string   `json:"path,omitempty" rule:"path" doc:"This path only"`
	EndpointPrefix string   `json:"endpointPrefix,omitempty" rule:"path" doc:"What the proxy's address has before the path, when two hosts share one"`
}

// ErrorEnvelope is the body of the vendor's errors.
type ErrorEnvelope struct {
	Schema   string            `json:"schema" rule:"text" doc:"A schema of the specification, as #/components/schemas/<name>"`
	Template map[string]string `json:"template" doc:"The fields of every error. {{.Message}}, {{.DocsURL}} and {{.Status}} are filled in; it is no Go template"`
}

// SpecEnvelope is the error envelope of one specification, or the word that there is none.
type SpecEnvelope struct {
	Schema   string            `json:"schema,omitempty" rule:"text"`
	Template map[string]string `json:"template,omitempty"`
	None     bool              `json:"none,omitempty" doc:"The vendor gives its errors no form, so nothing judges their bodies beside the operation's own schema"`
}

// Envelope gives the form of a specification's errors. ok is false for one that has none.
func (c *Config) Envelope(spec string) (envelope ErrorEnvelope, ok bool) {
	if own, named := c.ErrorEnvelopes[spec]; named {
		return ErrorEnvelope{Schema: own.Schema, Template: own.Template}, !own.None
	}
	return c.ErrorEnvelope, c.ErrorEnvelope.Schema != ""
}

// ErrorBody writes an error of the vendor: in the form of a specification's errors, or with a message alone
// when there is none.
func (c *Config) ErrorBody(spec string, status int, message, docsURL string) ([]byte, error) {
	if e, ok := c.Envelope(spec); ok {
		return e.Body(status, message, docsURL)
	}
	return JSON(map[string]string{"message": message})
}

// RateLimit says how the vendor tells a client that it calls too often.
type RateLimit struct {
	Headers struct {
		Limit     string `json:"limit" rule:"header"`
		Remaining string `json:"remaining" rule:"header"`
		Reset     string `json:"reset" rule:"header"`
		Used      string `json:"used,omitempty" rule:"header"`
		Resource  string `json:"resource,omitempty" rule:"header"`
	} `json:"headers"`
	Status    int                 `json:"status" min:"400" max:"599"`
	Secondary *SecondaryRateLimit `json:"secondary,omitempty"`
}

// SecondaryRateLimit is a limit that has no budget in the headers.
type SecondaryRateLimit struct {
	Status                 int    `json:"status" min:"400" max:"599"`
	DocumentationURLSuffix string `json:"documentationUrlSuffix" rule:"text"`
}

// UndeclaredParam is a query parameter that is accepted although the specification lacks it.
type UndeclaredParam struct {
	Op   string `json:"op" rule:"operation"`
	Name string `json:"name" rule:"text"`
	Docs string `json:"docs" rule:"url" doc:"Where the vendor documents it"`
}

// ParseConfig reads a harness.yaml.
func ParseConfig(name string, data []byte) (*Config, error) { return parse[Config](name, data) }

const schemaPointer = "#/components/schemas/"

func (c *Config) check() []Problem {
	var p problems
	for i, r := range c.Routes {
		at := indexed("routes", i)
		if (r.Prefix == "") == (r.Path == "") {
			p.add(at, "must have a prefix or a path, and not both")
		}
		for _, own := range []string{"/_emu", "/_harness"} {
			if path := r.EndpointPrefix + r.Path + r.Prefix; path == own || strings.HasPrefix(path, own+"/") {
				p.add(at, "%s is the harness's own", own)
			}
		}
		for j, other := range c.Routes[:i] {
			if r.EndpointPrefix+" "+r.Path+" "+r.Prefix == other.EndpointPrefix+" "+other.Path+" "+other.Prefix {
				p.add(at, "has the address of %s: give each an endpointPrefix of its own", indexed("routes", j))
			}
		}
	}
	c.checkEnvelopes(&p)
	return p
}

// checkEnvelopes wants the form of the errors of every specification, or the word that it has none: a
// check that is left out without a word would look like one that passed.
func (c *Config) checkEnvelopes(p *problems) {
	routed, hasDefault := map[string]bool{}, c.ErrorEnvelope.Schema != "" || c.ErrorEnvelope.Template != nil
	for _, r := range c.Routes {
		if _, named := c.ErrorEnvelopes[r.Spec]; !named && !hasDefault && !routed[r.Spec] {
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
		case e.None && (e.Schema != "" || e.Template != nil):
			p.add(at, "must have none, or schema and template, and not both")
		case !e.None:
			ErrorEnvelope{Schema: e.Schema, Template: e.Template}.check(p, at)
		}
	}
}

func (e ErrorEnvelope) check(p *problems, at string) {
	name, ok := strings.CutPrefix(e.Schema, schemaPointer)
	if !ok || name == "" || strings.ContainsAny(name, "/~") {
		p.add(at+".schema", "must be %s<name>", schemaPointer)
	}
	if len(e.Template) == 0 {
		p.add(at+".template", "must not be empty")
	}
	plain := strings.NewReplacer("{{.Message}}", "", "{{.DocsURL}}", "", "{{.Status}}", "")
	for _, key := range slices.Sorted(maps.Keys(e.Template)) {
		if strings.Contains(plain.Replace(e.Template[key]), "{{") {
			p.add(at+".template."+key, "may hold {{.Message}}, {{.DocsURL}} and {{.Status}}, and nothing else in {{ }}")
		}
	}
}

// Body writes an error of the vendor.
func (e ErrorEnvelope) Body(status int, message, docsURL string) ([]byte, error) {
	values := strings.NewReplacer("{{.Message}}", message, "{{.DocsURL}}", docsURL, "{{.Status}}", strconv.Itoa(status))
	body := map[string]string{}
	for key, text := range e.Template {
		body[key] = values.Replace(text)
	}
	return JSON(body)
}

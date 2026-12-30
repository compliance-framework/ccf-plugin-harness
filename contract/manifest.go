package contract

import (
	"maps"
	"slices"
	"strings"
)

// Manifest is a plugin's scope.yaml: its build plan. The repo that holds the plans owns the format and
// checks all of its rules. The harness reads a plan that has passed them, so it checks the form, and of
// the rules only the references that it follows itself.
type Manifest struct {
	APIVersion    string            `json:"apiVersion" enum:"plugins.ccf.dev/v1alpha1"`
	Kind          string            `json:"kind" enum:"PluginScope"`
	Metadata      ManifestMetadata  `json:"metadata"`
	Vendor        Vendor            `json:"vendor"`
	Repos         ManifestRepos     `json:"repos"`
	Config        []ConfigKey       `json:"config,omitempty"`
	Emulator      *ManifestEmulator `json:"emulator,omitempty"` // absent in a plan of policies only
	Subjects      []Subject         `json:"subjects" list:"nonempty"`
	Checks        []Check           `json:"checks" list:"nonempty"`
	Skipped       []Skipped         `json:"skipped"`
	FidelityRisks []FidelityRisk    `json:"fidelityRisks"`
}

// Work says what the build does with an item. The zero value is build.
type Work struct {
	Work string `json:"work,omitempty" enum:"build|change|none"`
	Note string `json:"workNote,omitempty" rule:"line"`
}

// ManifestMetadata names the plan.
type ManifestMetadata struct {
	Name     string `json:"name" rule:"plugin"`
	Category string `json:"category" rule:"slug"`
	Mode     string `json:"mode" enum:"new|retrofit|extend"`
	Basis    []struct {
		Repo   string `json:"repo" rule:"repo"`
		Commit string `json:"commit" rule:"commit"`
	} `json:"basis,omitempty" list:"nonempty"`
}

// Vendor is what the plugin reads from.
type Vendor struct {
	Product string `json:"product" rule:"line"`
	Docs    []struct {
		Title string `json:"title" rule:"line"`
		URL   string `json:"url" rule:"url"`
	} `json:"docs" list:"nonempty"`
	Specs []ManifestSpec `json:"specs"`
	Auth  []ManifestAuth `json:"auth"`
	SDK   struct {
		Language string   `json:"language" enum:"go"`
		Modules  []string `json:"modules" list:"unique" rule:"module"`
	} `json:"sdk"`
	Guidance []string `json:"guidance" list:"unique" enum:"vendor-guide|public-benchmark|general-framework"`
}

// ManifestSpec is a specification that the plan pins.
type ManifestSpec struct {
	ID       string `json:"id" rule:"slug"`
	Format   string `json:"format" enum:"openapi|smithy|graphql|discovery|doc-contract|protobuf"`
	URL      string `json:"url" rule:"source"`
	Version  string `json:"version" rule:"line"`
	SHA256   string `json:"sha256" rule:"sha256"`
	Licence  string `json:"licence" rule:"line"`
	Vendored bool   `json:"vendored"`
}

// ManifestAuth is a kind of credential the plugin takes.
type ManifestAuth struct {
	Kind       string   `json:"kind" enum:"bearer|pat|github-app|oauth2-client-credentials|sigv4|api-key|basic|jwt-bearer"`
	ConfigKeys []string `json:"configKeys" list:"unique" rule:"configkey"`
	Exchange   string   `json:"exchange,omitempty" rule:"operation"`
	Limits     string   `json:"limits,omitempty" rule:"line"`
}

// ManifestRepos are the repos of the plugin and its policies.
type ManifestRepos struct {
	Plugin struct {
		Name   string `json:"name" rule:"plugin"`
		Create bool   `json:"create"`
	} `json:"plugin"`
	Policies []struct {
		Name        string            `json:"name" rule:"policies"`
		Subject     string            `json:"subject" rule:"label"`
		BehaviorKey string            `json:"behaviorKey,omitempty" rule:"slug"`
		Create      bool              `json:"create"`
		Config      map[string]string `json:"config,omitempty" keys:"configkey"`
	} `json:"policies" list:"nonempty"`
}

// ConfigKey is a key of the plugin's configuration. It is as the plugin has it, and many that are there already have a
// hyphen in it. A parameter of a policy has none: Rego reads it as data.<key>.
type ConfigKey struct {
	Work
	Key         string `json:"key" rule:"configkey"`
	Type        string `json:"type" enum:"string|bool|int|duration|list"`
	Role        string `json:"role" enum:"endpoint|auth|scope|option"`
	Required    bool   `json:"required"`
	Secret      bool   `json:"secret,omitempty"`
	Default     string `json:"default,omitempty"`
	Env         string `json:"env,omitempty" rule:"env"`
	Description string `json:"description" rule:"line"`
}

// ManifestEmulator is the emulator the plan asks for.
type ManifestEmulator struct {
	Path       string              `json:"path" enum:"emulator"`
	Operations []ManifestOperation `json:"operations" list:"nonempty"`
	Faults     []string            `json:"faults" list:"unique" enum:"rate-limit|server-error"`
}

// ManifestOperation is an operation of the vendor's API.
type ManifestOperation struct {
	Work
	ScopeOperation
	ErrorDocs string `json:"errorDocs,omitempty" rule:"url"` // for the statuses that the specification leaves out
}

// Subject is a kind of thing the plugin reports on.
type Subject struct {
	Work
	Type     string `json:"type" rule:"label"`
	Template struct {
		Name        string `json:"name" rule:"slug"`
		Title       string `json:"title" rule:"template"`
		Description string `json:"description" rule:"template"`
		Purpose     string `json:"purpose" rule:"template"`
		Labels      []struct {
			Key         string `json:"key" rule:"label"`
			Description string `json:"description" rule:"line"`
		} `json:"labels" list:"nonempty"`
	} `json:"template"`
	IdentityLabels []string          `json:"identityLabels" list:"nonempty unique" rule:"label"`
	ConstantLabels map[string]string `json:"constantLabels,omitempty" keys:"label" rule:"line"`
	Input          struct {
		Schema  string `json:"schema"`
		Goldens string `json:"goldens"`
	} `json:"input"`
	Fields []InputField `json:"fields" list:"nonempty"`
}

// InputField is one field of the input that a subject's policies read.
type InputField struct {
	Work
	Path        string   `json:"path" rule:"input"`
	Type        string   `json:"type" enum:"string|boolean|integer|number|timestamp|object|array"`
	From        []string `json:"from,omitempty" list:"nonempty unique" rule:"operation"`
	CollectedAt string   `json:"collectedAt,omitempty" rule:"commit"`
	PassThrough bool     `json:"passThrough,omitempty"`
	AbsentWhen  string   `json:"absentWhen,omitempty" rule:"line"`
}

// Check is one policy.
type Check struct {
	Work
	ID            string           `json:"id" rule:"label"`
	Package       string           `json:"package,omitempty" rule:"package"`
	Repo          string           `json:"repo" rule:"policies"`
	Subject       string           `json:"subject" rule:"label"`
	Title         string           `json:"title" rule:"line"`
	Practice      string           `json:"practice" rule:"slug"`
	PracticeItems []string         `json:"practiceItems,omitempty" list:"nonempty unique" rule:"slug"`
	Why           string           `json:"why" rule:"line"`
	Inputs        []string         `json:"inputs" list:"nonempty unique" rule:"input"`
	Violations    []CheckViolation `json:"violations" list:"nonempty"`
	WhenAbsent    string           `json:"whenAbsent,omitempty" enum:"finding|state"`
	Skip          *struct {
		When      string `json:"when" rule:"line"`
		Permanent string `json:"permanent" rule:"line"`
	} `json:"skip,omitempty"`
	CWE        []string `json:"cwe" list:"nonempty unique" rule:"cwe"`
	Risk       Risk     `json:"risk"`
	Parameters []struct {
		Key         string `json:"key" rule:"label"`
		Type        string `json:"type" enum:"string|boolean|integer|number|list|map"`
		Default     any    `json:"default"`
		Description string `json:"description" rule:"line"`
	} `json:"parameters"`
	Scenarios struct {
		Pass string `json:"pass" rule:"line"`
		Fail string `json:"fail" rule:"line"`
	} `json:"scenarios"`
}

// PolicyPackage is the Rego package of the check's policy.
func (c Check) PolicyPackage() string {
	if c.Package != "" {
		return c.Package
	}
	return "compliance_framework." + c.ID
}

// Names tells whether one of the violations that a policy reported is one that the plan has for the check. When none is, the
// policy found something else, and a scenario that expects fail has shown nothing of this check.
func (c Check) Names(reported []string) bool {
	return slices.ContainsFunc(c.Violations, func(v CheckViolation) bool { return slices.Contains(reported, v.ID) })
}

// ViolationIDs are the ids of the violations that the plan has for the check, in its order.
func (c Check) ViolationIDs() []string {
	ids := make([]string, len(c.Violations))
	for i, v := range c.Violations {
		ids[i] = v.ID
	}
	return ids
}

// CheckViolation is one thing a check reports.
type CheckViolation struct {
	ID   string   `json:"id" rule:"label"`
	When string   `json:"when" rule:"line"`
	Kind string   `json:"kind,omitempty" enum:"finding|state"`
	CWE  []string `json:"cwe,omitempty" list:"nonempty unique" rule:"cwe"`
	Risk *Risk    `json:"risk,omitempty"`
}

// Risk is how likely and how bad a finding is.
type Risk struct {
	Likelihood string `json:"likelihood" enum:"negligible|low|moderate|high|critical"`
	Impact     string `json:"impact" enum:"negligible|low|moderate|high|critical"`
}

// Skipped is what the plan leaves out.
type Skipped struct {
	What          string   `json:"what" rule:"line"`
	Reason        string   `json:"reason" enum:"no-docs|not-exposed|not-decidable|not-applicable|already-covered|out-of-scope"`
	PracticeItems []string `json:"practiceItems,omitempty" list:"nonempty unique" rule:"slug"`
	Note          string   `json:"note" rule:"line"`
}

// FidelityRisk is behaviour that the vendor's documentation leaves open.
type FidelityRisk struct {
	What string `json:"what" rule:"line"`
	Note string `json:"note" rule:"line"`
}

// ParseManifest reads a plugin's scope.yaml.
func ParseManifest(name string, data []byte) (*Manifest, error) { return parse[Manifest](name, data) }

func (m *Manifest) check() []Problem {
	var p problems
	p = append(p, m.checkConfigKeys()...)
	specs, operations := map[string]bool{}, map[string]Use{}
	for i, s := range m.Vendor.Specs {
		if specs[s.ID] {
			p.add(indexed("vendor.specs", i)+".id", "%s is there twice", s.ID)
		}
		specs[s.ID] = true
		if err := CheckSource(s.URL); err != nil {
			p.add(indexed("vendor.specs", i)+".url", "%v", err)
		}
	}
	if m.Emulator != nil {
		for i, op := range m.Emulator.Operations {
			at := indexed("emulator.operations", i)
			if _, twice := operations[op.ID]; twice {
				p.add(at+".id", "%s is there twice", op.ID)
			}
			operations[op.ID] = op.Use
			op.checkStop(&p, at)
			if !specs[op.Spec] {
				p.add(at+".spec", "%s is not in vendor.specs", op.Spec)
			}
		}
		for i, a := range m.Vendor.Auth {
			if a.Exchange != "" && operations[a.Exchange] != UseAuth {
				p.add(indexed("vendor.auth", i)+".exchange", "%s is not an operation with use: auth", a.Exchange)
			}
		}
	}
	for i, s := range m.Subjects {
		for j, f := range s.Fields {
			for _, id := range f.From {
				if operations[id] != UseRead {
					p.add(indexed(indexed("subjects", i)+".fields", j)+".from", "%s is not an operation with use: read", id)
				}
			}
		}
	}
	checks := map[string]bool{}
	for i, c := range m.Checks {
		if checks[c.ID] {
			p.add(indexed("checks", i)+".id", "%s is there twice", c.ID)
		}
		checks[c.ID] = true
		if !slices.ContainsFunc(m.Subjects, func(s Subject) bool { return s.Type == c.Subject }) {
			p.add(indexed("checks", i)+".subject", "%s is not in subjects", c.Subject)
		}
	}
	return p
}

// checkConfigKeys refuses two keys that nobody can tell apart, and a reference that has a hyphen where the key has a _, or
// the other way round.
func (m *Manifest) checkConfigKeys() []Problem {
	var p problems
	known := map[string]string{} // the first key of each spelling
	for i, c := range m.Config {
		if other, there := known[plainKey(c.Key)]; there {
			p.add(indexed("config", i)+".key", "%s", tooAlike(c.Key, other))
			continue
		}
		known[plainKey(c.Key)] = c.Key
	}
	refer := func(at, key string) {
		if other := known[plainKey(key)]; other != "" && other != key {
			p.add(at, "%s is not in config, which has %s", key, other)
		}
	}
	for i, a := range m.Vendor.Auth {
		for _, key := range a.ConfigKeys {
			refer(indexed("vendor.auth", i)+".configKeys", key)
		}
	}
	for i, repo := range m.Repos.Policies {
		for _, key := range slices.Sorted(maps.Keys(repo.Config)) {
			refer(indexed("repos.policies", i)+".config", key)
		}
	}
	return p
}

// plainKey is what two keys have in common that differ only in - and _.
func plainKey(key string) string { return strings.ReplaceAll(key, "-", "_") }

func tooAlike(key, other string) string {
	if key == other {
		return key + " is there twice"
	}
	return other + " and " + key + " differ only in - and _, which is too alike"
}

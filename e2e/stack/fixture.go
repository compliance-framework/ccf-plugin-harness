package stack

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// fixture is what the API needs before it makes a risk: a plan that is tied to the evidence of the plugin through one control
// and a filter. All of it is made up here, for each database anew, and belongs to no framework.
type fixture struct {
	catalog, profile, plan string // the ids of the documents
	control                string
	documents              map[string][]byte // by name, in the form that `oscal import` reads
}

const fixtureTitle = "harness fixture"

func newFixture(now time.Time) (*fixture, error) {
	f := &fixture{catalog: newUUID(), profile: newUUID(), plan: newUUID(), control: "fixture-" + newSecret(4)}
	resource := newUUID()
	type object = map[string]any
	type list = []any
	metadata := object{"title": fixtureTitle, "last-modified": now.UTC().Format(time.RFC3339), "version": "1", "oscal-version": "1.1.3"}
	low := object{"base": "low"}
	f.documents = map[string][]byte{}
	for name, document := range map[string]object{
		"catalog": {"uuid": f.catalog, "metadata": metadata, "controls": list{object{"id": f.control, "title": fixtureTitle}}},
		"profile": {"uuid": f.profile, "metadata": metadata,
			"imports": list{object{"href": "#" + resource, "include-controls": list{object{"with-ids": list{f.control}}}}},
			// The API finds the catalog of an import by a resource with this media type.
			"back-matter": object{"resources": list{object{"uuid": resource, "title": fixtureTitle, "rlinks": list{object{"href": "#" + f.catalog, "media-type": "application/ccf+oscal+json"}}}}},
		},
		"system-security-plan": {"uuid": f.plan, "metadata": metadata, "import-profile": object{"href": "#" + f.profile},
			"system-characteristics": object{
				"system-ids": list{object{"id": newUUID()}}, "system-name": fixtureTitle, "description": fixtureTitle, "status": object{"state": "operational"},
				"system-information": object{"information-types": list{object{"uuid": newUUID(), "title": fixtureTitle, "description": fixtureTitle,
					"confidentiality-impact": low, "integrity-impact": low, "availability-impact": low}}},
				"security-sensitivity-level": "low",
				"security-impact-level":      object{"security-objective-confidentiality": "low", "security-objective-integrity": "low", "security-objective-availability": "low"},
				"authorization-boundary":     object{"description": fixtureTitle},
			},
			"system-implementation": object{
				"users":      list{object{"uuid": newUUID(), "title": fixtureTitle}},
				"components": list{object{"uuid": newUUID(), "type": "this-system", "title": fixtureTitle, "description": fixtureTitle, "status": object{"state": "operational"}}},
			},
			"control-implementation": object{"description": fixtureTitle, "implemented-requirements": list{object{"uuid": newUUID(), "control-id": f.control}}},
		},
	} {
		data, err := json.Marshal(object{name: document})
		if err != nil {
			return nil, err
		}
		f.documents[name] = data
	}
	return f, nil
}

// filter is the body of POST /api/filters: all evidence of a plugin belongs to the control.
func (f *fixture) filter(plugin string) map[string]any {
	return map[string]any{
		"name":     fixtureTitle,
		"filter":   map[string]any{"scope": map[string]any{"condition": map[string]any{"label": "_plugin", "operator": "=", "value": plugin}}},
		"controls": []string{f.control},
	}
}

// newSecret gives random bytes in hex.
func newSecret(size int) string {
	b := make([]byte, size)
	_, _ = rand.Read(b) // it never fails
	return hex.EncodeToString(b)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

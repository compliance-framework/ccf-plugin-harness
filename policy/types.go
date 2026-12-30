package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// otherTypes says why nobody knows whose evidence this is: the plugin tells its subjects apart by other labels than the plan, or
// the file in its place, says. Evidence of a repository has the label of its organization too, so without the type repository there
// it would count for the organization. It is empty when nothing speaks against the types.
//
// A plan is believed until evidence shows that it lacks a type. What a person wrote has to be all that the plugin registers, and
// has to name every label of the evidence, because a plugin can report on more than it registers.
func (c *Capture) otherTypes(want Want) string {
	if want.Types == nil {
		return ""
	}
	if want.ByHand && len(c.Types) > 0 {
		for _, names := range c.Types {
			if !hasType(want.Types, names) {
				return fmt.Sprintf("the plugin registers a subject type with the identity labels %s, and subjects of the file for --checks has none with these", strings.Join(names, ", "))
			}
		}
		for _, names := range want.Types {
			if !hasType(c.Types, names) {
				return fmt.Sprintf("subjects of the file for --checks has a type with the identity labels %s, and the plugin registers none with these", strings.Join(names, ", "))
			}
		}
	}
	var unknown []string
	for _, e := range c.Evidence {
		if !want.IsFor(e) {
			continue
		}
		for _, names := range c.Types {
			further := slices.ContainsFunc(names, func(name string) bool { _, given := want.Subject[name]; return !given })
			if further && !hasType(want.Types, names) && contract.HasLabels(e.label, names) {
				return fmt.Sprintf("the plugin registers a subject type with the identity labels %s, which the plan or the file for --checks does not have, and there is evidence with all of them, so nobody knows whether it is for this subject. Project the file anew, or correct the plan", strings.Join(names, ", "))
			}
		}
		for name, value := range e.Labels {
			_, given := want.Subject[name]
			if want.ByHand && !given && value != "" && !strings.HasPrefix(name, "_") && !slices.Contains(want.Labels, name) && !slices.Contains(unknown, name) {
				unknown = append(unknown, name)
			}
		}
	}
	if len(unknown) == 0 {
		return ""
	}
	slices.Sort(unknown)
	for i, name := range unknown {
		unknown[i] = said.Value(name) // a plugin can take them from what it read, such as the tags of a resource
	}
	return fmt.Sprintf("the evidence has labels that the file for --checks does not explain: %s. One that is the same for every subject, such as provider, belongs in labels of the subject type. One that tells subjects apart belongs in the identityLabels of the type, or of one that is missing in subjects. --log-level debug names them", strings.Join(unknown, ", "))
}

// hasType tells whether one of the types has these identity labels, in any order.
func hasType(types [][]string, names []string) bool {
	in := func(list []string) func(string) bool {
		return func(name string) bool { return !slices.Contains(list, name) }
	}
	return slices.ContainsFunc(types, func(t []string) bool { return !slices.ContainsFunc(t, in(names)) && !slices.ContainsFunc(names, in(t)) })
}

package contract

import "slices"

// IdentityLabels gives the identity labels of every subject type of the plan.
func (m *Manifest) IdentityLabels() [][]string {
	out := make([][]string, len(m.Subjects))
	for i, s := range m.Subjects {
		out[i] = s.IdentityLabels
	}
	return out
}

// WiderLabels gives, of the identity labels of all subject types, those that have all of one type's and more. Evidence with a value
// for each of them is of the other type: that of a repository has the label of its organization too.
func WiderLabels(identity []string, types [][]string) (out [][]string) {
	for _, other := range types {
		if len(other) > len(identity) && !slices.ContainsFunc(identity, func(name string) bool { return !slices.Contains(other, name) }) {
			out = append(out, other)
		}
	}
	return out
}

// HasLabels tells whether labels have a value for each of some names.
func HasLabels(value func(name string) string, names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool { return value(name) == "" })
}

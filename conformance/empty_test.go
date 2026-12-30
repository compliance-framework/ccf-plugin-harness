package conformance

import (
	"slices"
	"testing"
)

// A field that the client's type has and the answer does not is told, also when the type gives an empty object or an empty
// time for it.
func TestAFieldThatOnlyTheTypeHas(t *testing.T) {
	var lacks, empty []string
	if reason := same("", parsed(t, `{"mail": "", "owner": {"name": "", "since": "0001-01-01T00:00:00Z"}, "id": 1}`), parsed(t, `{"id": 1}`), &lacks, &empty); reason != "" || len(lacks) != 0 || !slices.Equal(empty, []string{"/mail", "/owner"}) {
		t.Errorf("got %q, without %q, and empty %q", reason, lacks, empty)
	}
}

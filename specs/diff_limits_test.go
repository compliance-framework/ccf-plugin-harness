package specs

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Every operation starts anew, and together they have an end as well.
func TestDiffOfManyOperationsHasAnEnd(t *testing.T) {
	rings := func(n, operations int, kind string) string {
		text := "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths:\n"
		for i := range operations {
			text += fmt.Sprintf("  /a%d: { get: { operationId: a%d, responses: { 200: { description: ok, content: { application/json: { schema: { $ref: '#/components/schemas/T0' } } } } } } }\n", i, i)
		}
		text += "components:\n  schemas:\n"
		for i := range n {
			text += fmt.Sprintf("    T%d: { type: object, properties: { n: { $ref: '#/components/schemas/T%d' }, x: { type: %s } } }\n", i, (i+1)%n, kind)
		}
		return text
	}
	try := func(from, to string) (*budget, error) {
		a, err := readVersion([]byte(from))
		if err != nil {
			t.Fatal(err)
		}
		b, err := readVersion([]byte(to))
		if err != nil {
			t.Fatal(err)
		}
		spent := &budget{}
		_, err = a.compareAll(b, keys(a.list(), nil), spent)
		return spent, err
	}
	if spent, err := try(rings(300, 20, "string"), rings(301, 20, "integer")); !errors.Is(err, errTooMuch) || spent.total > maxTotal+maxSteps || spent.listed > maxListed {
		t.Errorf("two rings: %v, with %+v", err, spent)
	}
	if spent, err := try(rings(20, 20, "string"), rings(21, 20, "integer")); err != nil || spent.listed == 0 || spent.total == 0 {
		t.Errorf("two small rings: %v, with %+v", err, spent)
	}
	// To tell two long rings apart that differ in one place takes a round for each step between them.
	one := rings(300, 1, "string")
	a, err := readVersion([]byte(one))
	if err != nil {
		t.Fatal(err)
	}
	b, err := readVersion([]byte(strings.Replace(one, "type: string", "type: integer", 1)))
	if err != nil {
		t.Fatal(err)
	}
	for left, want := range map[int]error{maxSteps: nil, 2000: errTooFar} {
		spent := &budget{steps: maxSteps - left}
		if _, err := a.compare(b, scoped("a0")[0], spent); !errors.Is(err, want) || spent.steps > maxSteps+100 {
			t.Errorf("with %d steps left: %v after %d, want %v", left, err, spent.steps, want)
		}
	}
	// The place of each field has the name of its type.
	long := func(kind string) string {
		text := "type Query { a: T" + strings.Repeat("a", 50_000) + " }\ntype T" + strings.Repeat("a", 50_000) + " {\n"
		for i := range 2000 {
			text += fmt.Sprintf("  f%d: %s\n", i, kind)
		}
		return text + "}\n"
	}
	if spent, err := try(long("Int"), long("ID")); !errors.Is(err, errTooMuch) || spent.listed > maxListed {
		t.Errorf("a long name: %v, with %+v", err, spent)
	}
}

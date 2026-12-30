package conformance_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Why a case failed can repeat what was sent and what came back. Below debug it does not, and the cases and the gate say
// the same at every level.
func TestTheLogLevelsOfASuite(t *testing.T) {
	t.Parallel()
	answers := func(op string, change func(body kit.Object, value string)) func(*conformance.Suite[client], string) {
		return func(s *conformance.Suite[client], value string) {
			s.Register = with(op, onBody(func(_ *kit.Request, resp *kit.Response) {
				if body, ok := resp.Body.(kit.Object); ok {
					change(body, value)
				}
			}))
		}
	}
	binds := func(call func(value string) binding) func(*conformance.Suite[client], string) {
		return func(s *conformance.Suite[client], value string) {
			s.Bindings = maps.Clone(s.Bindings)
			s.Bindings["orgs/get"] = call(value)
		}
	}
	for name, tc := range map[string]struct {
		plant func(s *conformance.Suite[client], value string)
		id    string // a case that fails
		below string // what its reason says when the value is not shown
	}{
		"an error": {binds(func(value string) binding {
			return func(context.Context, client, conformance.Input) (conformance.Output, error) {
				return conformance.Output{}, errors.New("no " + value)
			}
		}), "orgs/get/valid/pat", ": [value] (*errors.errorString)"},
		"a panic": {binds(func(value string) binding {
			return func(context.Context, client, conformance.Input) (conformance.Output, error) { panic(value) }
		}), "orgs/get/valid/pat", "the binding panics: [value]"},
		"a list that does not end": {func(s *conformance.Suite[client], _ string) {
			right := s.Bindings["teams/list"]
			s.Bindings["teams/list"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				out, err := right(ctx, c, in)
				out.Next = "1"
				return out, err
			}
		}, "teams/list/paginated", "the driver stopped after 16 pages, and the last one still leads on"},
		"NewClient": {func(s *conformance.Suite[client], value string) {
			s.NewClient = func(conformance.Endpoint) (client, error) { return client{}, errors.New("no " + value) }
		}, "orgs/get/valid/pat", "NewClient with pat: [value] (*errors.errorString)"},
		"the key of a map": {binds(func(value string) binding {
			return func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
				_, err := conformance.HTTP(ctx, c, in)
				return conformance.Out(map[string]string{value: "x"}, ""), err
			}
		}), "orgs/get/valid/pat", "the client reads something else than the answer has: /*"},
		"a name that nothing declares": {answers("orgs/get", func(body kit.Object, value string) { body[value] = 1 }), "orgs/get/valid/pat", "res.field-undeclared at /*: "},
		"a value that is not stored":   {answers("orgs/get", func(body kit.Object, value string) { body["name"] = value }), "orgs/get/valid/pat", "what is stored is not what is read back: /name"},
		"an emulator that fails": {func(s *conformance.Suite[client], value string) {
			s.Register = with("orgs/get", func(kit.Handler) kit.Handler {
				return func(*kit.Request) (*kit.Response, error) { return nil, errors.New("no " + value) }
			})
		}, "orgs/get/valid/pat", "emulator-failed: error at conformance/level_test.go:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first := ""
			for _, level := range []report.Level{report.Info, report.Warn, report.Debug} {
				value, dir := "Zq"+rand.Text()[:12]+"w", filepath.Join(t.TempDir(), "out")
				s := ofRefemu()
				s.Register = handlers.Register
				tc.plant(&s, value)
				result, reasons, err := conformance.ExecuteAt(t.Context(), s, dir, level)
				if err != nil {
					t.Fatal(err)
				}
				said := fmt.Sprint(reasons)
				for _, text := range textsOf(t, dir) {
					said += text
				}
				if at := strings.Index(said, value); level != report.Debug && at >= 0 {
					t.Errorf("%s: %s", level, said[max(0, at-200):min(len(said), at+100)])
				}
				all, reason := fmt.Sprintln(len(reasons), result.Summary, result.Coverage, result.Unused), ""
				for _, c := range result.Cases {
					all += fmt.Sprintln(c.ID, c.Result, c.Verdicts)
					if c.ID == tc.id && c.Result != "pass" {
						reason = c.Reason
					}
				}
				if first == "" {
					first = all
				}
				if all != first {
					t.Errorf("%s:\n%s\nat info:\n%s", level, all, first)
				}
				if level != report.Debug && !strings.Contains(reason, tc.below) || reason == "" {
					t.Errorf("%s: got %q, want %q", level, reason, tc.below)
				}
				if level == report.Debug && strings.Contains(tc.below, "[value]") && !strings.Contains(reason, value) {
					t.Errorf("debug does not show it: %s", reason)
				}
			}
		})
	}
}

// A binding can give a map whose keys are data, and pass.
func TestTheKeysOfAMapThatPasses(t *testing.T) {
	t.Parallel()
	for _, level := range []report.Level{report.Info, report.Warn} {
		value, dir, s := "Zq"+rand.Text()[:12]+"w", filepath.Join(t.TempDir(), "out"), ofRefemu()
		s.Bindings = maps.Clone(s.Bindings)
		s.Bindings["orgs/get"] = func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
			_, err := conformance.HTTP(ctx, c, in)
			return conformance.Out(map[string]*struct{ ID int }{value: nil, value + "2": nil}, ""), err
		}
		result, reasons, err := conformance.ExecuteAt(t.Context(), s, dir, level)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range result.Cases {
			if c.ID == "orgs/get/valid/pat" && c.Result != "pass" {
				t.Errorf("it fails: %s", c.Reason)
			}
		}
		if got := result.Undeclared["orgs/get"]; !slices.Equal(got, []string{"/*"}) {
			t.Errorf("%s: the client's own names are %q", level, got)
		}
		for name, text := range textsOf(t, dir) {
			if strings.Contains(text+fmt.Sprint(reasons, result), value) {
				t.Errorf("%s: %s or the result has it: %+v", level, name, result.Cases)
			}
		}
	}
}

func textsOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[file.Name()] = string(data)
	}
	return out
}

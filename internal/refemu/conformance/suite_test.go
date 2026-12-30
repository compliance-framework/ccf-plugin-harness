package conformance

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// TestConformance has to pass. REFEMU_FAULT plants a fault, REFEMU_PANIC a handler that panics, REFEMU_ESCAPE a client that misses the
// endpoint, and REFEMU_CONTRACT other contract files, to see what fails then.
func TestConformance(t *testing.T) {
	s := Suite()
	if fault := os.Getenv("REFEMU_FAULT"); fault != "" {
		var err error
		if s.Register, err = handlers.With(fault); err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("REFEMU_PANIC") != "" {
		s.Register = func(k *kit.Server) {
			for id, h := range handlers.All() {
				if id == "teams/list" {
					h = func(*kit.Request) (*kit.Response, error) { panic("planted") }
				}
				k.Handle(id, h)
			}
		}
	}
	if folder := os.Getenv("REFEMU_CONTRACT"); folder != "" {
		s.Contract = os.DirFS(folder)
	}
	if os.Getenv("REFEMU_ESCAPE") != "" {
		right := s.Bindings["orgs/get"]
		s.Bindings["orgs/get"] = func(ctx context.Context, c Client, in conformance.Input) (conformance.Output, error) {
			if resp, err := http.Get("http://vendor.invalid/"); err == nil { // by the environment, so into the trap
				_ = resp.Body.Close()
			}
			return right(ctx, c, in)
		}
	}
	if os.Getenv("OTHER_TOKEN") != "" {
		t.Fatal("a credential of the environment reaches the suite")
	}
	conformance.Run(t, s)
}

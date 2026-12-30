package conformance

import (
	"os"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
)

func TestMain(m *testing.M) { offline.Main(m) }

// TestConformance has to pass. REFGRPC_FAULT plants a fault, to see what fails then.
func TestConformance(t *testing.T) {
	s := Suite()
	if fault := os.Getenv("REFGRPC_FAULT"); fault != "" {
		var err error
		if s.Register, err = handlers.With(fault); err != nil {
			t.Fatal(err)
		}
	}
	conformance.Run(t, s)
}

func TestConformanceOverREST(t *testing.T) { conformance.Run(t, OverREST()) }

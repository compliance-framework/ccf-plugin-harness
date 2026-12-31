package conformance

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refaws/handlers"
)

func TestMain(m *testing.M) { offline.Main(m) }

func TestConformance(t *testing.T) {
	call := conformance.HTTP[struct{}]
	conformance.Run(t, conformance.Suite[struct{}]{Contract: refaws.Contract, Register: handlers.Register, NewClient: func(conformance.Endpoint) (struct{}, error) { return struct{}{}, nil },
		Bindings: map[string]conformance.Call[struct{}]{"ListLockers": call, "DescribeLocker": call, "ListTagsForLocker": call}})
}

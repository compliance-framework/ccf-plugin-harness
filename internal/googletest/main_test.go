package googletest

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
)

func TestMain(m *testing.M) { offline.Main(m) }

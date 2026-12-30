// Command refgrpc is the reference emulator for gRPC, with a switch for planted faults.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func main() {
	fault := flag.String("fault", handlers.None, "a fault to plant in the answers; an unknown name lists them")
	kit.Main(refgrpc.Contract, func(s *kit.Server) {
		register, err := handlers.With(*fault)
		if err != nil {
			fmt.Fprintln(os.Stderr, "refgrpc: --fault:", err)
			os.Exit(2)
		}
		register(s)
	})
}

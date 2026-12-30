// Command refemu is the reference emulator, with a switch for planted faults.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func main() {
	fault := flag.String("fault", handlers.None, "a fault to plant in the answers; an unknown name lists them")
	kit.Main(refemu.Contract, func(s *kit.Server) {
		register, err := handlers.With(*fault)
		if err != nil {
			fmt.Fprintln(os.Stderr, "refemu: --fault:", err)
			os.Exit(2)
		}
		register(s)
	})
}

// Command schemas writes contract/schemas. Run it with go generate ./contract.
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func main() {
	const dir = "schemas"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	schemas := contract.Schemas()
	old, err := filepath.Glob(filepath.Join(dir, "*.schema.json"))
	if err != nil {
		log.Fatal(err)
	}
	for _, file := range old {
		if _, still := schemas[filepath.Base(file)]; !still {
			if err := os.Remove(file); err != nil {
				log.Fatal(err)
			}
		}
	}
	for name, data := range schemas {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

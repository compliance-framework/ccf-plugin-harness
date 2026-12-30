// Command cmd writes docs/formats. Run it with go generate ./internal/docs.
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/compliance-framework/ccf-plugin-harness/internal/docs"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: cmd DIR")
	}
	pages, err := docs.Formats()
	if err != nil {
		log.Fatal(err)
	}
	dir := os.Args[1]
	if err := os.RemoveAll(dir); err != nil { // a format can go
		log.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	for name, data := range pages {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

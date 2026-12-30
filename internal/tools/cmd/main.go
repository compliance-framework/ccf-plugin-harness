// Command cmd downloads the tools of the harness image for one architecture, when the image is built.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/compliance-framework/ccf-plugin-harness/internal/tools"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: cmd TOOLS.YAML ARCHITECTURE DIR")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, "tools:", err)
		os.Exit(1)
	}
}

func run(file, arch, dir string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	pinned, err := tools.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, t := range pinned {
		if err := tools.Fetch(context.Background(), http.DefaultClient, t, arch, dir); err != nil {
			return err
		}
		fmt.Println(t.Name, t.Version, arch)
	}
	return os.WriteFile(filepath.Join(dir, "licences", "README"), tools.Licences(pinned), 0o644) //nolint:gosec // the image is public
}

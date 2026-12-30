package tools

import (
	"bytes"
	"fmt"
)

// Licences is the text of /licences/README in the image: whose licence each file there is, and which is missing.
func Licences(list []Tool) []byte {
	var b bytes.Buffer
	b.WriteString(`The licences of what is in this image.

harness        of /harness and /harness-policy: AGPL-3.0
modules/PATH/  of the Go modules in these two programs, by the path of the module
go/LICENSE     of the Go standard library in them
`)
	for _, t := range list {
		if t.Licence != nil {
			fmt.Fprintf(&b, "%-14s of /tools/%s %s, from %s: %s\n", t.Name, t.Name, t.Version, t.Module, t.Licence.SPDX)
		}
	}
	b.WriteString("\nMissing:\n\n")
	for _, t := range list {
		if t.Licence == nil {
			fmt.Fprintf(&b, "/tools/%s %s, from %s: neither its repo nor its release has a licence file\n", t.Name, t.Version, t.Module)
		}
	}
	b.WriteString("The Go modules inside the programs of /tools: their licences are with the source of each program\n")
	return b.Bytes()
}

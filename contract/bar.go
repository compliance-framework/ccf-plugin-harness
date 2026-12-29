package contract

import (
	_ "embed"
	"sync"
)

//go:embed bar.yaml
var barFile []byte

// ParseBar reads a bar.yaml.
func ParseBar(name string, data []byte) (*Bar, error) { return parse[Bar](name, data) }

// TheBar is the bar this build judges by. No flag and no file of a repo replaces it, so a build cannot
// lower the bar for itself.
var TheBar = sync.OnceValue(func() *Bar {
	bar, err := ParseBar("bar.yaml", barFile)
	if err != nil {
		panic(err) // a test loads the file
	}
	return bar
})

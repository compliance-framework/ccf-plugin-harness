package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

//go:generate go test . -count=1 -run ^TestTheCommandsPage$ -write

var writeDocs = flag.Bool("write", false, "write docs/commands.md and do not compare it")

var flagHelp = regexp.MustCompile(`(?m)^  -(\S+)(?: (\S+))?\n    \t(.*)$`)

// docs/commands.md lists every command with its flags, as the program itself has them, and the page about it.
func TestTheCommandsPage(t *testing.T) {
	var b strings.Builder
	b.WriteString("# Every command and its flags\n\n<!-- Written by go generate ./cmd/harness from the program. Do not edit. -->\n\n`harness help` and `harness COMMAND -h` print the same.\n")
	for _, c := range commands() {
		var said strings.Builder
		if err := run(append(strings.Fields(c.name), "-h"), env{ctx: t.Context(), stdout: &said, stderr: &said}); err != nil {
			t.Errorf("harness %s -h: %v", c.name, err)
		}
		fmt.Fprintf(&b, "\n## harness %s\n\n%s.", c.name, inMarkdown(strings.ToUpper(c.help[:1])+c.help[1:]))
		if page := pageAbout(t, c.name); page != "" {
			fmt.Fprintf(&b, " See [%s](%s).", page, page)
		}
		fmt.Fprintf(&b, "\n\n```\n%s\n```\n", strings.TrimSpace("harness "+c.name+" "+c.args))
		if flags := flagHelp.FindAllStringSubmatch(said.String(), -1); len(flags) > 0 {
			b.WriteString("\n| Flag | Meaning |\n|---|---|\n")
			for _, f := range flags {
				fmt.Fprintf(&b, "| `--%s` | %s |\n", f[1], inMarkdown(f[3]))
			}
		}
	}
	const file = "../../docs/commands.md"
	if *writeDocs {
		if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != b.String() {
		t.Error("docs/commands.md is not current: run go generate ./cmd/harness")
	}
}

func inMarkdown(s string) string {
	return strings.NewReplacer("|", `\|`, "<", "&lt;", "*", `\*`).Replace(s)
}

// pageAbout finds the page that shows a command in a block of its own, or else in a paragraph that begins with it, for a
// command that nobody types. Two or more: the one that is named like it.
func pageAbout(t *testing.T, command string) string {
	t.Helper()
	if command == "version" { // the README has it
		return ""
	}
	pages, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	var found, mention []string
	for _, page := range pages {
		text, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if name := filepath.Base(page); name == "commands.md" {
			continue
		} else if regexp.MustCompile(`(?m)^harness ` + command + `\b`).Match(text) {
			found = append(found, name)
		} else if regexp.MustCompile("(?m)^`harness " + command + "`").Match(text) {
			mention = append(mention, name)
		}
	}
	if len(found) == 0 {
		found = mention
	}
	if len(found) == 0 {
		t.Errorf("no page in docs/ shows harness %s", command)
		return ""
	}
	for _, word := range strings.Fields(command) {
		if i := slices.IndexFunc(found, func(name string) bool { return strings.Contains(name, word) }); i >= 0 {
			return found[i]
		}
	}
	return found[0]
}

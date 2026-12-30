package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func runScenarioCheck(e env, args []string) error {
	flags := flag.NewFlagSet("scenario check", flag.ContinueOnError)
	folder := flags.String("contract", "", "an emulator's folder, with its baseline")
	names, err := e.parseFiles(flags, args, "contract")
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return usagef("scenario check: name the scenarios to check")
	}
	if err := kit.CheckContract(os.DirFS(*folder)); err != nil {
		return err // no scenario is wrong for it
	}
	wrong := 0
	for _, name := range names {
		data, err := files.Read(os.DirFS(filepath.Dir(name)), filepath.Base(name))
		if err != nil {
			return err
		}
		notes, err := kit.NotesOnScenario(os.DirFS(*folder), name, data)
		for _, note := range notes {
			fmt.Fprintln(e.stderr, "harness: note:", note)
		}
		if err != nil {
			fmt.Fprintln(e.stderr, "harness:", err)
			wrong++
		}
	}
	fmt.Fprintf(e.stderr, "harness: %d of %d scenarios apply on the baseline\n", len(names)-wrong, len(names))
	if wrong > 0 {
		return &exitError{code: exitGate}
	}
	return nil
}

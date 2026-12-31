package specs

import (
	"bytes"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// phrases are from the start and the end of each licence, so that a notice, a page about it or a part of it
// is not kept in its place.
var phrases = map[string][]string{
	"MIT": {"permission is hereby granted, free of charge, to any person obtaining a copy", "the above copyright notice and this permission notice shall be included",
		"in no event shall the authors or copyright holders be liable"},
	"ISC": {"permission to use, copy, modify, and", "provided that the above copyright notice and this permission notice appear in all copies",
		"in connection with the use or performance of this software"},
	"Apache-2.0":   {"apache license version 2.0, january 2004", "terms and conditions for use, reproduction, and distribution", "9. accepting warranty or additional liability"},
	"BSD-2-Clause": bsd,
	"BSD-3-Clause": append([]string{endorsement}, bsd...),
	"CC0-1.0":      {"cc0 1.0 universal", "statement of purpose", "creative commons is not a party to this document"},
	"Unlicense": {"this is free and unencumbered software released into the public domain", "anyone is free to copy, modify, publish, use, compile, sell, or distribute",
		"in no event shall the authors be liable"},
	contract.LicenceAGPL: {"gnu affero general public license version 3, 19 november 2007", "13. remote network interaction; use with the gnu general public license", "end of terms and conditions"},
	contract.LicenceCCBY: {"attribution 4.0 international", "by exercising the licensed rights", "no term or condition of this public license will be waived"},
}

const endorsement = "be used to endorse or promote products derived from this software"

var bsd = []string{"redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met",
	"redistributions of source code must retain the above copyright notice", "redistributions in binary form must reproduce the above copyright notice",
	"even if advised of the possibility of such damage"}

// strangers are conditions that do not belong to a licence: with one, the text is another licence.
func strangers(id string) []string {
	out := []string{"commons clause", "all advertising materials mentioning features"}
	if id == "BSD-2-Clause" {
		out = append(out, endorsement)
	}
	return out
}

var marks = strings.NewReplacer("*", " ", "#", " ", ">", " ", "_", " ", "`", " ", "\"", "", "“", "", "”", "")

// isTextOf tells whether a text is the whole of a licence, and nothing that changes it.
func isTextOf(id string, text []byte) bool {
	plain := strings.Join(strings.Fields(strings.ToLower(marks.Replace(string(text)))), " ")
	has := func(phrase string) bool { return strings.Contains(plain, phrase) }
	isPage := bytes.HasPrefix(bytes.TrimSpace(text), []byte("<"))
	return len(phrases[id]) > 0 && !isPage && !slices.ContainsFunc(strangers(id), has) && !slices.ContainsFunc(phrases[id], func(p string) bool { return !has(p) })
}

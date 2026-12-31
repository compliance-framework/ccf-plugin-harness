package specs

import (
	"bytes"
	"slices"
	"strings"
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
	"0BSD": {"permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted", "in connection with the use or performance of this software"},
	"MIT-0": {"permission is hereby granted, free of charge, to any person obtaining a copy", "and to permit persons to whom the software is furnished to do so",
		"in no event shall the authors or copyright holders be liable"},
	"Zlib": {"permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely",
		"altered source versions must be plainly marked as such", "this notice may not be removed or altered from any source distribution"},
	"BSL-1.0": {"boost software license - version 1.0", "must be included in all copies of the software, in whole or in part", "be liable for any damages or other liability"},
	"PostgreSQL": {"for any purpose, without fee, and without a written agreement is hereby granted",
		"the above copyright notice and this paragraph and the following two paragraphs appear in all copies", "to provide maintenance, support, updates, enhancements, or modifications"},
	"PDDL-1.0":          {"public domain dedication", "part i: introduction", "6.4 this document takes effect in the relevant jurisdiction"},
	"ODC-By-1.0":        {"odc attribution license", "4.2 notices", "10.4 choice of law"},
	"OGL-UK-3.0":        {"open government licence", "you must (where you do any of the above)", "this is version 3.0 of the open government licence"},
	"CC-BY-3.0":         {"attribution 3.0 unported", "by exercising any rights to the work provided here", "8. miscellaneous"},
	"CC-BY-SA-3.0":      {"attribution-sharealike 3.0 unported", "by exercising any rights to the work provided here", "8. miscellaneous"},
	"CC-BY-SA-4.0":      {"attribution-sharealike 4.0 international", "by exercising the licensed rights", "no term or condition of this public license will be waived"},
	"EPL-2.0":           {"eclipse public license - v 2.0", "3. requirements", "exhibit a"},
	"MPL-2.0":           {"mozilla public license version 2.0", "3. responsibilities", "exhibit a - source code form license notice"},
	"GPL-3.0-only":      gpl,
	"GPL-3.0-or-later":  gpl,
	"LGPL-3.0-only":     lgpl,
	"LGPL-3.0-or-later": lgpl,
	"AGPL-3.0-or-later": agpl,
	"AGPL-3.0-only":     agpl,
	"CC-BY-4.0":         {"attribution 4.0 international", "by exercising the licensed rights", "no term or condition of this public license will be waived"},
}

const endorsement = "be used to endorse or promote products derived from this software"

var bsd = []string{"redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met",
	"redistributions of source code must retain the above copyright notice", "redistributions in binary form must reproduce the above copyright notice",
	"even if advised of the possibility of such damage"}

// Whether later versions go too is said beside the licence, and its text is the same.
var (
	gpl  = []string{"gnu general public license version 3, 29 june 2007", "13. use with the gnu affero general public license", "end of terms and conditions"}
	agpl = []string{"gnu affero general public license version 3, 19 november 2007", "13. remote network interaction; use with the gnu general public license", "end of terms and conditions"}
	// The LGPL is made of the GPL and what it allows beside it, so a copy goes with both.
	lgpl = append([]string{lesser, "6. revised versions of the gnu lesser general public license"}, gpl...)
)

const lesser = "gnu lesser general public license version 3, 29 june 2007"

// strangers are conditions that do not belong to a licence: with one, the text is another licence.
func strangers(id string) []string {
	out := []string{"commons clause", "all advertising materials mentioning features"}
	switch id {
	case "BSD-2-Clause":
		out = append(out, endorsement)
	case "MIT-0":
		out = append(out, "the above copyright notice and this permission notice shall be included")
	case "0BSD":
		out = append(out, "provided that the above copyright notice")
	case "GPL-3.0-only", "GPL-3.0-or-later":
		out = append(out, lesser)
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

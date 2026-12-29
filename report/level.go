package report

import "fmt"

// Level says how much a run writes. It changes no verdict and no gate.
type Level int

// The levels. At Info, which is the zero value, and at Warn no value of a request or an answer is written anywhere:
// nobody has to tell what is a secret then. At Warn a command leaves out what is neither a failure nor a note.
const (
	Info Level = iota
	Warn
	Debug
)

var levelNames = map[Level]string{Info: "info", Warn: "warn", Debug: "debug"}

func (l Level) String() string { return levelNames[l] }

// LevelVar names the variable with the level for tests that write reports: a conformance suite and kittest.
const LevelVar = "HARNESS_LOG_LEVEL"

// ParseLevel reads a level. An empty text is Info.
func ParseLevel(text string) (Level, error) {
	for level, name := range levelNames {
		if text == name {
			return level, nil
		}
	}
	if text == "" {
		return Info, nil
	}
	return Info, fmt.Errorf("%q is no log level; there are debug, info and warn", text)
}

// ForDebug is what a run says before it writes values. dir is where the reports stay; empty: nowhere.
func ForDebug(dir string) string {
	where := "what this run prints holds"
	if dir != "" {
		where = "what this run prints, and its reports in " + dir + ", hold"
	}
	return "the log level is debug: " + where + " bodies, query values, paths and headers as they were sent, and that is not for sharing"
}

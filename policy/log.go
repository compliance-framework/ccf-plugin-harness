package policy

import (
	"bytes"
	"regexp"
	"sync"
)

// skipLine is what the agent's library logs at the level debug for a policy with a skip_reason. Nothing is sent for it, so
// when a bundle has no other policy, this line is all that tells of it.
var skipLine = regexp.MustCompile(`Skipping evidence for policy.*[ :]policy_package="?([A-Za-z0-9_.]+)`)

// failLine is what the library logs when a policy could not be evaluated, or what it was evaluated with not kept. A plugin can
// go on after it, and then nothing else tells of the evidence that is missing.
var failLine = regexp.MustCompile(`Failed to evaluate against policy bundle|Failed to record what the policy evaluation used`)

// debugLine is one that the plugin has written at the level debug. The agent passes the lines of a plugin on: those of its usual
// logger with their own level and a timestamp, and all others at debug as they are, so those count by a level of their own.
var debugLine = regexp.MustCompile(`\[DEBUG\] .*( timestamp="?[0-9]{4}-|\[DEBUG\] )`)

// addressLine is what every plugin writes at debug when it starts, whatever its own logger does.
var addressLine = regexp.MustCompile(`: plugin address: `)

// errorLine is the last word of an agent whose plugin gave an error. The call of the plugin gives one with a code also when the
// plugin has gone, and then the text is that of the connection.
var errorLine = regexp.MustCompile(`^(?:Error: )?rpc error: code = ([A-Za-z]+) desc = (.*)`)

// goneText is how gRPC begins to tell of a connection that broke. A plugin can pass on an error of its vendor with the code
// Unavailable, so the code alone says nothing.
var goneText = regexp.MustCompile(`^(error reading from server|error writing|connection error|closing transport|transport is closing|the connection is draining|last connection error)`)

// diedLine is about a plugin that crashed or was killed. The agent kills one itself that does not end when it is told to, and
// says stubbornLine before: that one had answered.
var (
	diedLine     = regexp.MustCompile(`\[ERROR\] .*: plugin process exited: .*error=`)
	stubbornLine = regexp.MustCompile(`\[WARN\] .*: plugin failed to exit gracefully`)
)

// Log reads the agent's log while it is written, and keeps nothing of it but how often each policy skipped a subject, how often
// one could not be evaluated, whether the plugin writes at debug, where it says that a policy skips, and whether the plugin gave
// an error.
type Log struct {
	mu      sync.Mutex
	rest    []byte
	long    bool // the line goes on, and its start was looked at
	skipped map[string]int
	failed  int
	debug   bool

	ended, returned, stubborn, died bool // see Returned
}

const maxLine = 1 << 20

func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for rest := p; len(rest) > 0; {
		line, after, ended := bytes.Cut(rest, []byte("\n"))
		if !l.long {
			l.rest = append(l.rest, line...)
		}
		if ended || len(l.rest) > maxLine {
			l.look()
			l.long = !ended
		}
		rest = after
	}
	return len(p), nil
}

func (l *Log) look() {
	if m := skipLine.FindSubmatch(l.rest); m != nil {
		if l.skipped == nil {
			l.skipped = map[string]int{}
		}
		l.skipped[string(m[1])]++
	}
	if failLine.Match(l.rest) {
		l.failed++
	}
	if m := errorLine.FindSubmatch(l.rest); m != nil && !l.ended {
		l.ended = true
		l.returned = string(m[1]) != "Unavailable" || !goneText.Match(m[2])
	}
	l.stubborn = l.stubborn || stubbornLine.Match(l.rest)
	l.died = l.died || !l.stubborn && diedLine.Match(l.rest)
	l.debug = l.debug || debugLine.Match(l.rest) && !addressLine.Match(l.rest)
	l.rest = l.rest[:0]
}

// Skipped gives, by package, how often a policy skipped a subject.
func (l *Log) Skipped() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.look() // a last line without an end
	return l.skipped
}

// Failed gives how often a policy could not be evaluated.
func (l *Log) Failed() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.look()
	return l.failed
}

// Debug says whether the plugin wrote anything at the level debug.
func (l *Log) Debug() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.look()
	return l.debug
}

// Returned says whether the plugin itself gave the error that the agent ended with. It is false for a plugin that crashed or was
// killed, and for an error of the agent's own.
func (l *Log) Returned() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.look()
	return l.returned && !l.died
}

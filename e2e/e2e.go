// Package e2e runs a plugin and its policies as they ship, with the real agent and the real API, against the emulator, and
// says whether every check of the plan finds what its scenarios have. It is the work behind `harness e2e run`.
//
// The stack itself is the package below, stack. Here a run needs only what the interface Stack says.
package e2e

import (
	"context"
	"io"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

// Stack is what a run needs of the stack that is up.
type Stack interface {
	// Fresh gives the API an empty database, so that nothing of an earlier run hides what is missing in this one.
	Fresh(ctx context.Context) error
	Token(ctx context.Context) (string, error)
	AgentVariables(mode string) (map[string]string, error)
	// StartProxy and StopProxy are around each run of the agent: only a proxy that has ended has whole reports.
	StartProxy(ctx context.Context, name, mode string) error
	StopProxy(ctx context.Context) (reports string, err error)
	RunAgent(ctx context.Context, configFile string, log io.Writer) (exitCode int, err error)
	Tool(name string) (string, error)
	ContractDir() string
	CredsFile() string
}

// Options say what to run, and with what.
type Options struct {
	Manifest string   // the plan, a file
	Plugin   string   // the folder of the plugin's repo
	Policies []string // the folders of the policy repos, as DIR or NAME=DIR
	Out      string   // the folder for the reports, which has none yet
	Work     string   // the folder in which the run makes one of its own, which the agent's container can mount from
	Keep     bool     // leave that folder there
	Mode     string   // how the plugin finds the vendor: proxy.ModeEndpoint, the default, or proxy.ModeForward when its address is fixed

	Stack         Stack
	StackPlugin   string // the plugin that the stack was made for
	Versions      contract.E2EVersions
	Secrets       func() []string // what no log may show, beside the credentials of the emulator
	API           string          // the address of the API, without /api
	EmulatorAdmin string          // the admin API of the emulator, with /_emu
	Registry      string          // for this machine
	// AgentAPI and AgentRegistry are the addresses for the agent. They can change with Fresh and StartProxy.
	AgentAPI      func(context.Context) (string, error)
	AgentRegistry func(context.Context) (string, error)

	// Evaluator finds what evaluates a policy at another time. It is called when a scenario has check.at, and not otherwise.
	Evaluator func(ctx context.Context) (policy.Evaluate, error)

	Environ []string      // for the build tools
	Wait    time.Duration // how long evidence and risks have to arrive after the agent has ended; 0 is 180 s
	Every   time.Duration // how often to look for them; 0 is 5 s
	Patient time.Duration // how long the agent may run; 0 is 15 minutes
	Say     func(line string)
}

// The files of a run under --out.
const (
	ExpectationsFile = "expectations.json"
	ReportFile       = "e2e-report.json"
	roundsDir        = "rounds"
	buildDir         = "build"
	agentLog         = "agent.log"
)

// InputError says that a flag or a file is wrong. Nothing was run. It is exit code 2.
type InputError struct{ Err error }

func (e *InputError) Error() string { return e.Err.Error() }
func (e *InputError) Unwrap() error { return e.Err }

// NotJudgedError says that the stack, a tool or the network failed, so that nobody can say anything about the plugin. There
// is no report then. It is exit code 3.
type NotJudgedError struct{ Err error }

func (e *NotJudgedError) Error() string { return "the run could not be judged: " + e.Err.Error() }
func (e *NotJudgedError) Unwrap() error { return e.Err }

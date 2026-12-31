// Package stack is a running end-to-end stack: what `harness env up ccf-e2e` starts, and what `harness e2e run` works with.
// Open gives the one whose files are under a root. It is the compose project Project: a registry, postgres, the CCF API, the
// emulator and the proxy, with an agent that is started once for each run.
//
// Three places see the stack, and each has its own addresses: programs on this machine, the services on the network of the
// project, and the agent. The agent is in a network that has no way out, with the proxy, the API and the registry. With docker
// it reaches them by names. Apple's container has no names on a network, and there it is all private addresses.
//
// compose.yaml is the description of the services for both engines.
package stack

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/emuvars"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Project is the name of the compose project. There is one at a time on a machine, since the ports are fixed.
const Project = "ccf-harness-e2e"

// The addresses for programs on this machine.
const (
	API           = "http://127.0.0.1:18000"      // the CCF API, whose paths begin with /api
	Registry      = "localhost:18050"             // where images are pushed to, over plain HTTP
	Endpoint      = "http://127.0.0.1:18080"      // the proxy, in the place of the vendor
	Forward       = "http://127.0.0.1:18081"      // the trap
	EmulatorAdmin = "http://127.0.0.1:18090/_emu" // the admin API of the emulator: + "/reset", "/seed", "/faults"
)

// The addresses for the agent and its plugins with docker. AgentAPI and AgentRegistry of a Stack give those of its engine.
const (
	AgentAPI      = "http://api:8080"
	AgentRegistry = "registry.localhost:5000" // the same registry as Registry: the agent uses plain HTTP for a name that ends so
	AgentEndpoint = "http://proxy:18080"
	AgentForward  = "http://proxy:18081"
)

// The places of the three files that the agent's container has, all read-only.
const (
	AgentConfig = "/app/config.yml"
	AgentCreds  = "/work/emu/creds" // a folder
	AgentCA     = "/work/emu/ca.pem"
)

// Admin is the user that the bootstrap made. Its password is made for each stack.
type Admin struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// Agent is the agent that the bootstrap registered, with its key. RunAgent gives the key to the container, so it does not
// belong in the agent's configuration.
type Agent struct {
	ID           string `json:"id"`
	ClientID     string `json:"clientId"` // also the value of the label _agent on its evidence
	ClientSecret string `json:"clientSecret"`
}

// Versions are what runs, for e2e-report.json.
type Versions struct {
	Harness  string `json:"harness"`
	API      string `json:"api"`
	Agent    string `json:"agent"`
	Emulator string `json:"emulator"` // the tag of its image, such as tree-0123456789ab
}

// Settings are what compose starts the stack with.
type Settings struct {
	Start            string `json:"start"` // the id of this start, which everything of the stack has as the label StartLabel
	User             string `json:"user"`  // uid:gid of who owns the files, for the emulator and the proxy
	EmulatorImage    string `json:"emulatorImage"`
	HarnessImage     string `json:"harnessImage"`
	APIImage         string `json:"apiImage"`
	AgentImage       string `json:"agentImage"`
	LogLevel         string `json:"logLevel"`
	Run              string `json:"run"`            // the folder of the proxy's reports
	Mode             string `json:"mode,omitempty"` // of the proxy: proxy.ModeEndpoint, the default, or proxy.ModeForward
	DatabasePassword string `json:"databasePassword"`
	JWTSecret        string `json:"jwtSecret"`
}

// Stack is a stack that is up. Do not print one: it holds secrets.
type Stack struct {
	Root string `json:"-"` // absolute; the files are in Root/emu
	// Plugin is the name of the plugin, such as plugin-reference. The risk fixture has a filter on the label _plugin with
	// this value, and the agent takes the label from the name of the plugin in its configuration. So the configuration has
	// to use this name.
	Plugin   string            `json:"plugin"`
	Admin    Admin             `json:"admin"`
	Agent    Agent             `json:"agent"`
	Versions Versions          `json:"versions"`
	Tools    map[string]string `json:"tools"` // by name, see Tool
	Settings Settings          `json:"settings"`
	Unused   bool              `json:"unused"` // no agent has run since the database was made

	Engine string `json:"engine,omitempty"` // its name

	engine Engine
	aws    contract.CredsAWS // of the emulator, for the agent; empty when it has none
}

// NotUpError says that there is no stack to work with. It is exit code 3.
type NotUpError struct {
	Root string
	Why  string
	Left bool // containers and files of it can be there still, so it has to go down before another one starts
}

func (e *NotUpError) Error() string {
	if e.Left {
		return fmt.Sprintf("the end-to-end stack under %s cannot be used: %s. Run harness env down --root %s, and then harness env up ccf-e2e --root %s", e.Root, e.Why, e.Root, e.Root)
	}
	return fmt.Sprintf("no end-to-end stack is up under %s: %s. Start one with harness env up ccf-e2e --root %s", e.Root, cmp.Or(e.Why, "it has none"), e.Root)
}

// The files of a stack in Root/emu.
const (
	stackFile   = "stack.json" // has the secrets: mode 0600
	composeFile = "compose.yaml"
)

//go:embed compose.yaml
var composeYAML []byte

// Open reads the stack under a root, which is /work by default, and asks whether it is the one that runs, and whether its API and
// its emulator answer: what answers at their ports can be a stack from another root, whose database would go away with the next run.
// When it is not up the error is a *NotUpError.
func Open(ctx context.Context, root string) (*Stack, error) {
	root, err := resolve(root)
	if err != nil {
		return nil, err
	}
	s := &Stack{}
	data, err := files.Read(os.DirFS(root), "emu/"+stackFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &NotUpError{Root: root}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", root, err)
	}
	if json.Unmarshal(data, s) != nil {
		return nil, &NotUpError{Root: root, Why: stackFile + " cannot be read", Left: true}
	}
	s.Root = root
	if s.engine, err = EngineOf(s.Engine, os.Environ()); err != nil {
		return nil, fmt.Errorf("%s: %w", stackFile, err)
	}
	if s.Agent.ClientSecret == "" {
		return nil, &NotUpError{Root: root, Why: "its start, or the renewal of its database for a run, did not come to an end", Left: true}
	}
	if err := s.isThere(ctx); err != nil {
		return nil, err
	}
	// Its services are those of the harness that started it: the agent of an older one has a way out to the internet.
	if have, err := files.Read(os.DirFS(root), "emu/"+composeFile); err != nil || !bytes.Equal(have, composeYAML) {
		return nil, &NotUpError{Root: root, Why: "another version of the harness started it, with services that are not those of this one", Left: true}
	}
	for name, url := range map[string]string{"API": API + "/api/health/ready", "emulator": EmulatorAdmin + "/info"} {
		if err := Answers(ctx, url); err != nil {
			return nil, &NotUpError{Root: root, Why: "its " + name + " does not answer: " + err.Error()}
		}
	}
	return s, nil
}

// New is a stack that Start can start. Root, Plugin, Versions, Settings and Tools are the caller's.
func New(s Stack, e Engine) *Stack {
	s.engine, s.Engine = e, e.Name()
	return &s
}

// Start starts everything but the agent, with its first proxy, and fills the API. What it had started when it fails is left
// for Down.
func (s *Stack) Start(ctx context.Context, run string) error {
	if err := s.claim(ctx); err != nil {
		return err
	}
	if err := files.Write(s.Dir(), composeFile, composeYAML, 0o644); err != nil {
		return err
	}
	if err := s.save(); err != nil {
		return err
	}
	if err := s.engine.up(ctx, s, false, "registry", "emulator"); err != nil {
		return s.explain(err, "emulator")
	}
	if err := s.await(ctx, startPatience, "emulator", func(ctx context.Context) error { return Answers(ctx, EmulatorAdmin+"/info") }); err != nil {
		return err
	}
	if err := s.engine.Credentials(ctx, containerOf("emulator"), filepath.Dir(s.CredsFile())); err != nil {
		return fmt.Errorf("the credentials of the emulator: %w", err)
	}
	if err := s.StartProxy(ctx, run, proxy.ModeEndpoint); err != nil {
		return err
	}
	return s.startAPI(ctx)
}

// Fresh gives the API an empty database again, with a new admin, a new agent and a new risk fixture, and sets Admin and Agent
// to them. The registry, the emulator and the proxy stay as they are. It does nothing when no agent has run since the last
// time.
func (s *Stack) Fresh(ctx context.Context) error {
	if s.Unused {
		return nil
	}
	return s.startAPI(ctx)
}

// Dir is the folder with everything that the stack writes.
func (s *Stack) Dir() string { return filepath.Join(s.Root, "emu") }

// ContractDir is the folder with scope.json, harness.yaml, spec.lock and spec/ of the emulator that runs.
func (s *Stack) ContractDir() string { return filepath.Join(s.Dir(), "contract") }

// CredsFile is the creds.json that the emulator wrote. The keys beside it are the ones that it names.
func (s *Stack) CredsFile() string { return filepath.Join(s.Dir(), "creds", "creds.json") }

// ReportsDir is the folder in which every run of the proxy has one of its own.
func (s *Stack) ReportsDir() string { return filepath.Join(s.Dir(), "reports") }

// Tool gives the path of opa, goreleaser or gooci, in the version that tools.yaml pins and for this machine.
func (s *Stack) Tool(name string) (string, error) {
	program := s.Tools[name]
	if program == "" {
		return "", fmt.Errorf("the stack has no tool %q", name)
	}
	if _, err := os.Stat(program); err != nil {
		return "", infraf("%s was there when the stack started, and is not any more: %w", name, err)
	}
	return program, nil
}

// AgentVariables are the EMU_* variables with the values that are right for a plugin under the agent, by the same names and
// under the same conditions as `harness run` sets them. They fill the ${EMU_...} of e2e/plugin.yaml. The agent's container
// does not have them as variables. mode is that of the proxy which the agent is going to have.
func (s *Stack) AgentVariables(mode string) (map[string]string, error) {
	at, err := s.engine.addresses(context.Background(), s)
	if err != nil {
		return nil, err
	}
	return Variables(s.ContractDir(), s.CredsFile(), "http://"+at.proxy, mode, "agent", AgentCreds)
}

// AgentAPI is the address of the API for the agent. It can be another one after Fresh.
func (s *Stack) AgentAPI(ctx context.Context) (string, error) {
	at, err := s.engine.addresses(ctx, s)
	return "http://" + at.api, err
}

// AgentRegistry is the registry for the agent, which speaks plain HTTP to it: its client does so for a name below localhost
// and for a private address.
func (s *Stack) AgentRegistry(ctx context.Context) (string, error) {
	at, err := s.engine.addresses(ctx, s)
	return at.registry, err
}

// Variables are the EMU_* variables for a client that finds the proxy at url and the folder of credsFile at seen. When it
// needs a credentials file with that address, or with the vendor's in the mode forward, it gets one in a folder of that name
// beside credsFile.
func Variables(contractDir, credsFile, url, mode, name, seen string) (map[string]string, error) {
	folder, err := contract.Open(os.DirFS(contractDir))
	if err != nil {
		return nil, err
	}
	creds, err := proxy.ReadCredentials(credsFile)
	if err != nil {
		return nil, err
	}
	return emuvars.Of(folder, &creds.Creds, emuvars.Client{URL: url, Address: strings.TrimPrefix(url, "http://"), Folder: seen,
		CredentialsFile: func() (string, error) {
			own := filepath.Join(filepath.Dir(credsFile), name)
			root, err := os.OpenRoot(filepath.Dir(credsFile)) // with docker the emulator can write there too, also a link
			if err != nil {
				return "", err
			}
			if err := errors.Join(root.MkdirAll(name, 0o700), root.Close()); err != nil {
				return "", err
			}
			file, err := creds.WriteClientFile(own, emuvars.TokenURL(folder.SignIn.JWT, url, mode == proxy.ModeForward))
			return path.Join(seen, name, filepath.Base(file)), err
		}})
}

var runName = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{0,99}$`)

// StartProxy puts a new proxy in the place of the one that runs, with its reports in the folder name of ReportsDir, which has
// no reports yet. It returns when the proxy answers. Each proxy has a new authority, and an agent that is started
// afterwards trusts it.
//
// name is a word of letters, digits, - and _, such as 1-token. mode is proxy.ModeEndpoint or proxy.ModeForward: what the
// proxy does with a call to one of the vendor's own hosts.
func (s *Stack) StartProxy(ctx context.Context, name, mode string) error {
	if !runName.MatchString(name) {
		return fmt.Errorf("%q is no name for a run of the proxy: want letters, digits, - and _", name)
	}
	if err := report.Free(filepath.Join(s.ReportsDir(), name)); err != nil {
		return err
	}
	if s.Settings.Run != "" { // whether its reports are whole is for who asks with StopProxy
		if err := s.engine.endProxy(ctx, s); err != nil {
			return err
		}
	}
	s.Settings.Run, s.Settings.Mode = name, mode
	if err := s.save(); err != nil {
		return err
	}
	if err := s.engine.up(ctx, s, true, "proxy"); err != nil {
		return s.explain(err, "proxy")
	}
	if err := s.await(ctx, startPatience, "proxy", func(ctx context.Context) error { return Answers(ctx, Endpoint+contract.ReadyPath) }); err != nil {
		return err
	}
	return s.engine.proxyReady(ctx, s)
}

const (
	startPatience = time.Minute
	// stopPatience is for a proxy that waits for an answer of 90 seconds and then writes its reports.
	stopPatience = proxy.ClosingTime + 20*time.Second
)

// StopProxy ends the proxy, waits until it has written its reports, and gives their folder. A gate that failed is no error
// here: the reports say it. After it nothing answers at the ready address, until StartProxy.
func (s *Stack) StopProxy(ctx context.Context) (reports string, err error) {
	if s.Settings.Run == "" {
		return "", errors.New("no proxy was started")
	}
	reports = filepath.Join(s.ReportsDir(), s.Settings.Run)
	if err := s.engine.endProxy(ctx, s); err != nil {
		return "", err
	}
	data, err := files.Read(os.DirFS(reports), contract.StateFile)
	if err != nil {
		return "", s.explain(infraf("the proxy left no reports: %w", err), "proxy")
	}
	state, err := contract.ParseRunState(contract.StateFile, data)
	if err != nil {
		return "", err
	}
	if !state.Complete {
		return "", s.explain(infraf("the proxy ended before its reports in %s were complete", reports), "proxy")
	}
	return reports, nil
}

// agentPrefix begins the name of the container of an agent.
const agentPrefix = ContainerPrefix + "agent-"

// RunAgent runs the agent once with a configuration, a file on this machine, and returns when it has ended. What it prints
// goes to log. The container has the key of the agent as CCF_API_AUTH_CLIENT_ID and CCF_API_AUTH_CLIENT_SECRET, and its
// HTTPS_PROXY, HTTP_PROXY, NO_PROXY and SSL_CERT_FILE lead to the proxy, as do the variables of AWS's libraries.
//
// The exit code is the agent's. err is only for an agent that did not run, or that ctx ended. The container is gone when
// this returns, in every case.
func (s *Stack) RunAgent(ctx context.Context, configFile string, log io.Writer) (exitCode int, err error) {
	if configFile, err = filepath.Abs(configFile); err != nil {
		return 0, err
	}
	if info, err := os.Stat(configFile); err != nil || !info.Mode().IsRegular() { // docker would make a folder of that name
		return 0, fmt.Errorf("the configuration of the agent, %s, is not a file", configFile)
	}
	if err := s.readAWS(); err != nil {
		return 0, err
	}
	s.Unused = false
	if err := s.save(); err != nil {
		return 0, err
	}
	name := agentPrefix + newSecret(6)
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		err = errors.Join(err, s.engine.removeAgent(ctx, name))
	}()
	return s.engine.agent(ctx, s, name, configFile, log)
}

// readAWS reads the key with which a client of AWS signs. Its library takes it from the environment, and not from the plugin's
// configuration.
func (s *Stack) readAWS() error {
	s.aws = contract.CredsAWS{}
	data, err := files.Read(os.DirFS(filepath.Dir(s.CredsFile())), filepath.Base(s.CredsFile()))
	if errors.Is(err, fs.ErrNotExist) { // the emulator writes none
		return nil
	}
	if err != nil {
		return err
	}
	creds := struct{ AWS *contract.CredsAWS }{&s.aws}
	if json.Unmarshal(data, &creds) != nil { // the error can hold a part of the file
		return fmt.Errorf("%s is not JSON", s.CredsFile())
	}
	return nil
}

// save writes stack.json, which only its owner can read.
func (s *Stack) save() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return files.Write(s.Dir(), stackFile, append(data, '\n'), 0o600)
}

// values are the variables of compose.yaml.
func (s *Stack) values() map[string]string {
	set, out := s.Settings, map[string]string{}
	for name, value := range map[string]string{"START": set.Start, "DIR": s.Dir(), "USER": set.User, "EMULATOR_IMAGE": set.EmulatorImage, "HARNESS_IMAGE": set.HarnessImage, "API_IMAGE": set.APIImage,
		"AGENT_IMAGE": set.AgentImage, "LOG_LEVEL": set.LogLevel, "RUN": cmp.Or(set.Run, "-"), "MODE": cmp.Or(set.Mode, proxy.ModeEndpoint), "DATABASE_PASSWORD": cmp.Or(set.DatabasePassword, "-"), "JWT_SECRET": cmp.Or(set.JWTSecret, "-"),
		"AGENT_CLIENT_ID": s.Agent.ClientID, "AGENT_CLIENT_SECRET": s.Agent.ClientSecret, "EMULATOR_ARGS": EmulatorArgs(set.LogLevel),
		"AWS_ACCESS_KEY_ID": s.aws.AccessKeyID, "AWS_SECRET_ACCESS_KEY": s.aws.SecretAccessKey} {
		out["HARNESS_E2E_"+name] = value
	}
	return out
}

// EmulatorArgs are the arguments for an emulator besides its addresses. One that was built with an older kit has no
// --log-level, so it gets none by default.
func EmulatorArgs(level string) string {
	if level == "" || level == report.Info.String() {
		return ""
	}
	return "--log-level=" + level
}

// await asks until there is no error. It ends early when the container of a service has ended.
func (s *Stack) await(ctx context.Context, patience time.Duration, service string, ask func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	for {
		err := ask(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() == nil && !s.engine.running(ctx, s, service) {
			return s.explain(infraf("the %s has ended", service), service)
		}
		select {
		case <-ctx.Done():
			return s.explain(infraf("the %s does not answer after %v: %w", service, patience, err), service)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// explain adds the end of the logs of services to an error, without the secrets of the stack.
func (s *Stack) explain(err error, services ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var logs bytes.Buffer
	if s.engine.logs(ctx, s, &logs, 15, services...) != nil || strings.TrimSpace(logs.String()) == "" {
		return err
	}
	return fmt.Errorf("%w\nThe end of the log:\n%s", err, s.redact(strings.TrimSpace(logs.String())))
}

// redact takes the secrets of the stack out of a text.
func (s *Stack) redact(text string) string {
	for _, secret := range []string{s.Admin.Password, s.Agent.ClientSecret, s.Settings.DatabasePassword, s.Settings.JWTSecret, s.aws.SecretAccessKey} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[hidden]")
		}
	}
	return text
}

func dialHere(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("%s is not this machine", address)
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
}

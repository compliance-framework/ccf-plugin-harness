package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/files"
	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/scaffold"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

const emulatorDir = "emulator"

func runInitEmulator(e env, args []string) error {
	flags := flag.NewFlagSet("init emulator", flag.ContinueOnError)
	plugin := flags.String("plugin", "", "the plugin's name, such as plugin-github-settings")
	manifest := flags.String("manifest", "", "the plugin's scope.yaml")
	commit := flags.String("commit", "", "the commit that scope.yaml was read at")
	root := flags.String("root", ".", "the root of the plugin's repo")
	version := flags.String("harness", "", "the harness that the emulator is built with: a version, or the path of a checkout (default: the version of this program)")
	texts := licenceTexts{}
	flags.Var(texts, "licence-text", "ID=ADDRESS or ID=PATH of the licence's text of a specification, for one that is not on GitHub; can be given several times")
	var operations operationList
	flags.Var(&operations, "operations", "only these operations of the plan, separated by commas, for the first of several emulator issues (default: the whole plan)")
	if err := e.parse(flags, args, "plugin", "manifest", "commit"); err != nil {
		return err
	}
	makefile, err := readMakefile(*root) // before anything is done, because it comes last
	if err != nil {
		return err
	}
	target := filepath.Join(*root, emulatorDir)
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		return usagef("init emulator: %s is there already", target)
	}
	plan, err := readPlan(*manifest, *commit)
	if err != nil {
		return err
	}
	if plan.Metadata.Name != *plugin {
		return usagef("init emulator: the plan is of %s and not of %s", plan.Metadata.Name, *plugin)
	}
	scope, err := specs.Project(plan, nil, operations.ids)
	if err != nil {
		return err
	}
	harness, err := harnessOf(*version)
	if err != nil {
		return err
	}
	module, err := moduleOf(*root, *plugin)
	if err != nil {
		return err
	}

	// All of it is made beside its place, so that a failure leaves nothing behind.
	dir, err := os.MkdirTemp(*root, ".emulator-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	values := scaffold.Emulator{Plugin: *plugin, Module: module + "/" + emulatorDir, Harness: harness, Scope: scope}
	ctx := e.context()
	if err := e.build(ctx, dir, values, plan, specs.RootOf(*manifest), operations.ids, texts); err != nil {
		return disagreed(err)
	}
	if err := e.goModTidy(ctx, dir); err != nil {
		return err
	}
	if err := os.Rename(dir, target); err != nil {
		return err
	}
	if added := scaffold.Makefile(makefile); len(added) != len(makefile) {
		if err := files.Write(*root, "Makefile", added, 0o644); err != nil {
			return errors.Join(err, os.Rename(target, dir)) // which goes away
		}
	}
	fmt.Fprintf(e.stderr, "harness: wrote %s for %d operations. Next: check harness.yaml, then write the resources, the baseline, the handlers and the bindings\n", target, len(scope.Operations))
	folder, err := contract.Open(os.DirFS(target))
	if err != nil {
		return err
	}
	if left := folder.ToWrite(); left != nil {
		fmt.Fprintf(e.stderr, "harness: nothing runs before a person has written this. %v\n", left)
	}
	return nil
}

// build writes an emulator into a folder, all but the sums of its module. sources is where the plan's paths begin.
func (e env) build(ctx context.Context, dir string, values scaffold.Emulator, plan specs.Plan, sources string, operations *[]string, texts licenceTexts) error {
	e.transport = &remembering{next: e.transport}
	values.SDK = strings.Join(plan.Vendor.SDK.Modules, ", ")
	if err := e.propose(ctx, &values, plan, sources); err != nil {
		return err
	}
	e.listResolvers(ctx, &values, plan, sources)
	if err := values.Write(dir); err != nil {
		return err
	}
	err := e.pinAll(ctx, dir, sources, values.Scope, plan, operations, texts)
	if missing, ok := errors.AsType[*specs.NoLicenceTextError](err); ok {
		err = fmt.Errorf("%w %s=https://..., or say vendored: false in the plan", err, missing.Spec)
	}
	return err
}

// tryPlan builds the emulator of a plan in a folder that goes away again. What harness init emulator would refuse is
// known then, before somebody approves the plan.
func (e env) tryPlan(ctx context.Context, plan specs.Plan, sources string, texts licenceTexts) error {
	scope, err := specs.Project(plan, nil, nil)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "harness-plan-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	return e.build(ctx, dir, scaffold.Emulator{Plugin: plan.Metadata.Name, Module: "example.com/emulator", Harness: scaffold.Harness{Version: "v0.0.0"}, Scope: scope}, plan, sources, nil, texts)
}

// remembering asks for an address once. A specification is read several times, and some have 50 MB.
type remembering struct {
	next http.RoundTripper
	mu   sync.Mutex
	have map[string][]byte
}

func (r *remembering) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	address := req.URL.String()
	if body, ok := r.have[address]; ok {
		return &http.Response{StatusCode: http.StatusOK, Request: req, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
	next := r.next
	if next == nil {
		next = http.DefaultTransport
	}
	resp, err := next.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK || req.Method != http.MethodGet {
		return resp, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, files.MaxSize+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) <= files.MaxSize { // or else the reader says that it is too large
		if r.have == nil {
			r.have = map[string][]byte{}
		}
		r.have[address] = body
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// licenceTexts is --licence-text: where the text of a licence is, by specification.
type licenceTexts map[string]string

func (l licenceTexts) String() string { return "" }

// Set takes everything, because the flag package repeats what it refuses. check looks at it.
func (l licenceTexts) Set(text string) error {
	id, source, _ := strings.Cut(text, "=")
	l[id] = source
	return nil
}

func (l licenceTexts) check() error {
	for _, id := range slices.Sorted(maps.Keys(l)) {
		if !shape.Accepts("slug", id) || l[id] == "" {
			return errors.New("must be the id of a specification, = and an address or a path")
		}
		if err := contract.CheckSource(l[id]); err != nil {
			return fmt.Errorf("%s: %w", contract.ShowAddress(l[id]), err)
		}
	}
	return nil
}

// readMakefile reads the Makefile of a repo, which can have none. One that is a link is somebody else's file.
func readMakefile(root string) ([]byte, error) {
	name := filepath.Join(root, "Makefile")
	info, err := os.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil && !info.Mode().IsRegular() {
		return nil, usagef("init emulator: %s is no regular file, so the targets cannot be added", name)
	}
	if err != nil {
		return nil, err
	}
	return os.ReadFile(name)
}

// propose fills in what the plan and the specifications tell of harness.yaml.
func (e env) propose(ctx context.Context, values *scaffold.Emulator, plan specs.Plan, sources string) error {
	host, prefix := vendorAddress(plan)
	if host != "" && !shape.Accepts("host", host) || !shape.Accepts("path", prefix) {
		return usagef("init emulator: the default of the plan's endpoint has a host or a path that %s cannot have", contract.ConfigFile)
	}
	var tokenURLs []string
	var others []contract.TokenFlow
	used := usedSpecs(plan, values.Scope)
	// Each API has its own places for its key, and those of a protobuf specification are known.
	noKey, messages := slices.Contains(values.Scope.Auth, contract.AuthAPIKey), false
	var asked []string // the others
	for _, spec := range used {
		if spec.Format == contract.FormatProtobuf {
			messages = true
		} else if spec.Format != contract.FormatSmithy { // whose clients have no key to send
			asked = append(asked, spec.ID)
		}
	}
	rest := slices.ContainsFunc(used, func(s contract.ManifestSpec) bool { return s.Format != contract.FormatGraphQL })
	graph, guessed := graphPath(prefix, rest)
	if graph == prefix {
		prefix = path.Dir(prefix) // of another API beside it
	}
	hosts := map[string][]string{}         // that a protobuf specification names
	indexes := map[string]*contract.Spec{} // what is needed to compare the paths
	index := func(spec contract.ManifestSpec, operations []contract.IndexOperation) {
		indexes[spec.ID] = &contract.Spec{LockedSpec: contract.LockedSpec{Format: spec.Format}, Index: &contract.Index{Format: spec.Format, Operations: operations}}
	}
	endpoint := host // of the plan
	for _, spec := range used {
		if spec.Format == contract.FormatProtobuf {
			proposal, err := e.proposeMessages(ctx, values, spec, endpoint, sources)
			if err != nil {
				return err
			}
			index(spec, proposal.Operations)
			hosts[spec.ID] = proposal.Hosts
			continue
		}
		if spec.Format == contract.FormatSmithy {
			operations, err := e.proposeModel(ctx, values, spec, sources)
			if err != nil {
				return err
			}
			index(spec, operations)
			continue
		}
		if host == "" {
			host = "api.example.com"
			fmt.Fprintln(e.stderr, "harness: note: the plan has no endpoint with a default, so the host in harness.yaml has to be written")
		}
		index(spec, nil)
		if spec.Format == contract.FormatGraphQL { // a schema says neither where it is served nor how the transport fails
			values.Routes = append(values.Routes, scaffold.Route{Spec: spec.ID, Host: host, Path: graph})
			if guessed {
				fmt.Fprintf(e.stderr, "harness: note: %s: the plan does not say where GraphQL is served, and %s has %s, which is a guess: check it against the vendor's documentation\n", spec.ID, contract.ConfigFile, graph)
			}
			values.Envelopes = append(values.Envelopes, scaffold.Envelope{Spec: spec.ID, Template: map[string]any{"message": "{{.Message}}"}})
			continue
		}
		values.Routes = append(values.Routes, scaffold.Route{Spec: spec.ID, Host: host, Prefix: prefix})
		data, ops, err := e.read(ctx, spec, values.Scope, sources)
		if err != nil {
			return err
		}
		proposal, err := specs.Propose(data, ops)
		if err != nil {
			return fmt.Errorf("%s: %w", contract.ShowAddress(spec.URL), err)
		}
		index(spec, proposal.Operations)
		e.proposeKeys(values, proposal)
		noKey = noKey && len(proposal.Keys)+len(proposal.DeclaredKeys) == 0 && proposal.KeyElsewhere == "" && (!messages || saysNothing(values.Scope.Auth, proposal, ops))
		e.tellWord(values.Scope.Auth, spec.ID, proposal)
		tokenURLs = append(tokenURLs, proposal.TokenURLs...)
		others = append(others, proposal.OtherTokenURLs...)
		if slices.Contains(values.Scope.Auth, contract.AuthOAuth2) && len(proposal.TokenURLs) == 0 && len(proposal.Flows) > 0 {
			fmt.Fprintf(e.stderr, "harness: note: %s: the specification has no client credentials for these operations, and it has %s, which the harness does not have. Check that the vendor's documentation has client credentials\n", spec.ID, strings.Join(proposal.Flows, ", "))
		}
		if form := proposal.Errors; form.Note != "" {
			fmt.Fprintf(e.stderr, "harness: note: %s: %s\n", spec.ID, form.Note)
		}
		values.Envelopes = append(values.Envelopes, scaffold.Envelope{Spec: spec.ID, Schema: proposal.Errors.Schema, Template: proposal.Errors.Template})
		route := &values.Routes[len(values.Routes)-1]
		if below := func(p string) bool { return contract.Route{Prefix: route.Prefix}.LeadsTo(p) }; !slices.ContainsFunc(proposal.Paths, below) && len(proposal.Paths) > 0 {
			fmt.Fprintf(e.stderr, "harness: note: %s: the plan's endpoint has the path %s, and the paths of the specification, such as %s, begin without it. harness.yaml has it as basePath: check that the vendor's addresses are like %s%s\n", spec.ID, route.Prefix, proposal.Paths[0], route.Prefix, proposal.Paths[0])
			route.Prefix, route.BasePath = "/", route.Prefix
		}
	}
	if noKey && len(asked) > 0 {
		values.KeyHeaders = []string{contract.KeyHeaderToWrite}
		who := "no specification says"
		if messages {
			who = "the specification " + strings.Join(asked, ", ") + " does not say"
		}
		fmt.Fprintf(e.stderr, "harness: note: the plan says api-key, and %s where the key goes, so a person has to write its header under apiKeyHeaders in %s. Until somebody writes it, nothing runs\n", who, contract.ConfigFile)
	}
	for i, r := range values.Routes { // the plan has one endpoint, which is not that of every service
		isOther := func(id string) bool { return id != r.Spec && slices.Contains(hosts[id], endpoint) }
		if r.OwnPaths && r.Host == endpoint && len(hosts[r.Spec]) > 0 && !slices.Contains(hosts[r.Spec], endpoint) && slices.ContainsFunc(slices.Collect(maps.Keys(hosts)), isOther) {
			values.Routes[i].Host, values.Routes[i].Others = r.Others[0], r.Others[1:]
		}
	}
	e.proposeOwnPrefixes(values, indexes)
	e.proposePrefixes(values, indexes)
	slices.Sort(tokenURLs)
	e.proposeJWT(values, slices.Compact(slices.Clone(tokenURLs)))
	if s := values.Scope; slices.Contains(s.Auth, contract.AuthOAuth2) && s.Requests.TokenExchange[contract.AuthOAuth2] == "" && len(slices.Compact(tokenURLs)) != 1 {
		slices.SortFunc(others, func(a, b contract.TokenFlow) int { return cmp.Compare(a.URL, b.URL) })
		others = slices.CompactFunc(others, func(a, b contract.TokenFlow) bool { return a.URL == b.URL })
		if len(tokenURLs) == 0 && len(others) == 1 {
			values.TokenURL, values.TokenFlow = others[0].URL, others[0].Flow
			fmt.Fprintf(e.stderr, "harness: note: the specification has a token address for the flow %s only, and a vendor mostly has one for all: %s proposes %s. Check it against the vendor's documentation\n", values.TokenFlow, contract.ConfigFile, values.TokenURL)
			return nil
		}
		values.TokenURL = contract.TokenURLToWrite
		fmt.Fprintf(e.stderr, "harness: note: %s. Until somebody writes it, nothing runs\n", contract.NoTokenURL)
	}
	return nil
}

// graphPath is where GraphQL is served, from the path of the plan's endpoint: with another API beside it the endpoint is
// mostly that one's. It is a guess when the path does not say graphql.
func graphPath(endpoint string, rest bool) (at string, guessed bool) {
	if path.Base(endpoint) == "graphql" {
		return endpoint, false
	}
	if !rest && endpoint != "/" {
		return endpoint, true
	}
	return strings.TrimSuffix(endpoint, "/") + "/graphql", true
}

// read downloads a specification that a plan names, for the operations that need it.
func (e env) read(ctx context.Context, spec contract.ManifestSpec, scope *contract.Scope, sources string) ([]byte, []contract.ScopeOperation, error) {
	data, err := e.specTool("", sources).Download.Spec(ctx, spec.URL)
	if err != nil {
		return nil, nil, err
	}
	if sum := contract.Sum(data); sum != spec.SHA256 {
		return nil, nil, disagreed(&specs.MismatchError{Problems: []string{fmt.Sprintf("%s has the SHA-256 %s, and the plan says %s", contract.ShowAddress(spec.URL), sum, spec.SHA256)}})
	}
	return data, slices.DeleteFunc(slices.Clone(scope.Operations), func(op contract.ScopeOperation) bool { return op.Spec != spec.ID }), nil
}

// proposeMessages fills in what a protobuf specification tells, and gives it back. host is that of the plan's endpoint,
// which can be empty.
func (e env) proposeMessages(ctx context.Context, values *scaffold.Emulator, spec contract.ManifestSpec, host, sources string) (*specs.ProtobufProposal, error) {
	data, ops, err := e.read(ctx, spec, values.Scope, sources)
	if err != nil {
		return nil, err
	}
	proposal, err := specs.ProposeProtobuf(data, ops)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", contract.ShowAddress(spec.URL), err)
	}
	hosts := proposal.Hosts
	if host != "" && !slices.Contains(hosts, host) {
		hosts = append([]string{host}, hosts...)
	}
	if len(hosts) == 0 {
		hosts = []string{"api.example.com"}
		fmt.Fprintf(e.stderr, "harness: note: %s: neither the plan's endpoint nor the specification has a host, so the one in %s has to be written\n", spec.ID, contract.ConfigFile)
	}
	values.GRPC = true
	values.Routes = append(values.Routes, scaffold.Route{Spec: spec.ID, Host: hosts[0], Others: hosts[1:], OwnPaths: true})
	proposal.Notes = append(proposal.Notes, addResources(values, proposal.Resources)...)
	if values.Pages == nil {
		values.Pages = map[string]contract.PageParams{}
	}
	maps.Copy(values.Pages, proposal.Pages)
	for _, note := range proposal.Notes {
		fmt.Fprintf(e.stderr, "harness: note: %s: %s\n", spec.ID, note)
	}
	return proposal, nil
}

// addResources adds what a specification proposes to store, and notes what another one has under the same name.
func addResources(values *scaffold.Emulator, resources []contract.Resource) (notes []string) {
	for _, r := range resources {
		if slices.ContainsFunc(values.Resources, func(other contract.Resource) bool { return other.Name == r.Name }) {
			notes = append(notes, fmt.Sprintf("another specification has a resource %s too, so the one for %s has to be written", r.Name, r.Schema))
			continue
		}
		values.Resources = append(values.Resources, r)
	}
	return notes
}

// proposeModel fills in what a model of AWS tells, and gives its operations back. The plan's endpoint is not asked: a service
// has a host in each region, and a plugin is sent to the emulator by AWS_ENDPOINT_URL.
func (e env) proposeModel(ctx context.Context, values *scaffold.Emulator, spec contract.ManifestSpec, sources string) ([]contract.IndexOperation, error) {
	data, ops, err := e.read(ctx, spec, values.Scope, sources)
	if err != nil {
		return nil, err
	}
	proposal, err := specs.ProposeSmithy(data, ops)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", contract.ShowAddress(spec.URL), err)
	}
	values.Routes = append(values.Routes, scaffold.Route{Spec: spec.ID, Host: proposal.Host, Prefix: "/", OwnErrors: true})
	const region = "region" // what a service keeps is in one: the emulator has one address for all
	if len(proposal.Resources) > 0 && !slices.ContainsFunc(values.Resources, func(r contract.Resource) bool { return r.Name == region }) {
		values.Resources = append(values.Resources, contract.Resource{Name: region, Key: []string{"name"}})
	}
	for i := range proposal.Resources {
		proposal.Resources[i].Parent = region
	}
	for _, note := range append(proposal.Notes, addResources(values, proposal.Resources)...) {
		fmt.Fprintf(e.stderr, "harness: note: %s: %s\n", spec.ID, note)
	}
	return proposal.Operations, nil
}

// proposeOwnPrefixes tells the routes of a vendor apart that publishes several files for one address, such as one for each
// group of its API: each gets what all paths of its file begin with. When that does not tell them apart they stay as they are,
// and the check of harness.yaml says so.
func (e env) proposeOwnPrefixes(values *scaffold.Emulator, specs map[string]*contract.Spec) {
	same := map[string][]int{}
	for i, r := range values.Routes {
		if specs[r.Spec].Format == contract.FormatOpenAPI {
			same[r.BasePath+" "+r.Prefix] = append(same[r.BasePath+" "+r.Prefix], i)
		}
	}
	for _, address := range slices.Sorted(maps.Keys(same)) {
		routes := same[address]
		if len(routes) < 2 {
			continue
		}
		own := map[string]contract.Route{} // by specification
		for _, i := range routes {
			id := values.Routes[i].Spec
			own[id] = contract.Route{Spec: id, Prefix: commonPath(specs[id].Index.Operations)}
		}
		if !toldApart(own, values.Scope, specs) {
			continue
		}
		for _, i := range routes {
			r := &values.Routes[i]
			r.Prefix = own[r.Spec].Prefix
			fmt.Fprintf(e.stderr, "harness: note: %s: other specifications have the same address, so its route in %s has the prefix %s, with which all its paths begin\n", r.Spec, contract.ConfigFile, r.Prefix)
		}
	}
}

// toldApart tells whether each operation of the scope comes to its own specification by these routes: of several that lead
// to a path the one with the longest prefix is taken.
func toldApart(routes map[string]contract.Route, scope *contract.Scope, specs map[string]*contract.Spec) bool {
	for _, op := range scope.Operations {
		own, ok := routes[op.Spec]
		entry, known := specs[op.Spec].Index.Operation(op.ID)
		if !ok || !known {
			continue
		}
		for id, other := range routes {
			if id != op.Spec && len(other.Prefix) >= len(own.Prefix) && other.LeadsTo(entry.Path) {
				return false
			}
		}
	}
	return true
}

// commonPath is what all paths begin with, by whole parts that a route can have, so without a parameter.
func commonPath(operations []contract.IndexOperation) string {
	var common []string
	for i, op := range operations {
		parts := strings.Split(strings.Trim(op.Path, "/"), "/")
		if at := slices.IndexFunc(parts, func(part string) bool { return !shape.Accepts("path", "/"+part) }); at >= 0 {
			parts = parts[:at]
		}
		if i == 0 {
			common = parts
		}
		n := 0
		for n < min(len(common), len(parts)) && common[n] == parts[n] {
			n++
		}
		common = common[:n]
	}
	return "/" + strings.Join(common, "/")
}

// proposePrefixes gives a route an endpointPrefix when its specification has a REST path that another one has too. Without it
// the folder is refused.
func (e env) proposePrefixes(values *scaffold.Emulator, specs map[string]*contract.Spec) {
	folder := &contract.Folder{Scope: values.Scope, Config: &contract.Config{}, Specs: specs}
	for _, r := range values.Routes {
		folder.Config.Routes = append(folder.Config.Routes, contract.Route{Spec: r.Spec, Hosts: append([]string{r.Host}, r.Others...), Prefix: r.Prefix, Path: r.Path, BasePath: r.BasePath})
	}
	for _, id := range folder.NeedEndpointPrefix() {
		for i := range values.Routes {
			if values.Routes[i].Spec == id {
				values.Routes[i].EndpointPrefix = "/" + id
			}
		}
		fmt.Fprintf(e.stderr, "harness: note: %s: another specification has the same REST path, so its route in %s has endpointPrefix: /%s. A REST client that uses the proxy's own address needs it before the path; a gRPC client does not\n", id, contract.ConfigFile, id)
	}
}

// proposeJWT fills in what the vendor takes a signed JWT for. It is known for Google. Others mostly take it in the place of
// a client's secret.
func (e env) proposeJWT(values *scaffold.Emulator, tokenURLs []string) {
	if !slices.Contains(values.Scope.Auth, contract.AuthJWTBearer) || len(values.Routes) == 0 {
		return
	}
	if slices.ContainsFunc(values.Routes, func(r scaffold.Route) bool {
		return slices.ContainsFunc(append([]string{r.Host}, r.Others...), func(host string) bool { return strings.HasSuffix(host, ".googleapis.com") })
	}) {
		values.JWTBearer = &contract.JWTBearer{Uses: []string{contract.JWTAsToken, contract.JWTForGrant}, TokenURL: "https://oauth2.googleapis.com/token", CredentialsFile: contract.GoogleServiceAccount}
		return
	}
	values.JWTBearer = &contract.JWTBearer{Uses: []string{contract.JWTForClient}, TokenURL: contract.TokenURLToWrite}
	says := "and has no token address: until somebody writes it, nothing runs"
	if len(tokenURLs) == 1 {
		values.JWTBearer.TokenURL, says = tokenURLs[0], "with the token address of the specification"
	}
	fmt.Fprintf(e.stderr, "harness: note: the plan says %s, and nothing says what the vendor takes the signed JWT for. %s has uses: [client] now, which is a guess, %s\n", contract.AuthJWTBearer, contract.ConfigFile, says)
}

// saysNothing tells whether a specification has no way to sign in to one of the operations that the plan has a kind for. With
// one, a key of the plan can be that of a protobuf specification beside it.
func saysNothing(auth []string, p *specs.Proposal, ops []contract.ScopeOperation) bool {
	signIn := contract.SignIn{Kinds: auth}
	return slices.ContainsFunc(ops, func(op contract.ScopeOperation) bool {
		return !slices.ContainsFunc(p.Ways[op.ID], func(way contract.Way) bool {
			return way.Token && signIn.HasToken() || way.Basic && signIn.Has(contract.AuthBasic)
		})
	})
}

// proposeKeys fills in which header carries an API key, where the specification does not say it or has the key in another
// place, and tells what it does not say of one in Authorization.
func (e env) proposeKeys(values *scaffold.Emulator, p *specs.Proposal) {
	const authorization = "Authorization"
	switch {
	case !slices.Contains(values.Scope.Auth, contract.AuthAPIKey):
	case len(p.DeclaredKeys) > 0:
		var where []string
		for _, name := range p.DeclaredKeys {
			where = append(where, contract.KeyPlace(name))
			if param, ok := contract.KeyParam(name); ok {
				values.KeyParams = append(values.KeyParams, param)
			} else {
				values.KeyHeaders = append(values.KeyHeaders, name)
			}
		}
		fmt.Fprintf(e.stderr, "harness: note: the plan says api-key, and the operations name another way to sign in. The specification declares keys %s, and %s has them now: check that these operations take them\n", strings.Join(where, " and "), contract.ConfigFile)
	case slices.Contains(p.Keys, authorization):
		words := ""
		if p.KeyWords != "" {
			words = fmt.Sprintf(" It says of it: %q.", p.KeyWords)
		}
		fmt.Fprintf(e.stderr, "harness: note: the key goes into %s, and a word mostly stands before it there, which the specification has no place for.%s A client that forgets the word passes, until %s has it: apiKeyHeaders: { %s: \"WORD \" }\n", authorization, words, contract.ConfigFile, authorization)
	}
}

// tellWord says that a vendor takes another word before its tokens than the harness does.
func (e env) tellWord(auth []string, spec string, p *specs.Proposal) {
	i := slices.IndexFunc(auth, func(kind string) bool { return kind == contract.AuthPAT || kind == contract.AuthBearer })
	if p.TokenWord == "" || i < 0 {
		return
	}
	says := ""
	if p.TokenSays != "" {
		says = fmt.Sprintf(" It says of it: %q.", p.TokenSays)
	}
	fmt.Fprintf(e.stderr, "harness: note: %s: the specification has the word %s before the token, and the plan says %s, for which the harness takes Bearer.%s When the vendor refuses Bearer, the plan's kind is api-key, and %s has apiKeyHeaders: { Authorization: \"%s \" }\n", spec, p.TokenWord, auth[i], says, contract.ConfigFile, p.TokenWord)
}

// vendorAddress is the default of the plugin's endpoint.
func vendorAddress(plan specs.Plan) (host, prefix string) {
	for _, c := range plan.Config {
		address := c.Default
		if _, _, err := net.SplitHostPort(address); err == nil && !strings.Contains(address, "/") { // as clients of gRPC have it
			address = "https://" + address
		}
		if u, err := url.Parse(address); c.Role == "endpoint" && err == nil && u.Host != "" {
			return strings.ToLower(u.Hostname()), "/" + strings.Trim(u.Path, "/")
		}
	}
	return "", "/"
}

func usedSpecs(plan specs.Plan, scope *contract.Scope) []contract.ManifestSpec {
	return slices.DeleteFunc(slices.Clone(plan.Vendor.Specs), func(s contract.ManifestSpec) bool {
		return !slices.ContainsFunc(scope.Operations, func(op contract.ScopeOperation) bool { return op.Spec == s.ID })
	})
}

// pinAll pins every specification that the scope uses, and checks that the folder is what the plan says.
func (e env) pinAll(ctx context.Context, dir, sources string, scope *contract.Scope, plan specs.Plan, operations *[]string, texts licenceTexts) error {
	data, err := contract.JSON(scope)
	if err != nil {
		return err
	}
	if err := files.Write(dir, contract.ScopeFile, data, 0o644); err != nil {
		return err
	}
	tool := e.specTool(dir, sources)
	used := usedSpecs(plan, scope)
	for _, spec := range used {
		if err := tool.Pin(ctx, scope, &specs.Source{Spec: spec.ID, URL: spec.URL, SHA256: spec.SHA256, Version: spec.Version, Licence: spec.Licence, LicenceText: texts[spec.ID], NotVendored: !spec.Vendored}); err != nil {
			return err
		}
	}
	if len(used) == 0 {
		if err := tool.Pin(ctx, scope, nil); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "spec"), 0o755); err != nil {
		return err
	}
	folder, err := contract.Open(os.DirFS(dir))
	if err != nil {
		return err
	}
	if err := specs.CheckProjection(folder, plan, operations, tool.Note); err != nil {
		return err
	}
	err = kit.CheckContract(os.DirFS(dir))
	_, isOther := errors.AsType[*openapi.GrantError](err)
	if _, noKey := errors.AsType[*contract.KeyPlaceError](err); isOther || noKey {
		return disagreed(err)
	}
	if err != nil {
		tool.Note(fmt.Sprintf("the emulator does not start yet: %v", err))
	}
	return nil
}

var moduleLine = regexp.MustCompile(`(?m)^module\s+"?([^\s"]+)"?`)

// moduleOf is the module of the plugin.
func moduleOf(root, plugin string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if errors.Is(err, fs.ErrNotExist) {
		return "github.com/compliance-framework/" + plugin, nil
	}
	if err != nil {
		return "", err
	}
	if m := moduleLine.FindSubmatch(data); m != nil {
		return string(m[1]), nil
	}
	return "", usagef("init: go.mod in %s names no module", root)
}

const harnessModule = "github.com/compliance-framework/ccf-plugin-harness"

var released = regexp.MustCompile(`^v\d+\.\d+\.\d+[^+]*$`)

// ownVersion is the version of this program. The one in the image is built without a repository, so only
// the release build says it there.
func ownVersion(release string, info *debug.BuildInfo) string {
	if released.MatchString(release) {
		return release
	}
	if info != nil && info.Main.Path == harnessModule {
		return info.Main.Version
	}
	return ""
}

// harnessOf finds the harness that a new module is built with.
func harnessOf(wanted string) (scaffold.Harness, error) {
	if wanted == "" {
		info, _ := debug.ReadBuildInfo()
		wanted = ownVersion(version, info)
	}
	if released.MatchString(wanted) {
		return scaffold.Harness{Version: wanted}, nil
	}
	if wanted == "" || wanted == "(devel)" || strings.Contains(wanted, "+") {
		return scaffold.Harness{}, usagef("init: this program has no released version: name one with --harness, or a checkout")
	}
	path, err := filepath.Abs(wanted)
	if err != nil {
		return scaffold.Harness{}, err
	}
	if _, err := os.Stat(filepath.Join(path, "go.mod")); err != nil {
		return scaffold.Harness{}, usagef("init: --harness is no version, and no checkout: %w", err)
	}
	return scaffold.Harness{Version: "v0.0.0", Path: path}, nil
}

// goModTidy completes a new module, with the lines that its tool needs.
func (e env) goModTidy(ctx context.Context, dir string) error {
	if e.tidy != nil {
		return e.tidy(dir)
	}
	program, err := exec.LookPath("go")
	if err != nil {
		return usagef("init: a new module needs go: %w", err)
	}
	tidy := exec.CommandContext(ctx, program, "mod", "tidy")
	tidy.Dir, tidy.Env, tidy.Stdout, tidy.Stderr = dir, e.environ, e.stderr, e.stderr
	if err := tidy.Run(); err != nil {
		return usagef("init: go mod tidy: %w", err)
	}
	return nil
}

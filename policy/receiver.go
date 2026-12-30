package policy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The limits of what an agent may send. gRPC takes no larger input from the plugin either.
const (
	maxArtifact  = 256 << 20
	maxArtifacts = 1 << 30
	maxEvidence  = 32 << 20
	// apiLimit is the largest artifact that the API takes when nobody tells it another limit.
	apiLimit = 16 << 20
)

// Evidence is what an agent says of one policy and one subject.
type Evidence struct {
	Labels     map[string]string
	State      string    // satisfied or not-satisfied
	Violations []string  // the ids, sorted
	End        time.Time // the policy was evaluated right before
	// The digests of what the policy was evaluated with, or empty. Data is empty too when the policies have none.
	Bundle, Input, Data string
}

// Package is the policy's.
func (e Evidence) Package() string { return e.Labels["_policy"] }

// Capture is what came of one run of an agent.
type Capture struct {
	Evidence  []Evidence        // of policies, in the order in which it came
	Artifacts map[string][]byte // by digest
	Skipped   map[string]int    // by package, how often the agent's log says that a policy skipped a subject; see Log
	Debug     bool              // that log has lines of the plugin at the level debug. Without them it tells of nothing that was skipped
	Failed    int               // how often that log says that a policy could not be evaluated
	Unknown   []string          // the routes that were called and that nobody plays here
	Invalid   int               // pieces of evidence that nobody can use: not in the format, too large, or cut off and not sent again
	Large     int               // artifacts that the API refuses by default
	Types     [][]string        // the identity labels of each subject type that the plugin registered, one for each of its templates
	Refused   int               // calls that the receiver answered with an error, but for evidence, which Invalid has
}

// ErrOpen is about an agent that has ended while a call to the receiver was still open.
var ErrOpen = errors.New("a call of the agent was still open long after it ended")

// ParseEvidence reads the body of POST /api/evidence. It takes what it needs and leaves the rest unread: the format
// belongs to the API, and grows. Of a policy it has to have an outcome and a time.
func ParseEvidence(data []byte) (*Evidence, error) {
	var body struct {
		Labels map[string]string `json:"labels"`
		End    time.Time         `json:"end"`
		Status struct {
			State string `json:"state"`
		} `json:"status"`
		Props []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"props"`
		Artifacts struct {
			Bundle string `json:"bundle-digest"`
			Input  string `json:"input-digest"`
			Data   string `json:"policy-data-digest"`
		} `json:"policy-artifacts"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, fmt.Errorf("the evidence does not have its format: %T", err)
	}
	out := &Evidence{Labels: body.Labels, State: body.Status.State, End: body.End, Violations: []string{},
		Bundle: body.Artifacts.Bundle, Input: body.Artifacts.Input, Data: body.Artifacts.Data}
	for _, p := range body.Props {
		if p.Name == "_violation_id" {
			out.Violations = append(out.Violations, p.Value)
		}
	}
	slices.Sort(out.Violations)
	if out.Package() != "" && out.State != contract.PolicySatisfied && out.State != contract.PolicyNotSatisfied {
		return nil, errors.New("the evidence has no outcome")
	}
	if out.Package() != "" && !contract.PolicyTime(out.End) {
		return nil, errors.New("the evidence has no time of a policy")
	}
	return out, nil
}

// Receiver plays the CCF API for one run of an agent, on this machine only.
type Receiver struct {
	address string
	server  *http.Server
	ended   chan error

	mu      sync.Mutex
	capture Capture
	size    int
	most    int                        // of all artifacts together
	seen    map[[sha256.Size]byte]bool // evidence, so that one which is sent again counts once
	cut     []start                    // evidence that did not come whole, and not again so far
}

// start is the first part of a body, of which the rest did not come.
type start struct {
	length   int // of what came
	sum      [sha256.Size]byte
	declared int64 // the length of the whole, or -1
}

func (s start) of(body []byte) bool {
	return (s.length > 0 || s.declared >= 0) && len(body) >= s.length && (s.declared < 0 || s.declared == int64(len(body))) && sha256.Sum256(body[:s.length]) == s.sum
}

// Listen starts a receiver on a free port. Its address has a path that nobody can guess, because every program on this
// machine could send evidence to it otherwise.
func Listen(ctx context.Context) (*Receiver, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	var secret [16]byte
	_, _ = rand.Read(secret[:]) // it never fails
	prefix := "/" + hex.EncodeToString(secret[:])
	r := &Receiver{address: "http://" + l.Addr().String() + prefix, ended: make(chan error, 1), most: maxArtifacts, seen: map[[sha256.Size]byte]bool{},
		capture: Capture{Artifacts: map[string][]byte{}, Skipped: map[string]int{}}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/agent/artifacts", r.artifact)
	mux.HandleFunc("POST /api/evidence", r.evidence)
	mux.HandleFunc("POST /api/agent/subject-templates/batch", r.subjectTypes)
	for _, route := range []string{"POST /api/agent/risk-templates/batch", "POST /api/agent/heartbeat"} {
		mux.HandleFunc(route, func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.Copy(io.Discard, req.Body)
			answer(w, http.StatusCreated, map[string]any{"data": map[string]any{}})
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		if route := req.Method + " " + req.URL.Path; len(r.capture.Unknown) < 20 && !slices.Contains(r.capture.Unknown, route) {
			r.capture.Unknown = append(r.capture.Unknown, route)
		}
		r.capture.Refused++
		r.mu.Unlock()
		answer(w, http.StatusNotFound, map[string]any{"errors": map[string]any{"body": "harness policy check has no such route"}})
	})
	all := http.NewServeMux()
	all.Handle(prefix+"/", http.StripPrefix(prefix, mux))
	r.server = &http.Server{Handler: all, ReadHeaderTimeout: 10 * time.Second}
	go func() { r.ended <- r.server.Serve(l) }()
	return r, nil
}

// URL is the address for the agent's configuration.
func (r *Receiver) URL() string { return r.address }

// Close waits for the calls that are still under way and gives what came. The agent has ended before. When one does not end in
// time the error is ErrOpen, and nobody knows what is missing.
func (r *Receiver) Close(ctx context.Context) (*Capture, error) {
	if err := r.server.Shutdown(ctx); err != nil {
		_ = r.server.Close()
		return nil, fmt.Errorf("%w: %w", ErrOpen, err)
	}
	if err := <-r.ended; !errors.Is(err, http.ErrServerClosed) {
		return nil, fmt.Errorf("the receiver of the evidence ended too early: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.capture.Invalid += len(r.cut)
	return &r.capture, nil
}

func (r *Receiver) artifact(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxArtifact))
	refuse := func(status int, why string) {
		r.mu.Lock()
		r.capture.Refused++
		r.mu.Unlock()
		answer(w, status, map[string]any{"errors": map[string]any{"body": why}})
	}
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge, "the artifact is too large, or did not come whole")
		return
	}
	kind := req.Header.Get("Content-Type")
	if kind == "application/json" && !json.Valid(body) {
		refuse(http.StatusBadRequest, "the artifact is no JSON")
		return
	}
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	r.mu.Lock()
	_, known := r.capture.Artifacts[digest]
	full := !known && r.size+len(body) > r.most
	if !known && !full {
		r.capture.Artifacts[digest] = body
		r.size += len(body)
		if len(body) > apiLimit {
			r.capture.Large++
		}
	}
	r.mu.Unlock()
	if full {
		refuse(http.StatusRequestEntityTooLarge, "the artifacts of this run are too large")
		return
	}
	answer(w, http.StatusCreated, map[string]any{"digest": digest, "mediaType": kind, "sizeBytes": len(body)})
}

// subjectTypes keeps by which labels the plugin tells its subjects apart. A body that nobody can read tells of none, and the
// plugin goes on: what it registers matters only where a file says it too.
func (r *Receiver) subjectTypes(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Templates []struct {
			IdentityLabels []string `json:"identity-label-keys"`
		} `json:"templates"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxEvidence)).Decode(&body); err == nil {
		r.mu.Lock()
		for _, t := range body.Templates {
			if len(t.IdentityLabels) > 0 {
				r.capture.Types = append(r.capture.Types, t.IdentityLabels)
			}
		}
		r.mu.Unlock()
	}
	_, _ = io.Copy(io.Discard, req.Body)
	answer(w, http.StatusCreated, map[string]any{"data": map[string]any{}})
}

func (r *Receiver) evidence(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxEvidence))
	if err != nil { // it can come again, as after a connection that broke
		r.mu.Lock()
		r.cut = append(r.cut, start{len(body), sha256.Sum256(body), req.ContentLength})
		r.mu.Unlock()
		status := http.StatusBadRequest
		if _, large := errors.AsType[*http.MaxBytesError](err); large {
			status = http.StatusRequestEntityTooLarge
		}
		answer(w, status, map[string]any{"errors": map[string]any{"body": "the evidence did not come whole, or is too large"}})
		return
	}
	one, err := ParseEvidence(body)
	r.mu.Lock()
	sum := sha256.Sum256(body)
	if i := slices.IndexFunc(r.cut, func(s start) bool { return s.of(body) }); i >= 0 {
		r.cut = slices.Delete(r.cut, i, i+1)
	}
	switch {
	case err != nil:
		r.capture.Invalid++
	case one.Package() != "" && !r.seen[sum]: // the agent's own report has no policy
		r.seen[sum] = true
		r.capture.Evidence = append(r.capture.Evidence, *one)
	}
	r.mu.Unlock()
	if err != nil {
		answer(w, http.StatusBadRequest, map[string]any{"errors": map[string]any{"body": err.Error()}})
		return
	}
	answer(w, http.StatusCreated, map[string]any{"data": map[string]any{}})
}

func answer(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body) // the agent has gone
}

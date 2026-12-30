package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The labels that tell the evidence of one run of the agent from that of another. The clock of a container can differ from
// this machine's, so nothing here is decided by a time. No label of the agent goes into the id of an evidence.
const (
	runLabel    = "_e2e_run"   // the configuration, by its name
	roundLabel  = "_e2e_round" // the run of the agent
	policyLabel = "_policy"
)

// api reads the CCF API as its admin.
type api struct {
	base  string
	login func(context.Context) (string, error)
	http  *http.Client
	token string
	seen  func(token string)
}

func newAPI(base string, login func(context.Context) (string, error), seen func(string)) *api {
	// Without a proxy: the API is on this machine.
	return &api{base: strings.TrimSuffix(base, "/") + "/api", login: login, seen: seen, http: &http.Client{Timeout: time.Minute, Transport: &http.Transport{}}}
}

// statusError is an answer that is none. It has no text of the API, which can repeat what was sent.
type statusError struct {
	method, path string
	status       int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("the API answers %s %s with the status %d", e.method, e.path, e.status)
}

// attempts is how often a call is made that ends without an answer or with a status from 500 on.
const attempts = 3

func (a *api) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var err error
	for n := 1; n <= attempts; n++ {
		if n > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		err = a.once(ctx, method, path, query, body, out)
		e, answered := errors.AsType[*statusError](err)
		switch {
		case err == nil || ctx.Err() != nil:
			return err
		case answered && e.status == http.StatusUnauthorized:
			a.token = "" // it does not live for ever
		case answered && e.status < 500:
			return err
		}
	}
	return err
}

func (a *api) once(ctx context.Context, method, path string, query url.Values, body, out any) error {
	if a.token == "" {
		token, err := a.login(ctx)
		if err != nil {
			return fmt.Errorf("sign in to the API: %w", err)
		}
		a.token = token
		a.seen(token)
	}
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			return err
		}
	}
	address := a.base + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &statusError{method, path, resp.StatusCode}
	}
	if whole, ok := out.(*[]byte); ok {
		*whole, err = io.ReadAll(resp.Body)
		return err
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("the answer of the API to %s %s cannot be read (%T)", method, path, err)
	}
	return nil
}

// list reads all pages of a list.
func list[T any](ctx context.Context, a *api, method, path string, query url.Values, body any) ([]T, error) {
	all := []T{}
	for page := 1; ; page++ {
		q := url.Values{}
		for name, values := range query {
			q[name] = values
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("limit", "100") // the most that it gives
		var out struct {
			Data       []T `json:"data"`
			TotalPages int `json:"totalPages"`
		}
		if err := a.call(ctx, method, path, q, body, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Data...)
		if page >= out.TotalPages || len(out.Data) == 0 {
			return all, nil
		}
	}
}

// evidence is one record. ID is its own, and UUID that of its stream.
type evidence struct {
	ID     string `json:"id"`
	UUID   string `json:"uuid"`
	Labels []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"labels"`
	End    time.Time `json:"end"`
	Status struct {
		State string `json:"state"`
	} `json:"status"`
	Props []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"props"`
	// Subjects are what the API took the evidence for. Only a search has them, and nil is an API that does not say.
	Subjects *[]struct {
		UUID string `json:"subject-uuid"`
	} `json:"subject-references"`

	about []component // those of Subjects that are components
}

func (e evidence) label(name string) string {
	for _, l := range e.Labels {
		if l.Name == name {
			return l.Value
		}
	}
	return ""
}

func (e evidence) has(labels map[string]string) bool {
	for name, value := range labels {
		if e.label(name) != value {
			return false
		}
	}
	return true
}

// search gives the newest record of each stream, where that has the labels.
func (a *api) search(ctx context.Context, labels map[string]string) ([]evidence, error) {
	scopes := []any{}
	for name, value := range labels {
		scopes = append(scopes, map[string]any{"condition": map[string]string{"label": name, "operator": "=", "value": value}})
	}
	return list[evidence](ctx, a, http.MethodPost, "/evidence/search", nil,
		map[string]any{"filter": map[string]any{"scope": map[string]any{"query": map[string]any{"operator": "and", "scopes": scopes}}}})
}

// history gives every record of a stream.
func (a *api) history(ctx context.Context, stream string) ([]evidence, error) {
	return list[evidence](ctx, a, http.MethodGet, "/evidence/history/"+url.PathEscape(stream), nil, nil)
}

// risks counts those that belong to the stream of a record.
func (a *api) risks(ctx context.Context, record string) (int, error) {
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	err := a.call(ctx, http.MethodGet, "/evidence/"+url.PathEscape(record)+"/risks", nil, nil, &out)
	return len(out.Data), err
}

type subjectTemplate struct {
	Name              string   `json:"name"`
	IdentityLabelKeys []string `json:"identity-label-keys"`
}

func (a *api) subjectTemplates(ctx context.Context) ([]subjectTemplate, error) {
	return list[subjectTemplate](ctx, a, http.MethodGet, "/admin/subject-templates", nil, nil)
}

type riskTemplate struct {
	PolicyPackage string   `json:"policy-package"`
	ViolationIDs  []string `json:"violation-ids"`
	ThreatIDs     []struct {
		System string `json:"system"`
		ID     string `json:"id"`
	} `json:"threat-ids"`
	IsActive bool `json:"is-active"`
}

func (a *api) riskTemplates(ctx context.Context) ([]riskTemplate, error) {
	return list[riskTemplate](ctx, a, http.MethodGet, "/admin/risk-templates", nil, nil)
}

type component struct {
	UUID     string `json:"subject-uuid"`
	Title    string `json:"title"`
	Identity []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"identity"`
}

func (a *api) components(ctx context.Context) ([]component, error) {
	return list[component](ctx, a, http.MethodGet, "/subjects", url.Values{"kind": {"defined-component"}}, nil)
}

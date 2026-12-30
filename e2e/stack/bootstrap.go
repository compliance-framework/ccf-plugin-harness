package stack

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const adminEmail = "harness-admin@example.test"

// client reaches this machine only, and past any proxy of the environment.
var client = &http.Client{Transport: &http.Transport{DialContext: dialHere, DisableKeepAlives: true}, Timeout: 30 * time.Second}

// startAPI starts a database and the API, and fills them. Nothing of an earlier database is left.
func (s *Stack) startAPI(ctx context.Context) error {
	if err := s.endAgents(ctx); err != nil {
		return err
	}
	if err := s.engine.remove(ctx, s, "api", "postgres"); err != nil {
		return err
	}
	s.Settings.DatabasePassword, s.Settings.JWTSecret = newSecret(16), newSecret(32)
	s.Admin, s.Agent = Admin{Email: adminEmail, Password: newSecret(24)}, Agent{}
	if err := s.save(); err != nil {
		return err
	}
	if err := s.engine.up(ctx, s, false, "api"); err != nil {
		return s.explain(err, "api", "postgres")
	}
	if err := s.await(ctx, apiPatience, "api", func(ctx context.Context) error { return Answers(ctx, API+"/api/health/ready") }); err != nil {
		return err
	}
	if err := s.bootstrap(ctx); err != nil {
		return fmt.Errorf("the bootstrap of the API: %w", err)
	}
	s.Unused = true
	return s.save()
}

// endAgents removes the agents that a run left when it was killed. One that still works would call the next run's proxy, and
// what it does would count for that run.
func (s *Stack) endAgents(ctx context.Context) error {
	names, err := s.engine.agents(ctx, s.Settings.Start)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := s.engine.removeAgent(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

const apiPatience = 3 * time.Minute

// bootstrap makes the admin, the agent with its key, and the risk fixture.
func (s *Stack) bootstrap(ctx context.Context) error {
	// The command logs the password that it was given, and ends with 0 when it fails too. So nobody sees what it says but
	// when the sign-in fails, and then without the password.
	var said bytes.Buffer
	if err := s.engine.exec(ctx, s, Streams{Out: &said, Err: &said}, "api", "/api", "users", "add", "--email", s.Admin.Email, "--first-name", "Harness", "--last-name", "Admin", "--password", s.Admin.Password); err != nil {
		return errors.New(s.redact(err.Error()))
	}
	token, err := s.Token(ctx)
	if err != nil {
		return fmt.Errorf("%w. The command that made the user said: %s", err, s.redact(LastLines(said.String(), 5)))
	}
	var made struct {
		Data struct {
			ID           string `json:"id"`
			ClientID     string `json:"client-id"`
			ClientSecret string `json:"client-secret"`
		} `json:"data"`
	}
	if err := s.call(ctx, token, http.MethodPost, "/api/admin/agents", map[string]any{"name": "harness-agent", "description": fixtureTitle, "is-active": true}, &made); err != nil {
		return err
	}
	s.Agent.ID = made.Data.ID
	if err := s.call(ctx, token, http.MethodPost, "/api/admin/agents/"+s.Agent.ID+"/keys", map[string]any{"name": "harness-key", "never-expires": true}, &made); err != nil {
		return err
	}
	s.Agent.ClientID, s.Agent.ClientSecret = made.Data.ClientID, made.Data.ClientSecret
	if s.Agent.ID == "" || s.Agent.ClientID == "" || s.Agent.ClientSecret == "" {
		return errors.New("the API gave no key for the agent")
	}
	return s.loadFixture(ctx, token)
}

func (s *Stack) loadFixture(ctx context.Context, token string) error {
	f, err := newFixture(time.Now())
	if err != nil {
		return err
	}
	for _, name := range []string{"catalog", "profile", "system-security-plan"} { // each needs the one before it
		if err := s.engine.exec(ctx, s, Streams{In: bytes.NewReader(f.documents[name])}, "api", "/api", "oscal", "import", "--file", "/dev/stdin"); err != nil {
			return fmt.Errorf("the %s of the risk fixture: %w", name, err)
		}
	}
	// The import leaves import-profile as it is and ties nothing. Without this the plan has no controls, and no evidence
	// leads to it.
	if err := s.call(ctx, token, http.MethodPost, "/api/oscal/system-security-plans/"+f.plan+"/profiles", map[string]any{"profileId": f.profile}, nil); err != nil {
		return err
	}
	return s.call(ctx, token, http.MethodPost, "/api/filters", f.filter(s.Plugin), nil)
}

// Token signs the admin in and gives a bearer token for the API. The API decides how long it is good.
func (s *Stack) Token(ctx context.Context) (string, error) {
	var in struct {
		Data struct {
			Token string `json:"auth_token"`
		} `json:"data"`
	}
	if err := s.call(ctx, "", http.MethodPost, "/api/auth/login", s.Admin, &in); err != nil {
		return "", err
	}
	if in.Data.Token == "" {
		return "", infraf("the API gave the admin no token")
	}
	return in.Data.Token, nil
}

// call sends one request to the API. An error has its status and what it says, without the secrets of the stack.
func (s *Stack) call(ctx context.Context, token, method, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, API+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return infraf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return infraf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		return infraf("%s %s of the API answers %d: %s", method, path, resp.StatusCode, s.redact(cmp.Or(LastLines(string(data), 5), "nothing")))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return infraf("%s %s of the API answers with something else than JSON", method, path)
	}
	return nil
}

// Answers wants the status 200 of an address on this machine.
func Answers(ctx context.Context, url string) error {
	_, _, err := Ask(ctx, url)
	return err
}

// Ask gives the answer of an address on this machine, and wants its status to be 200.
func Ask(ctx context.Context, url string) (http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%s answers %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 4<<10)])))
	}
	return resp.Header, body, err
}

// LastLines gives the end of a text.
func LastLines(text string, n int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

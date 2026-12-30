package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/admin"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// emulator is the admin API of the one that runs.
type emulator struct {
	admin.Client
	older bool // it was built with a kit that cannot split a page
}

// newEmulator takes the address of the admin API, which ends with /_emu.
func newEmulator(base string) *emulator {
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{}}
	return &emulator{Client: admin.Client{Send: func(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+strings.TrimPrefix(path, "/_emu"), bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("the emulator does not answer: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		return resp.StatusCode, data, err
	}}}
}

// renew gives it the baseline for a round, with a second page for each list that can have one. A plugin that asks for a
// hundred items would get the whole list otherwise, and nobody would see that it takes the first page for all there is.
func (e *emulator) renew(ctx context.Context) error {
	if !e.older {
		if e.ResetSplit(ctx) == nil {
			return nil
		}
		if err := e.Reset(ctx); err != nil {
			return err // it has another reason
		}
		e.older = true
		return nil
	}
	return e.Reset(ctx)
}

func (e *emulator) seed(ctx context.Context, s *scenario) error {
	if err := e.Seed(ctx, s.doc); err != nil {
		return fmt.Errorf("%s of %s: %w", s.file, s.check.Repo, err)
	}
	return nil
}

func (e *emulator) state(ctx context.Context) (map[string]map[string]kit.Object, error) {
	data, err := e.Call(ctx, http.MethodGet, "/_emu/state", nil)
	if err != nil {
		return nil, err
	}
	var out map[string]map[string]kit.Object
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // a float64 does not hold every id
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("the state of the emulator cannot be read (%T)", err)
	}
	return out, nil
}

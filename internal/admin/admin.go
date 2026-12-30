// Package admin drives the admin API of a running emulator, which can be built with an older kit than this one.
package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Client calls an emulator through Send, by paths such as /_emu/reset.
type Client struct {
	Send func(ctx context.Context, method, path string, body []byte) (status int, answer []byte, err error)
}

// Reset puts the emulator back into its baseline.
func (c Client) Reset(ctx context.Context) error {
	return c.reset(ctx, contract.ResetRequest{Scenario: "baseline"})
}

// ResetSplit does the same, and has the emulator give lists on several pages that fit on one. One with an older kit refuses it.
func (c Client) ResetSplit(ctx context.Context) error {
	return c.reset(ctx, contract.ResetRequest{Scenario: "baseline", SplitPages: true})
}

func (c Client) reset(ctx context.Context, request contract.ResetRequest) error {
	body, err := contract.JSON(request)
	if err != nil {
		return err
	}
	_, err = c.Call(ctx, http.MethodPost, "/_emu/reset", body)
	return err
}

// Seed changes what is there by a scenario. The emulator has no use for what it says of a check, and an older one refuses a
// field of it that it does not know, so that is not sent.
func (c Client) Seed(ctx context.Context, s *contract.Scenario) error {
	state := *s
	state.Check = nil
	if state.State == nil { // it had to be there once
		state.State = map[string][]contract.StateEntry{}
	}
	body, err := contract.JSON(state)
	if err != nil {
		return err
	}
	_, err = c.Call(ctx, http.MethodPost, "/_emu/seed", body)
	return err
}

// Call gives the answer to one call. What the kit says of a refusal is a place and a rule, and no value.
func (c Client) Call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	status, answer, err := c.Send(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if status >= http.StatusMultipleChoices {
		var refused struct{ Error, At string }
		if json.Unmarshal(answer, &refused) != nil || refused.Error == "" {
			return nil, fmt.Errorf("%s answers with the status %d", path, status)
		}
		return nil, fmt.Errorf("the emulator refuses it: %s", strings.TrimPrefix(refused.At+": "+refused.Error, ": "))
	}
	return answer, nil
}

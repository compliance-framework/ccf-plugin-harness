// Package ratelimit counts the calls of every credential, as a vendor does.
package ratelimit

import (
	"sync"
	"time"
)

const (
	// Limit is how many calls a credential has in a window.
	Limit  = 5000
	window = time.Hour
)

// State is what a client is told after a call.
type State struct {
	Limit, Used, Remaining int
	Reset                  time.Time // by the real clock, with which clients compare it
}

// Budgets has the budget of every credential. Calls never use one up: only a fault makes an emulator
// say that a limit was reached, or else a long test would fail for its length.
type Budgets struct {
	mu   sync.Mutex
	used map[string]*budget
}

type budget struct {
	used  int
	reset time.Time
}

// Use counts a call.
func (b *Budgets) Use(credential string, now time.Time) State {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used == nil {
		b.used = map[string]*budget{}
	}
	u := b.used[credential]
	if u == nil || !now.Before(u.reset) {
		u = &budget{reset: now.Add(window)}
		b.used[credential] = u
	}
	u.used = min(u.used+1, Limit-1)
	return State{Limit: Limit, Used: u.used, Remaining: Limit - u.used, Reset: u.reset}
}

// Clear starts every budget again.
func (b *Budgets) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used = nil
}

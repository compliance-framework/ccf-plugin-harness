package ratelimit

import (
	"testing"
	"time"
)

func TestBudgets(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	var b Budgets
	b.Use("a", now)
	if got, want := b.Use("a", now.Add(time.Minute)), (State{Limit: 5000, Used: 2, Remaining: 4998, Reset: now.Add(time.Hour)}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := b.Use("b", now); got.Used != 1 {
		t.Errorf("another credential shares the budget: %+v", got)
	}
	if got := b.Use("a", now.Add(time.Hour)); got.Used != 1 || got.Reset != now.Add(2*time.Hour) {
		t.Errorf("after the window: %+v", got)
	}
	var last State
	for range Limit + 10 {
		last = b.Use("c", now)
	}
	if last.Remaining != 1 {
		t.Errorf("calls alone use the budget up: %+v", last)
	}
	b.Clear()
	if got := b.Use("c", now); got.Used != 1 {
		t.Errorf("after Clear: %+v", got)
	}
}

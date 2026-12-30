package conformance

import (
	"context"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Execute is Run without its subtests, for tests in which cases have to fail.
func Execute[C any](ctx context.Context, s Suite[C], dir string) (*contract.ConformanceResult, []string, error) {
	return ExecuteAt(ctx, s, dir, report.Debug)
}

// ExecuteAt does so at a log level.
func ExecuteAt[C any](ctx context.Context, s Suite[C], dir string, level report.Level) (*contract.ConformanceResult, []string, error) {
	d, err := newDriver(ctx, s, dir, level)
	if err != nil {
		return nil, nil, err
	}
	return d.run(ctx)
}

// ExecuteWithin gives every case less time.
func ExecuteWithin[C any](ctx context.Context, s Suite[C], dir string, limit time.Duration) (*contract.ConformanceResult, []string, error) {
	d, err := newDriver(ctx, s, dir, report.Debug)
	if err != nil {
		return nil, nil, err
	}
	d.limit = limit
	return d.run(ctx)
}

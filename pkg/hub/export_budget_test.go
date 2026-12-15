package hub

import (
	"context"
	"time"
)

// SetTrialInstallBudget shortens the per-method install budget for a test.
func SetTrialInstallBudget(d time.Duration) (restore func()) {
	old := trialInstallBudget
	trialInstallBudget = d
	return func() { trialInstallBudget = old }
}

// SetRollbackBudget shortens each server's rollback deadline for a test.
func SetRollbackBudget(d time.Duration) (restore func()) {
	old := rollbackBudget
	rollbackBudget = d
	return func() { rollbackBudget = old }
}

// DeployWithin exposes the budgeted deploy for tests.
func (h *Hub) DeployWithin(ctx context.Context, id string, install, window time.Duration) (Pair, error) {
	return h.deployWithin(ctx, id, install, window)
}

// SampleOnce runs one live-metrics poll (tests drive it instead of the loop).
func (h *Hub) SampleOnce(ctx context.Context) { h.sampleOnce(ctx) }

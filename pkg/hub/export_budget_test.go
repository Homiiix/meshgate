package hub

import "time"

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

package hub

import "time"

// SetTrialInstallBudget shortens the per-method install budget for a test.
func SetTrialInstallBudget(d time.Duration) (restore func()) {
	old := trialInstallBudget
	trialInstallBudget = d
	return func() { trialInstallBudget = old }
}

package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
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

// HasTunnelForTest exposes the check made before a create or import.
func (h *Hub) HasTunnelForTest(ctx context.Context, node, name string) (bool, error) {
	return h.hasTunnel(ctx, node, name)
}

// SetTestWindow shortens how long a fresh tunnel may take to answer.
func SetTestWindow(d time.Duration) (restore func()) {
	old := defaultTestWindow
	defaultTestWindow = d
	return func() { defaultTestWindow = old }
}

// SetUpdateResultWindow shortens how long the hub waits for an updated node
// to come back on a new version.
func SetUpdateResultWindow(d time.Duration) (restore func()) {
	old := updateResultWindow
	updateResultWindow = d
	return func() { updateResultWindow = old }
}

// SetTrialReconnectWait shortens how long a trial waits for a server that
// lost its hub connection.
func SetTrialReconnectWait(d time.Duration) (restore func()) {
	old := reconnectWait
	reconnectWait = d
	return func() { reconnectWait = old }
}

// SetTrialTimers shortens the live polling and leftover removal intervals.
// Call it before creating the hub, so they are restored after it closed.
func SetTrialTimers(t *testing.T, live, sweep, retry time.Duration) {
	a, b, c := speedLiveEvery, trialSweepDelay, trialRetryEvery
	speedLiveEvery, trialSweepDelay, trialRetryEvery = live, sweep, retry
	t.Cleanup(func() { speedLiveEvery, trialSweepDelay, trialRetryEvery = a, b, c })
}

// RemoveTrialPair is a trial's cleanup of one pair, as a preflight with a stale
// list of pairs would call it.
func (h *Hub) RemoveTrialPair(id string) error { return h.removeTrialPair(id) }

// Conflicts exposes the conflict table.
func Conflicts(a, b string) bool { return conflicts(a, b) }

// DropNodeForTest closes the hub's connection to a node, as a network drop
// would; the node reconnects on its own.
func (h *Hub) DropNodeForTest(id string) {
	h.cmu.Lock()
	c := h.conns[id]
	h.cmu.Unlock()
	if c != nil {
		c.close()
	}
}

// SetGitHubBase points release downloads at a test server.
func SetGitHubBase(u string) (restore func()) {
	old := githubBase
	githubBase = u
	return func() { githubBase = old }
}

// SetFetchLatestReleaseForTest answers the version check without GitHub.
func SetFetchLatestReleaseForTest(f func() (tag, htmlURL string, err error)) (restore func()) {
	old := fetchLatestRelease
	fetchLatestRelease = f
	return func() { fetchLatestRelease = old }
}

// SetHubUpdateForTest replaces the systemd launcher, the unit check and the
// log file used by the hub self-update.
func SetHubUpdateForTest(start func(slug string) error, running func() bool, logPath string) (restore func()) {
	oldStart, oldRunning, oldLog := startHubUpdateRun, hubUpdateRunning, hubUpdateLog
	if start != nil {
		startHubUpdateRun = start
	}
	if running != nil {
		hubUpdateRunning = running
	}
	if logPath != "" {
		hubUpdateLog = logPath
	}
	return func() {
		startHubUpdateRun, hubUpdateRunning, hubUpdateLog = oldStart, oldRunning, oldLog
	}
}

// PutPairUnchecked stores a pair without the reserved-name check, as older
// versions (or an interrupted trial) could leave one behind.
func (h *Hub) PutPairUnchecked(s PairSpec) (Pair, error) { return h.putPair(s) }

// DeployWithin exposes the budgeted deploy for tests.
func (h *Hub) DeployWithin(ctx context.Context, id string, install, window time.Duration) (Pair, error) {
	return h.deployWithin(ctx, id, install, window)
}

// SampleOnce runs one live-metrics poll (tests drive it instead of the loop).
func (h *Hub) SampleOnce(ctx context.Context) { h.sampleOnce(ctx) }

// SetPublicForTest installs a stand-in public certificate.
func (m *CertManager) SetPublicForTest(c tls.Certificate) {
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	c.Leaf = leaf
	m.mu.Lock()
	m.pub = &c
	m.mu.Unlock()
}

// SetMoveFreezeLimit shortens how long a move may pause changes.
func SetMoveFreezeLimit(d time.Duration) (restore func()) {
	old := moveFreezeLimit
	moveFreezeLimit = d
	return func() { moveFreezeLimit = old }
}

// SetMoveSwitchTimeout shortens how long a switch waits for servers.
func SetMoveSwitchTimeout(d time.Duration) (restore func()) {
	old := moveSwitchTimeout
	moveSwitchTimeout = d
	return func() { moveSwitchTimeout = old }
}

// MoveScriptForTest returns the script a move command serves.
func MoveScriptForTest(base, pin, cert, code, to, sums string, archs []string) string {
	return moveScript(base, pin, cert, code, to, sums, archs)
}

// HoldWork stands for a change still running (a deploy, test or update).
func (h *Hub) HoldWork() (release func()) {
	h.holdWork()
	return h.endWork
}

// TryWork reports whether a change could start now.
func (h *Hub) TryWork() error {
	if err := h.beginWork(); err != nil {
		return err
	}
	h.endWork()
	return nil
}

// HoldNode takes a server's turn: later changes there queue behind it.
func (h *Hub) HoldNode(ctx context.Context, id string) (release func(), err error) {
	return takeTurn(ctx, &h.opTurn, id)
}

// DropTestID makes a leftover look like one of a hub without test identities.
func (h *Hub) DropTestID(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.forgetTestLocked(h.st.Pairs[id].TestID)
	h.st.Pairs[id].TestID = ""
}

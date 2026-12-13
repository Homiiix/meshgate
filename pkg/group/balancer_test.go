package group

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func members(names ...string) []Member {
	out := make([]Member, len(names))
	for i, n := range names {
		out[i] = Member{Name: n, Addr: "127.0.0.1:" + strconv.Itoa(1000*(i+1)), Weight: 1}
	}
	return out
}

func at(offset time.Duration) time.Time { return t0.Add(offset) }

func mustPick(t *testing.T, b *Balancer, key string, now time.Time) string {
	t.Helper()
	m, err := b.Pick(key, now)
	if err != nil {
		t.Fatalf("Pick: %v", err)
	}
	return m.Name
}

// TestFailoverPrefersConfiguredOrderAndOnlyMovesOnFailure is the core
// requirement: one active exit, and traffic moves only when it dies.
func TestFailoverPrefersConfiguredOrderAndOnlyMovesOnFailure(t *testing.T) {
	b, err := New(PolicyFailover, members("a", "b", "c"), Options{FailThreshold: 2, RecoverThreshold: 3})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if got := mustPick(t, b, "", at(0)); got != "a" {
			t.Fatalf("pick %d = %q, want a", i, got)
		}
	}

	// One failure is not enough: a single dropped probe must not switch exits.
	b.Report("a", false, "timeout", at(0))
	if got := mustPick(t, b, "", at(0)); got != "a" {
		t.Fatalf("after one failure = %q, want a (hysteresis)", got)
	}

	// The second consecutive failure demotes it.
	b.Report("a", false, "timeout", at(time.Second))
	if got := mustPick(t, b, "", at(time.Second)); got != "b" {
		t.Fatalf("after two failures = %q, want b", got)
	}

	// c is still standby: b failing twice moves to c, not back to a.
	b.Report("b", false, "refused", at(2*time.Second))
	b.Report("b", false, "refused", at(2*time.Second))
	if got := mustPick(t, b, "", at(2*time.Second)); got != "c" {
		t.Fatalf("after b fails = %q, want c", got)
	}
	if n := b.Healthy(); n != 1 {
		t.Fatalf("healthy = %d, want 1", n)
	}
}

// TestRecoveryRestoresPrimary proves a location that comes back is used again,
// which is what "full redundancy" means over a long window.
func TestRecoveryRestoresPrimary(t *testing.T) {
	b, err := New(PolicyFailover, members("a", "b"), Options{FailThreshold: 2, RecoverThreshold: 3, Cooldown: -1})
	if err != nil {
		t.Fatal(err)
	}
	b.Report("a", false, "", at(0))
	b.Report("a", false, "", at(0))
	if got := mustPick(t, b, "", at(0)); got != "b" {
		t.Fatalf("expected failover to b, got %q", got)
	}

	// Two successes are not enough to trust the member again.
	b.Report("a", true, "", at(time.Second))
	b.Report("a", true, "", at(time.Second))
	if got := mustPick(t, b, "", at(time.Second)); got != "b" {
		t.Fatalf("premature recovery: %q", got)
	}

	b.Report("a", true, "", at(2*time.Second))
	if got := mustPick(t, b, "", at(2*time.Second)); got != "a" {
		t.Fatalf("after recovery = %q, want a", got)
	}
}

// TestCooldownStopsFlapping guards against a link that dies and revives every
// probe cycle emptying the group.
func TestCooldownStopsFlapping(t *testing.T) {
	opts := Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: 10 * time.Second}
	b, err := New(PolicyFailover, members("a", "b"), opts)
	if err != nil {
		t.Fatal(err)
	}
	b.Report("a", false, "down", at(0)) // demoted, silenced until +10s
	if got := mustPick(t, b, "", at(0)); got != "b" {
		t.Fatalf("expected b, got %q", got)
	}

	// Inside the cooldown, neither recovery nor further failure is accepted.
	b.Report("a", true, "", at(time.Second))
	if got := mustPick(t, b, "", at(time.Second)); got != "b" {
		t.Fatalf("cooldown did not suppress recovery: %q", got)
	}

	// After the cooldown the report counts again.
	b.Report("a", true, "", at(11*time.Second))
	if got := mustPick(t, b, "", at(11*time.Second)); got != "a" {
		t.Fatalf("after cooldown = %q, want a", got)
	}
}

// TestBalanceHonoursWeights checks both the ratio and the smoothness: a weighted
// picker that serves 3:1 in long bursts is useless for short Xray connections.
func TestBalanceHonoursWeights(t *testing.T) {
	b, err := New(PolicyBalance, []Member{
		{Name: "a", Addr: "127.0.0.1:1000", Weight: 3},
		{Name: "b", Addr: "127.0.0.1:2000", Weight: 1},
	}, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	var seq []string
	for i := 0; i < 400; i++ {
		name := mustPick(t, b, "", at(0))
		counts[name]++
		seq = append(seq, name)
	}
	if counts["a"] != 300 || counts["b"] != 100 {
		t.Fatalf("distribution = %v, want a=300 b=100", counts)
	}
	// Smooth WRR interleaves: b must appear within the first four picks.
	seenB := false
	for _, n := range seq[:4] {
		if n == "b" {
			seenB = true
		}
	}
	if !seenB {
		t.Fatalf("b never served in the first 4 picks: %v", seq[:4])
	}
}

// TestBalanceSkipsDownMembers proves weighting never sends to a dead member once
// it is demoted, and that the surviving weight is fully honoured.
func TestBalanceSkipsDownMembers(t *testing.T) {
	b, err := New(PolicyBalance, []Member{
		{Name: "a", Addr: "127.0.0.1:1000", Weight: 1},
		{Name: "b", Addr: "127.0.0.1:2000", Weight: 1},
	}, Options{FailThreshold: 1, RecoverThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	b.Report("a", false, "", at(0))
	for i := 0; i < 50; i++ {
		if got := mustPick(t, b, "", at(time.Minute)); got != "b" {
			t.Fatalf("pick %d served by demoted member %q", i, got)
		}
	}
}

// TestStickyKeepsAClientOnOneExit is the session-affinity requirement.
func TestStickyKeepsAClientOnOneExit(t *testing.T) {
	b, err := New(PolicySticky, members("a", "b", "c"), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	first := mustPick(t, b, "192.0.2.10:1111", at(0))
	for i := 0; i < 20; i++ {
		if got := mustPick(t, b, "192.0.2.10:1111", at(0)); got != first {
			t.Fatalf("client moved from %q to %q while healthy", first, got)
		}
	}
	// Different clients should not all land on one member.
	spread := map[string]bool{}
	for i := 0; i < 40; i++ {
		spread[mustPick(t, b, "198.51.100."+strconv.Itoa(i)+":9", at(0))] = true
	}
	if len(spread) < 2 {
		t.Fatalf("sticky collapsed every client onto one member: %v", spread)
	}
}

// TestStickyRepinsOnlyWhenItsExitFails checks the client follows a failover and
// then stays put, instead of bouncing between exits.
func TestStickyRepinsOnlyWhenItsExitFails(t *testing.T) {
	opts := Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: 0}
	b, err := New(PolicySticky, members("a", "b"), opts)
	if err != nil {
		t.Fatal(err)
	}
	key := "203.0.113.5:2222"
	first := mustPick(t, b, key, at(0))

	b.Report(first, false, "down", at(0))
	second := mustPick(t, b, key, at(time.Second))
	if second == first {
		t.Fatalf("did not re-pin after %q failed", first)
	}
	for i := 0; i < 10; i++ {
		if got := mustPick(t, b, key, at(time.Minute)); got != second {
			t.Fatalf("client bounced to %q, want stable %q", got, second)
		}
	}
}

// TestAllMembersDownIsAnError makes the failure explicit rather than picking a
// dead member and hanging the user's connection.
func TestAllMembersDownIsAnError(t *testing.T) {
	b, err := New(PolicyFailover, members("a", "b"), Options{FailThreshold: 1, RecoverThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	b.Report("a", false, "", at(0))
	b.Report("b", false, "", at(0))
	if _, err := b.Pick("", at(0)); !errors.Is(err, ErrNoHealthyMember) {
		t.Fatalf("err = %v, want ErrNoHealthyMember", err)
	}
}

func TestValidationAndPolicyParsing(t *testing.T) {
	if _, err := New(PolicyFailover, nil, DefaultOptions()); err == nil {
		t.Fatal("empty member list accepted")
	}
	if _, err := New(PolicyFailover, []Member{{Name: "a", Addr: "x"}, {Name: "a", Addr: "y"}}, DefaultOptions()); err == nil {
		t.Fatal("duplicate member accepted")
	}
	if _, err := New(PolicyFailover, []Member{{Name: "", Addr: "x"}}, DefaultOptions()); err == nil {
		t.Fatal("member without a name accepted")
	}
	for in, want := range map[string]Policy{
		"": PolicyFailover, "failover": PolicyFailover, "ACTIVE-PASSIVE": PolicyFailover,
		"balance": PolicyBalance, "rr": PolicyBalance,
		"sticky": PolicySticky, "affinity": PolicySticky,
	} {
		if got, ok := NormalizePolicy(in); !ok || got != want {
			t.Fatalf("NormalizePolicy(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	if _, ok := NormalizePolicy("random"); ok {
		t.Fatal("unknown policy accepted")
	}
	// Unset weight defaults to 1 so a hand-written config still balances.
	b, _ := New(PolicyBalance, []Member{{Name: "a", Addr: "127.0.0.1:1"}}, DefaultOptions())
	if got := b.Members()[0].Weight; got != 1 {
		t.Fatalf("default weight = %d, want 1", got)
	}
}

// TestConcurrentPicksAndReports runs under -race to prove the listener can call
// into the balancer from many goroutines.
func TestConcurrentPicksAndReports(t *testing.T) {
	b, err := New(PolicyBalance, members("a", "b", "c"), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				m, err := b.Pick("", at(0))
				if err != nil {
					continue
				}
				b.Report(m.Name, j%17 != 0, "", at(0))
				_ = b.Status()
			}
		}(i)
	}
	wg.Wait()

	// Under contention members may well be demoted; what must hold is that the
	// balancer stays consistent and that a recovering path is used again.
	for _, m := range b.Members() {
		for i := 0; i < 3; i++ {
			b.Report(m.Name, true, "", at(time.Hour))
		}
	}
	if n := b.Healthy(); n != len(b.Members()) {
		t.Fatalf("healthy = %d after recovery, want %d", n, len(b.Members()))
	}
}

func TestFormatRendersTable(t *testing.T) {
	b, err := New(PolicyFailover, members("a", "b"), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	out := b.Format()
	for _, want := range []string{"NAME", "ADDRESS", "a", "b", "up"} {
		if !strings.Contains(out, want) {
			t.Fatalf("Format missing %q:\n%s", want, out)
		}
	}
}

// TestPartialOptionsKeepWhatTheCallerSet guards a real trap: setting only one
// field of Options must not silently discard it in favour of the defaults.
func TestPartialOptionsKeepWhatTheCallerSet(t *testing.T) {
	// Only Cooldown is set. The thresholds must still default to two failures,
	// and the caller's cooldown must survive.
	b, err := New(PolicyFailover, members("a", "b"), Options{Cooldown: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	b.Report("a", false, "", at(0))
	if got := mustPick(t, b, "", at(0)); got != "a" {
		t.Fatalf("one failure demoted a; threshold was not defaulted: %q", got)
	}
	b.Report("a", false, "", at(0))
	if got := mustPick(t, b, "", at(0)); got != "b" {
		t.Fatalf("two failures did not demote a: %q", got)
	}
	// The caller's one-minute cooldown is in force, so a single success just
	// after the failure cannot bring it back.
	b.Report("a", true, "", at(time.Second))
	if got := mustPick(t, b, "", at(time.Second)); got != "b" {
		t.Fatalf("cooldown was discarded: %q", got)
	}
}

// TestEmptyOptionsTakeDefaults covers the zero-value path used by Config.
func TestEmptyOptionsTakeDefaults(t *testing.T) {
	b, err := New(PolicyFailover, members("a", "b"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if b.opts != DefaultOptions() {
		t.Fatalf("opts = %+v, want the defaults %+v", b.opts, DefaultOptions())
	}
}

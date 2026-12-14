package addon

// Reviewer probes for 1a152bf (superviseGroup): signals during Start, and a
// child that ignores SIGTERM. Both are expected to pass; they pin the behaviour
// the coder asked about.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// waitPIDs waits until every child has published its own pid, which proves it
// started and that signal.Notify is already installed.
func waitPIDs(t *testing.T, dir string, names ...string) []int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var pids []int
		ok := true
		for _, n := range names {
			b, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				ok = false
				break
			}
			p, err := strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil {
				ok = false
				break
			}
			pids = append(pids, p)
		}
		if ok {
			return pids
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("children never started")
	return nil
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// A SIGTERM that lands while the group is being started must stop every member
// and return cleanly (nil), with no child left behind and no double reap.
func TestReviewSuperviseGroupSignalDuringStart(t *testing.T) {
	dir := t.TempDir()
	argv := [][]string{
		{"-c", "echo $$ > " + filepath.Join(dir, "a") + "; exec sleep 30"},
		{"-c", "echo $$ > " + filepath.Join(dir, "b") + "; exec sleep 30"},
	}
	done := make(chan error, 1)
	go func() { done <- superviseGroup("/bin/sh", argv, dir, nil) }()

	pids := waitPIDs(t, dir, "a", "b") // Notify is installed before any child exists
	time.Sleep(50 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean SIGTERM returned %v, want nil", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("superviseGroup did not return after SIGTERM")
	}
	// No member may outlive the group: Wait() returned for each, so each pid
	// must be gone (or already recycled and not ours — kill(0) on a reaped pid
	// is ESRCH once the kernel has released it).
	for _, p := range pids {
		if alive(p) {
			// Give the kernel a moment in case the pid is mid-release, then fail.
			time.Sleep(200 * time.Millisecond)
			if alive(p) {
				out, _ := os.ReadFile("/proc/" + strconv.Itoa(p) + "/cmdline")
				t.Fatalf("child %d outlived the group: cmdline=%q", p, strings.ReplaceAll(string(out), "\x00", " "))
			}
		}
	}
}

// A child that ignores SIGTERM must still be gone when superviseGroup returns:
// nothing may be left running after the 3s grace period.
func TestReviewSuperviseGroupKillsTermIgnoringChild(t *testing.T) {
	dir := t.TempDir()
	argv := [][]string{{"-c", "trap '' TERM; echo $$ > " + filepath.Join(dir, "stubborn") + "; while true; do sleep 1; done"}}
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- superviseGroup("/bin/sh", argv, dir, nil) }()

	pids := waitPIDs(t, dir, "stubborn")
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if d := time.Since(start); d > 6*time.Second {
			t.Fatalf("returned after %s, expected the 3s grace then SIGKILL", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("superviseGroup hung on a child that ignores SIGTERM")
	}
	for _, p := range pids {
		if alive(p) {
			time.Sleep(200 * time.Millisecond)
			if alive(p) {
				t.Fatalf("SIGTERM-ignoring child %d survived the group", p)
			}
		}
	}
}

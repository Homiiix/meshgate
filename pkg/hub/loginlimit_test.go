package hub_test

import (
	"sync"
	"testing"
)

// Parallel wrong logins from one address used to pass the "5 failures"
// check together (it was counted only after each slow password check), so a
// flood could make far more guesses and run many 16 MiB hashes at once.
func TestParallelLoginGuessesAreLimited(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetCredentials("owner", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _ := r.client().do("POST", "/api/login", map[string]string{"username": "owner", "password": "wrong guess!!"}, nil)
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[401] > 5 || codes[429] < 15 {
		t.Fatalf("answers %v: want at most 5 password checks, the rest refused", codes)
	}
	// The right password is refused too while the address is blocked.
	if code, _ := r.client().do("POST", "/api/login", map[string]string{"username": "owner", "password": "correct horse battery"}, nil); code != 429 {
		t.Fatalf("blocked address could still sign in: %d", code)
	}
}

// A successful sign-in does not use up one of the five tries.
func TestSuccessfulLoginsAreNotCountedAsFailures(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetCredentials("owner", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if code, out := r.client().do("POST", "/api/login", map[string]string{"username": "owner", "password": "correct horse battery"}, nil); code != 200 {
			t.Fatalf("sign-in %d refused: %d %v", i+1, code, out)
		}
	}
}

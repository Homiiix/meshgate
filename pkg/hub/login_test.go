package hub_test

import (
	"strings"
	"testing"

	"meshgate/pkg/hub"
)

func TestLoginNeedsTheUsernameToo(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetCredentials("Owner.1", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if u := r.hub.User(); u != "owner.1" {
		t.Fatalf("username stored as %q, want lowercase", u)
	}
	c := r.client()
	for _, tc := range []struct {
		user, pw string
		want     int
	}{
		{"admin", "correct horse battery", 401},
		{"owner.1", "wrong password!!", 401},
		{"", "correct horse battery", 401},
		{"OWNER.1", "correct horse battery", 200}, // names are case-insensitive
	} {
		code, out := c.do("POST", "/api/login", map[string]string{"username": tc.user, "password": tc.pw}, nil)
		if code != tc.want {
			t.Fatalf("login %q: %d, want %d (%v)", tc.user, code, tc.want, out)
		}
		if code == 401 && !strings.Contains(out["error"].(string), "username or password") {
			t.Fatalf("the error must not say which part was wrong: %v", out)
		}
	}
}

func TestPasswordChangeKeepsTheUsername(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetCredentials("boss", "correct horse battery")
	if err := r.hub.SetPassword("another long password"); err != nil {
		t.Fatal(err)
	}
	if r.hub.User() != "boss" {
		t.Fatalf("user changed to %q", r.hub.User())
	}
	c := r.client()
	if code, _ := c.do("POST", "/api/login", map[string]string{"username": "boss", "password": "another long password"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}
}

func TestBadUsernamesRefused(t *testing.T) {
	for _, u := range []string{"ab", "a b", "../x", "-dash", strings.Repeat("a", 33), "ali;rm"} {
		if _, err := hub.NormalizeUser(u); err == nil {
			t.Fatalf("%q accepted", u)
		}
	}
}

// Hubs created before usernames existed log in as "admin".
func TestOldHubLogsInAsAdmin(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword("correct horse battery") // no username ever set
	if r.hub.User() != hub.DefaultUser {
		t.Fatalf("user %q", r.hub.User())
	}
	c := r.client()
	if code := c.login("correct horse battery"); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
}

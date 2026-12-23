package hub

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"meshgate/pkg/lazyre"
)

// DefaultUser is the dashboard login name until the owner picks another one
// (also what hubs created before usernames existed use).
const DefaultUser = "admin"

var userRe = lazyre.New(`^[a-z0-9][a-z0-9._-]{2,31}$`)

// NormalizeUser lowercases and validates a login name.
func NormalizeUser(u string) (string, error) {
	u = strings.ToLower(strings.TrimSpace(u))
	if !userRe.MatchString(u) {
		return "", errors.New("username must be 3-32 characters: a-z, 0-9, '.', '_' or '-'")
	}
	return u, nil
}

// SetCredentials sets the dashboard username and password. An empty user
// keeps the current one. Every session ends.
func (h *Hub) SetCredentials(user, pw string) error {
	if len(pw) < 10 {
		return errors.New("password must be at least 10 characters")
	}
	if len(pw) > 256 {
		return errors.New("password is too long")
	}
	h.mu.Lock()
	cur := DefaultUser
	if h.st.Owner != nil && h.st.Owner.User != "" {
		cur = h.st.Owner.User
	}
	h.mu.Unlock()
	if user == "" {
		user = cur
	}
	u, err := NormalizeUser(user)
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hash := hashPassword(pw, salt)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.st.Owner = &ownerRec{User: u, Salt: salt, Hash: hash}
	h.endAllSessions()
	_ = os.Remove(filepath.Join(h.opt.Dir, "initial-password")) // the generated one is no longer valid
	return h.saveLocked()
}

// SetPassword changes the password and keeps the username.
func (h *Hub) SetPassword(pw string) error { return h.SetCredentials("", pw) }

// User is the dashboard login name.
func (h *Hub) User() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.Owner == nil || h.st.Owner.User == "" {
		return DefaultUser
	}
	return h.st.Owner.User
}

// HasPassword reports whether an owner login is set.
func (h *Hub) HasPassword() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.st.Owner != nil
}

// checkLogin compares both the name and the password in constant time; the
// password hash is computed even for a wrong name so timing reveals nothing.
func (h *Hub) checkLogin(user, pw string) bool {
	h.mu.Lock()
	o := h.st.Owner
	h.mu.Unlock()
	if o == nil {
		return false
	}
	want := o.User
	if want == "" {
		want = DefaultUser
	}
	u := strings.ToLower(strings.TrimSpace(user))
	userOK := subtle.ConstantTimeCompare([]byte(u), []byte(want)) == 1
	pwOK := subtle.ConstantTimeCompare(hashPassword(pw, o.Salt), o.Hash) == 1
	return userOK && pwOK
}

package hub

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testPhrase = "test only: four words"

func backupFixture(t *testing.T) (*Hub, string) {
	t.Helper()
	dir := t.TempDir()
	_, pin, err := LoadOrCreateCert(dir, []string{"old.test"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Dir: dir, CertSHA256: pin, PublicURL: "wss://old.test:8443/v1/node"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	if err = h.SetCredentials("owner", "fixture login"); err != nil {
		t.Fatal(err)
	}
	return h, filepath.Join(t.TempDir(), "move.mgb")
}

func TestBackupRejectsDamageAndConflicts(t *testing.T) {
	h, file := backupFixture(t)
	if _, err := CreateBackup(h.Dir(), file, "short"); err == nil {
		t.Fatal("weak passphrase")
	}
	if _, err := CreateBackup(h.Dir(), file, testPhrase); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBackup(h.Dir(), file, testPhrase); err == nil {
		t.Fatal("overwrote backup")
	}
	if b, err := os.ReadFile(file); err != nil || !bytes.Equal(original, b) {
		t.Fatal("changed backup")
	}
	dest := filepath.Join(t.TempDir(), "target")
	if _, err := ReadBackup(file, "wrong passphrase", dest); err == nil {
		t.Fatal("accepted wrong passphrase")
	}
	changed := bytes.Clone(original)
	changed[len(changed)/2] ^= 128
	for _, bad := range [][]byte{changed, original[:len(original)-1], []byte("MGB2")} {
		if err := os.WriteFile(file+".bad", bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadBackup(file+".bad", testPhrase, dest); err == nil {
			t.Fatal("corruption not detected")
		}
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Fatal("partial restore")
		}
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := ReadBackup(file, testPhrase, dest); results <- err }()
	}
	a, b := <-results, <-results
	if (a == nil) == (b == nil) {
		t.Fatal("expected exactly one successful restore", a, b)
	}
	if err := os.WriteFile(filepath.Join(dest, "hub.json"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBackup(file, testPhrase, dest); err == nil {
		t.Fatal("replaced existing hub")
	}
	if b, err := os.ReadFile(filepath.Join(dest, "hub.json")); err != nil || string(b) != "keep" {
		t.Fatal("changed target")
	}
}

func TestBackupRefusesUnsafeSource(t *testing.T) {
	h, file := backupFixture(t)
	dir := h.Dir()
	reject := func() {
		t.Helper()
		if _, err := CreateBackup(dir, file, testPhrase); err == nil {
			t.Fatal("unsafe backup accepted")
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("published invalid backup")
		}
	}
	env := filepath.Join(dir, "hub.env")
	if err := os.WriteFile(env, []byte("MESHGATE_HUB_PUBLIC_CERT=1\nEXTRA=1"), 0600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.WriteFile(env, []byte("MESHGATE_HUB_PUBLIC_CERT=0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.st.Pairs["orphan"] = &Pair{ID: "orphan"}
	if err := h.save(); err != nil {
		t.Fatal(err)
	}
	reject()
	delete(h.st.Pairs, "orphan")
	if err := h.save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "acme")); err != nil {
		t.Fatal(err)
	}
	reject()
	h, file = backupFixture(t)
	dir = h.Dir()
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	reject()
	h, file = backupFixture(t)
	dir = h.Dir()
	h.st.HubKeySeed = nil
	if err := h.save(); err != nil {
		t.Fatal(err)
	}
	reject()
}

func TestBackupPhraseLengthAndMetadata(t *testing.T) {
	h, file := backupFixture(t)
	if _, err := CreateBackup(h.Dir(), file, "کم‌طول"); err == nil {
		t.Error("accepted fewer than 12 characters")
	}
	s := snapshot{Created: time.Now(), Version: "\x1b[0m", State: h.st}
	s.State.SessionKey = nil
	s.Cert, _ = os.ReadFile(filepath.Join(h.Dir(), "cert.pem"))
	s.Key, _ = os.ReadFile(filepath.Join(h.Dir(), "key.pem"))
	if _, err := s.validate(); err == nil {
		t.Error("unsafe version in report")
	}
	s.Version = "1000.0.0"
	if _, err := s.validate(); err == nil {
		t.Error("allowed downgrade")
	}
}

func TestBackupMemberLimit(t *testing.T) {
	h, file := backupFixture(t)
	s := snapshot{Created: time.Now(), Version: "1.0.0", State: h.st}
	s.State.SessionKey = nil
	s.Cert, _ = os.ReadFile(filepath.Join(h.Dir(), "cert.pem"))
	s.Key, _ = os.ReadFile(filepath.Join(h.Dir(), "key.pem"))
	if _, err := s.validate(); err != nil {
		t.Fatal(err)
	}
	s.Cert = append(s.Cert, bytes.Repeat([]byte(" "), 1<<20)...)
	raw, err := json.Marshal(&s)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, headerSize)
	copy(header, backupMagic)
	rand.Read(header[len(backupMagic):])
	a, err := backupCipher(testPhrase, header)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, append(header, a.Seal(nil, nil, raw, header)...), 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "new")
	for _, dir := range []string{"", dest} {
		if _, err := ReadBackup(file, testPhrase, dir); err == nil {
			t.Error("accepted oversized member")
		}
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Error("published state")
	}
}

func TestBackupNearLimit(t *testing.T) {
	h, file := backupFixture(t)
	// A compact source can fit the archive but grow past the limit if indented.
	for i := range 500 {
		id := strconv.Itoa(i)
		h.st.Nodes[id] = &NodeRec{ID: id, PubKey: h.key.Public().(ed25519.PublicKey)}
	}
	base, err := json.Marshal(h.st)
	if err != nil {
		t.Fatal(err)
	}
	h.st.Nodes["0"].Software = strings.Repeat("x", backupLimit-len(base)-8192)
	raw, err := json.Marshal(h.st)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(h.statePath(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = CreateBackup(h.Dir(), file, testPhrase); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "new")
	if _, err = ReadBackup(file, testPhrase, dest); err != nil {
		t.Fatal(err)
	}
	if _, err = CreateBackup(dest, file+".again", testPhrase); err != nil {
		t.Fatal(err)
	}
	// Starting a hub rotates session data and can cause another save.
	r, err := New(Options{Dir: dest})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err = r.save(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(r.statePath()); err != nil || fi.Size() > backupLimit {
		t.Fatal("normal save broke portability", err)
	}
	if _, err = CreateBackup(dest, file+".restart", testPhrase); err != nil {
		t.Fatal(err)
	}
}

func TestBackupRoundTrip(t *testing.T) {
	h, file := backupFixture(t)
	for _, id := range []string{"a", "b"} {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		h.st.Nodes[id] = &NodeRec{ID: id, Name: "office-" + id, PubKey: pub}
	}
	h.st.Pairs["p"] = &Pair{ID: "p", PairSpec: PairSpec{Name: "web", Iran: "a", Kharej: "b", Method: "tcp", Ports: []string{"8443"}, BackupMethod: "ws", Profile: "eco"}, Revision: 4}
	h.st.Groups = map[string]*Group{"g": {ID: "g", GroupSpec: GroupSpec{Name: "edge", Iran: "a", Port: 80, Members: []GroupMemberSpec{{Pair: "p", Target: 443}}}, Local: map[string]int{"p": 32123}}}
	h.st.LastTrials = map[string]*TrialView{"a|b": {Best: "tcp", Iran: "a", Kharej: "b"}}
	h.st.Sessions = map[string]time.Time{"old": time.Now().Add(time.Hour)}
	if _, err := h.NewJoinToken(time.Hour); err != nil {
		t.Fatal(err)
	}
	cert, _, err := LoadOrCreateCert(h.Dir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cm, err := NewCertManager(cert, "", h.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cm.accountKey(); err != nil {
		t.Fatal(err)
	}
	chain, err := os.ReadFile(filepath.Join(h.Dir(), "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cm.chainPath(), chain, 0600); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"hub.env": "MESHGATE_HUB_PUBLIC_CERT=1\n", "initial-password": "never copy", "unrelated": "not for export"} {
		if err := os.WriteFile(filepath.Join(h.Dir(), name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	info, err := CreateBackup(h.Dir(), file, testPhrase)
	if err != nil {
		t.Fatal(err)
	}
	if info.Nodes != 2 || info.Pairs != 1 || info.Groups != 1 {
		t.Fatal(info)
	}
	raw, err := os.ReadFile(file)
	if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte("office-a")) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("missing or cleartext backup", err)
	}
	if got, err := ReadBackup(file, testPhrase, ""); err != nil || !reflect.DeepEqual(got, info) {
		t.Fatal(got, err)
	}
	dest := filepath.Join(t.TempDir(), "new")
	if _, err := ReadBackup(file, testPhrase, dest); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cert.pem", "key.pem", "acme/account.key", "acme/cert.pem", "hub.env"} {
		before, err := os.ReadFile(filepath.Join(h.Dir(), name))
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"initial-password", "unrelated", "admin.sock"} {
		if _, err := os.Lstat(filepath.Join(dest, name)); !os.IsNotExist(err) {
			t.Fatal(name, err)
		}
	}
	for _, path := range []string{file, dest, filepath.Join(dest, "acme"), filepath.Join(dest, "key.pem"), filepath.Join(dest, "hub.json")} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm()&0077 != 0 {
			t.Fatal(path, err)
		}
	}
	_, pin, err := LoadOrCreateCert(dest, nil)
	if err != nil || pin != h.CertSHA256() {
		t.Fatal("pin changed", err)
	}
	r, err := New(Options{Dir: dest})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.key.Equal(h.key) || !r.checkLogin("owner", "fixture login") || !reflect.DeepEqual(h.st.Nodes, r.st.Nodes) || !reflect.DeepEqual(h.st.Pairs, r.st.Pairs) || !reflect.DeepEqual(h.st.Groups, r.st.Groups) || !reflect.DeepEqual(h.st.LastTrials, r.st.LastTrials) {
		t.Fatal("lost identity or configuration")
	}
	if len(r.st.Joins)+len(r.st.Sessions) != 0 || bytes.Equal(r.st.SessionKey, h.st.SessionKey) || len(h.st.Joins) != 1 || len(h.st.Sessions) != 1 {
		t.Fatal("reused transient access or mutated source")
	}
}

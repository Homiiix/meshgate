package hub

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sys/unix"

	"meshgate/pkg/atomicfile"
	"meshgate/pkg/lazyre"
	"meshgate/pkg/version"
)

// MGB1 fixes the KDF parameters and authenticates the entire header (magic +
// random salt). GCM prepends its own nonce. No filenames come from the archive.
const (
	backupMagic       = "MGB1"
	headerSize        = len(backupMagic) + 16
	backupLimit       = 32 << 20
	backupMemberLimit = 1 << 20
)

// BackupInfo is safe to print; the snapshot itself must never go to the dashboard.
type BackupInfo struct {
	Created    time.Time `json:"created"`
	Version    string    `json:"version"`
	Nodes      int       `json:"nodes"`
	Pairs      int       `json:"pairs"`
	Groups     int       `json:"groups"`
	CertSHA256 string    `json:"cert_sha256"`
}

type snapshot struct {
	Created                        time.Time
	Version                        string
	State                          state
	Cert, Key, Env, Account, Chain []byte
}

func (s *snapshot) files() map[string]*[]byte {
	return map[string]*[]byte{"cert.pem": &s.Cert, "key.pem": &s.Key, "hub.env": &s.Env, "acme/account.key": &s.Account, "acme/cert.pem": &s.Chain}
}

var backupVersion = lazyre.New(`^v?[0-9][0-9A-Za-z.+_-]{0,79}$`)

func (s *snapshot) validate() (BackupInfo, error) {
	var zero BackupInfo
	st := &s.State
	if _, ok := parseSemver(s.Version); !ok || !backupVersion.MatchString(s.Version) || s.Created.IsZero() || newerVersion(s.Version, version.Version) {
		return zero, errors.New("invalid backup metadata or newer MeshGate version; update the destination")
	}
	if len(st.HubKeySeed) != ed25519.SeedSize || st.Owner == nil || len(st.Owner.Salt) != 16 || len(st.Owner.Hash) != 32 || st.Nodes == nil || st.Pairs == nil || len(st.Joins)+len(st.Sessions)+len(st.SessionKey) != 0 {
		return zero, errors.New("incomplete hub identity, login or inventory, or unexpected session data")
	}
	if st.Owner.User != "" && !userRe.MatchString(st.Owner.User) {
		return zero, errors.New("invalid dashboard username")
	}
	for name, data := range s.files() {
		if *data != nil && (len(*data) == 0 || len(*data) > backupMemberLimit) {
			return zero, fmt.Errorf("%s is empty or too large", name)
		}
	}
	cert, err := tls.X509KeyPair(s.Cert, s.Key)
	if err != nil {
		return zero, errors.New("invalid pinned hub certificate or key")
	}
	if s.Chain != nil {
		if _, err = tls.X509KeyPair(s.Chain, s.Key); err != nil {
			return zero, errors.New("invalid public certificate or key mismatch")
		}
	}
	if s.Account != nil {
		block, _ := pem.Decode(s.Account)
		if block == nil {
			return zero, errors.New("invalid ACME account key")
		}
		if _, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
			return zero, errors.New("invalid ACME account key")
		}
	}
	// hub.env is consumed by systemd as root. Never restore arbitrary variables.
	if s.Env != nil {
		switch strings.TrimSuffix(string(s.Env), "\n") {
		case "MESHGATE_HUB_PUBLIC_CERT=1", "MESHGATE_HUB_PUBLIC_CERT=0":
		default:
			return zero, errors.New("unsupported hub.env; only MESHGATE_HUB_PUBLIC_CERT=0 or 1 is portable")
		}
	}
	for id, n := range st.Nodes {
		if id == "" || n == nil || n.ID != id || len(n.PubKey) != ed25519.PublicKeySize {
			return zero, errors.New("invalid server identity")
		}
	}
	for id, p := range st.Pairs {
		if id == "" || p == nil || p.ID != id || p.Iran == p.Kharej || st.Nodes[p.Iran] == nil || st.Nodes[p.Kharej] == nil {
			return zero, errors.New("invalid tunnel or missing server")
		}
		if p.State == StateDeploying || isTrialPairName(p.Name) {
			return zero, errors.New("finish the deployment or connection test before backing up")
		}
	}
	for id, g := range st.Groups {
		if id == "" || g == nil || g.ID != id || st.Nodes[g.Iran] == nil || len(g.Members) == 0 {
			return zero, errors.New("invalid group")
		}
		for _, m := range g.Members {
			if p := st.Pairs[m.Pair]; p == nil || p.Iran != g.Iran {
				return zero, errors.New("invalid group tunnel reference")
			}
		}
	}
	for _, trial := range st.LastTrials {
		if trial == nil {
			return zero, errors.New("invalid test history")
		}
	}
	pin := sha256.Sum256(cert.Certificate[0])
	return BackupInfo{s.Created, s.Version, len(st.Nodes), len(st.Pairs), len(st.Groups), hex.EncodeToString(pin[:])}, nil
}

func backupCipher(pass string, header []byte) (cipher.AEAD, error) {
	if utf8.RuneCountInString(strings.TrimSpace(pass)) < 12 {
		return nil, errors.New("use a backup passphrase of at least 12 characters")
	}
	key := argon2.IDKey([]byte(pass), header[len(backupMagic):], 3, 64*1024, 4, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func readRegular(dir int, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file or is too large", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is empty or too large", name)
	}
	return b, nil
}

func decodeBackup(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(v) != nil {
		return errors.New("invalid or incompatible hub data; check the source and MeshGate version")
	}
	return nil
}

// CreateBackup reads the last atomically published hub.json. The TLS identity
// is stable across public cert renewals. Never bootstrap missing state here.
func CreateBackup(dir, file, pass string) (BackupInfo, error) {
	info, sealed, err := sealBackup(dir, pass)
	if err != nil {
		return BackupInfo{}, err
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".mgb-*")
	if err != nil {
		return BackupInfo{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(sealed); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return BackupInfo{}, err
	}
	return info, publishBackup(f.Name(), file)
}

// sealBackup returns the encrypted MGB1 archive of the hub state in dir.
func sealBackup(dir, pass string) (BackupInfo, []byte, error) {
	var zero BackupInfo
	const flags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	root, err := unix.Open(dir, flags, 0)
	if err != nil {
		return zero, nil, err
	}
	defer unix.Close(root)
	raw, err := readRegular(root, "hub.json", backupLimit)
	if err != nil {
		return zero, nil, err
	}
	s := snapshot{Created: time.Now().UTC(), Version: version.Version}
	if err = decodeBackup(raw, &s.State); err != nil {
		return zero, nil, err
	}
	s.State.Joins, s.State.Sessions, s.State.SessionKey = nil, nil, nil
	acme, err := unix.Openat(root, "acme", flags, 0)
	if err == nil {
		defer unix.Close(acme)
	} else if !errors.Is(err, unix.ENOENT) {
		return zero, nil, err
	}
	for name, data := range s.files() {
		base := root
		if filepath.Dir(name) == "acme" {
			if acme < 0 {
				continue
			}
			base = acme
		}
		*data, err = readRegular(base, filepath.Base(name), backupMemberLimit)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return zero, nil, err
		}
	}
	info, err := s.validate()
	if err != nil {
		return zero, nil, err
	}
	raw, err = json.Marshal(&s)
	if err != nil {
		return zero, nil, err
	}
	header := make([]byte, headerSize)
	copy(header, backupMagic)
	rand.Read(header[len(backupMagic):])
	a, err := backupCipher(pass, header)
	if err != nil {
		return zero, nil, err
	}
	if len(raw)+headerSize+a.Overhead() > backupLimit {
		return zero, nil, errors.New("hub backup exceeds 32 MiB")
	}
	return info, append(header, a.Seal(nil, nil, raw, header)...), nil
}

// ReadBackup verifies and reports an archive. With a nonempty destination it
// also publishes the complete state in a NEW directory; never starts a hub.
func ReadBackup(file, pass, dest string) (BackupInfo, error) {
	var zero BackupInfo
	raw, err := readRegular(unix.AT_FDCWD, file, backupLimit)
	if err != nil {
		return zero, err
	}
	if len(raw) < headerSize || !bytes.HasPrefix(raw, []byte(backupMagic)) {
		return zero, errors.New("not a supported MeshGate backup")
	}
	header := raw[:headerSize]
	a, err := backupCipher(pass, header)
	if err != nil {
		return zero, err
	}
	plain, err := a.Open(nil, nil, raw[headerSize:], header)
	if err != nil {
		return zero, errors.New("wrong passphrase or damaged backup")
	}
	var s snapshot
	if err = decodeBackup(plain, &s); err != nil {
		return zero, err
	}
	info, err := s.validate()
	if err != nil || dest == "" {
		return info, err
	}
	dest = filepath.Clean(dest)
	stage, err := os.MkdirTemp(filepath.Dir(dest), ".hub-restore-*")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(stage)
	stateJSON, err := marshalState(&s.State)
	if err != nil {
		return zero, err
	}
	files := s.files()
	files["hub.json"] = &stateJSON
	for name, data := range files {
		if *data == nil {
			continue
		}
		path := filepath.Join(stage, name)
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return zero, err
		}
		if err = atomicfile.Write(path, *data, 0600); err != nil {
			return zero, err
		}
	}
	return info, publishBackup(stage, dest)
}

func publishBackup(stage, dest string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("cannot publish %s (choose an unused path): %w", dest, err)
	}
	return nil
}

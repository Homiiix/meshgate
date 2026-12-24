package hub

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
	"meshgate/pkg/version"
)

// One-line server install. The command shown under "Add server":
//
//	curl -fsSk --pinnedpubkey 'sha256//<hub key>' https://hub:8443/install/<code> | sudo bash
//
// -k because the hub certificate is self-signed; --pinnedpubkey makes curl
// refuse any other server, so the script can only come from this hub. <code>
// is the join token's single-use secret: the script and bundle are served
// only while it is unused and unexpired, and the script joins the server with
// the full token.
//
// The script installs the hub's own MeshGate version from its GitHub release
// (checked against the release's SHA256SUMS). Only when GitHub cannot be
// reached, or the hub runs a build that is not on GitHub, does it download the
// copy of the offline bundle the hub was installed from (Options.BundleDir),
// so Iran servers without internet access still only need to reach the hub.

// githubBase serves release downloads (a variable for tests).
var githubBase = "https://github.com"

var releaseVersion = lazyre.New(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// githubRelease is the release a new server installs from GitHub: the hub's
// own version, so servers match the hub. "" when this hub runs a build that
// was never published (an -rc or development build).
func githubRelease() string {
	if releaseVersion.MatchString(version.Version) {
		return version.Version
	}
	return ""
}

// SPKIPin returns curl's --pinnedpubkey value for a certificate.
func SPKIPin(der []byte) (string, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

func (h *Hub) bundleDir() string {
	if h.opt.BundleDir != "" {
		return h.opt.BundleDir
	}
	return filepath.Join(h.opt.Dir, "bundle")
}

// Never include a backup placed in the bundle directory in a join or update.
// This is the release layout from scripts/build-release.sh, not a generic tar.
var bundleFile = lazyre.New(`^(SHA256SUMS|install\.sh|meshgate-kernel\.sh|LICENSE|NOTICE|THIRD_PARTY_LICENSES|OFFLINE\.txt|meshgate(-(engine|hub))?-linux-(amd64|arm64|armv7)|meshgate(@|-(engine@|agent|hub|panel|proxy|node|watchdog@))\.service)$`)
var archFile = lazyre.New(`^meshgate-linux-(amd64|arm64|armv7)$`)

// Check the opened file, not just its name: a backup can even be named
// after a release asset, or replace a file between listing and streaming.
func openBundleFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var prefix [len(backupMagic)]byte
	_, err = f.ReadAt(prefix[:], 0)
	if (err != nil && err != io.EOF) || string(prefix[:]) == backupMagic {
		f.Close()
		return nil, errors.New("not a release asset")
	}
	return f, nil
}

// bundleInfo lists the files the hub can serve and the CPU types they cover.
func (h *Hub) bundleInfo() (files []string, archs []string) {
	ents, err := os.ReadDir(h.bundleDir())
	if err != nil {
		return nil, nil
	}
	have := map[string]bool{}
	for _, e := range ents {
		if !e.Type().IsRegular() || !bundleFile.MatchString(e.Name()) {
			continue
		}
		f, err := openBundleFile(filepath.Join(h.bundleDir(), e.Name()))
		if err != nil {
			continue
		}
		f.Close()
		files = append(files, e.Name())
		have[e.Name()] = true
		if m := archFile.FindStringSubmatch(e.Name()); m != nil {
			archs = append(archs, m[1])
		}
	}
	if !have["install.sh"] || !have["SHA256SUMS"] || !have["meshgate-kernel.sh"] {
		return nil, nil
	}
	sort.Strings(archs)
	return files, archs
}

// hubBaseURL is https://host:port for the address nodes dial.
func (h *Hub) hubBaseURL() string {
	u, err := url.Parse(h.opt.PublicURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return "https://" + u.Host
}

// InstallCommand is the one-line install command for a fresh join token, or
// "" when this hub has no bundle to serve.
func (h *Hub) InstallCommand(token string) string {
	j, err := control.ParseJoinToken(token)
	if err != nil || h.opt.SPKIPin == "" || h.hubBaseURL() == "" {
		return ""
	}
	if _, archs := h.bundleInfo(); len(archs) == 0 {
		return ""
	}
	return fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/install/%s | sudo bash", h.opt.SPKIPin, h.hubBaseURL(), j.Secret)
}

var secretRe = lazyre.New(`^[A-Za-z0-9_-]{16,128}$`)

// joinSecretUsable reports whether secret belongs to an unused, unexpired join
// token, without consuming it (enrollment does that).
func (h *Hub) joinSecretUsable(secret string) bool {
	if !secretRe.MatchString(secret) {
		return false
	}
	sum := sha256.Sum256([]byte(secret))
	h.mu.Lock()
	defer h.mu.Unlock()
	j, ok := h.st.Joins[hex.EncodeToString(sum[:])]
	return ok && !j.Used && time.Now().Before(j.Expires)
}

func (h *Hub) tokenForSecret(secret string) (string, error) {
	return control.JoinToken{Hub: h.opt.PublicURL, Secret: secret, CertSHA256: h.opt.CertSHA256, HubKey: h.key.Public().(ed25519.PublicKey)}.Encode()
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// serveInstall answers GET /install/{code} (the script) and
// GET /install/{code}/bundle.tar.gz (the bundle).
func (h *Hub) serveInstall(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if m, ok := h.MovedTo(); ok {
		moveText(w, http.StatusGone, `echo "✗ This hub moved to https://`+m.To+`. Use Add server there." >&2; exit 1`)
		return
	}
	if !h.joinSecretUsable(code) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintln(w, `echo "✗ This install command expired (1 hour) or was already used. In the dashboard click Add server for a new one." >&2; exit 1`)
		return
	}
	files, archs := h.bundleInfo()
	if len(archs) == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, `echo "✗ The hub has no MeshGate package to hand out. Reinstall the hub from the offline bundle with: install.sh --hub" >&2; exit 1`)
		return
	}
	if r.PathValue("file") == "bundle.tar.gz" {
		h.writeBundle(w, files)
		return
	}
	if r.PathValue("file") != "" {
		http.NotFound(w, r)
		return
	}
	tok, err := h.tokenForSecret(code)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, installScript(h.hubBaseURL(), h.opt.SPKIPin, code, tok, h.opt.PublicURL, archs, githubBase, version.RepoSlug, githubRelease()))
}

// writeBundle streams the bundle directory as meshgate-offline/*.tar.gz.
func (h *Hub) writeBundle(w http.ResponseWriter, files []string) {
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "no-store")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	tw := tar.NewWriter(gz)
	for _, name := range files {
		if err := addFile(tw, filepath.Join(h.bundleDir(), name), "meshgate-offline/"+name); err != nil {
			return // the client sees a truncated archive and tar fails
		}
	}
	_ = tw.Close()
	_ = gz.Close()
}

func addFile(tw *tar.Writer, path, name string) error {
	f, err := openBundleFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	mode := int64(0o644)
	if st.Mode()&0o111 != 0 {
		mode = 0o755
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func installScript(base, pin, code, token, hubURL string, archs []string, gh, repo, ver string) string {
	// Everything runs inside main(), so bash reads the whole script before
	// running any of it (the script itself arrives on stdin). The helper
	// functions only define; they see main's locals (bash scoping is dynamic).
	return `#!/usr/bin/env bash
# MeshGate: install on this server and join the hub ` + base + `
# Generated by the hub. Single use, valid for one hour.
set -euo pipefail
die() { echo "✗ $*" >&2; exit 1; }

# from_github installs release v$VER from GitHub. It returns 1 only when
# nothing was installed (GitHub unreachable, no such release, a download or
# checksum failed), so the hub's copy can be used instead.
from_github() {
  local url="$GH/$REPO/releases/download/v$VER" want rc=0
  echo "▸ Downloading MeshGate $VER from GitHub (github.com/$REPO)..."
  mkdir -p "$T/gh"
  if ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 -o "$T/gh/SHA256SUMS" "$url/SHA256SUMS" ||
     ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 -o "$T/gh/install.sh" "$url/install.sh"; then
    echo "! GitHub is not reachable from this server, or has no release v$VER." >&2
    return 1
  fi
  want="$(awk '$2 == "install.sh" && length($1) == 64 {print $1; exit}' "$T/gh/SHA256SUMS")"
  if [ -z "$want" ] || ! command -v sha256sum >/dev/null || [ "$(sha256sum < "$T/gh/install.sh" | cut -d' ' -f1)" != "$want" ]; then
    echo "! The installer from GitHub does not match the release checksums." >&2
    return 1
  fi
  # stderr is copied to a file to tell where a failure happened.
  { MESHGATE_REPO="$REPO" MESHGATE_VERSION="v$VER" MESHGATE_NO_MENU=1 bash "$T/gh/install.sh" </dev/null 2>&1 1>&3 3>&- |
      tee "$T/gh.err" >&2; } 3>&1 || rc=$?
  [ "$rc" = 0 ] && return 0
  # The installer downloads and verifies everything before changing anything.
  grep -q '^MESHGATE_FAILURE prepare-assets ' "$T/gh.err" && return 1
  exit "$rc"
}

from_hub() {
  case " $ARCHS " in *" $A "*) ;; *) die "the hub has no MeshGate build for $A (it has: $ARCHS); install the hub from the universal bundle" ;; esac
  command -v tar >/dev/null || die "tar is required"
  echo "▸ Downloading MeshGate from the hub..."
  curl -fsSk --pinnedpubkey "$PIN" --retry 3 --connect-timeout 15 --max-time 600 -o "$T/mg.tar.gz" "$HUB/install/$CODE/bundle.tar.gz" \
    || die "download from the hub failed"
  tar --no-same-owner -xzf "$T/mg.tar.gz" -C "$T" || die "the package from the hub is damaged; try again"
  MESHGATE_NO_MENU=1 bash "$T/meshgate-offline/install.sh" </dev/null
}

main() {
  local HUB=` + shQuote(base) + ` PIN=` + shQuote(pin) + ` CODE=` + shQuote(code) + `
  local TOKEN=` + shQuote(token) + ` HUBWS=` + shQuote(hubURL) + ` ARCHS=` + shQuote(strings.Join(archs, " ")) + `
  local GH=` + shQuote(gh) + ` REPO=` + shQuote(repo) + ` VER=` + shQuote(ver) + `
  [ "$(id -u)" = 0 ] || die "run it as root: ... | sudo bash"
  command -v curl >/dev/null || die "curl is required"
  local A
  case "$(uname -m)" in
    x86_64|amd64) A=amd64 ;; aarch64|arm64) A=arm64 ;; armv7l|armv7|armv8l|armhf) A=armv7 ;;
    *) die "unsupported CPU $(uname -m)" ;;
  esac
  T="$(mktemp -d)"; trap 'rm -rf "${T:-}"' EXIT # T global: the trap runs after main returns
  if [ -z "$VER" ]; then
    echo "▸ This hub runs a MeshGate build that is not published on GitHub; installing the hub's copy."
    from_hub
  elif ! from_github; then
    echo "▸ Installing MeshGate from the hub instead."
    from_hub
  fi
  if /usr/local/bin/meshgate node status 2>/dev/null | grep -qF "hub:  $HUBWS"; then
    echo "✓ This server was already joined to this hub; MeshGate is updated."
    return 0
  fi
  echo "▸ Joining the hub..."
  /usr/local/bin/meshgate node join "$TOKEN" ${MESHGATE_NAME:+-name "$MESHGATE_NAME"} </dev/null
  echo "✓ Done. This server now shows as online in the dashboard: $HUB"
}
main "$@"
`
}

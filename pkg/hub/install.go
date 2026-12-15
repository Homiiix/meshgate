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
	"regexp"
	"sort"
	"strings"
	"time"

	"meshgate/pkg/control"
)

// One-line server install. The hub keeps a copy of the offline bundle it was
// installed from (Options.BundleDir) and serves it to a server that runs the
// command shown under "Add server":
//
//	curl -fsSk --pinnedpubkey 'sha256//<hub key>' https://hub:8443/install/<code> | sudo bash
//
// -k because the hub certificate is self-signed; --pinnedpubkey makes curl
// refuse any other server, so the script and bundle can only come from this
// hub. <code> is the join token's single-use secret: the script and bundle
// are served only while it is unused and unexpired, and the script joins the
// server with the full token. Iran servers without internet access only need
// to reach the hub.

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

var bundleFile = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._-]{0,80}$`)
var archFile = regexp.MustCompile(`^meshgate-linux-(amd64|arm64|armv7)$`)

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

var secretRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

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
	fmt.Fprint(w, installScript(h.hubBaseURL(), h.opt.SPKIPin, code, tok, h.opt.PublicURL, archs))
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
	f, err := os.Open(path)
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

func installScript(base, pin, code, token, hubURL string, archs []string) string {
	// Everything runs inside main(), so bash reads the whole script before
	// running any of it (the script itself arrives on stdin).
	return `#!/usr/bin/env bash
# MeshGate: install on this server and join the hub ` + base + `
# Generated by the hub. Single use, valid for one hour.
set -euo pipefail
main() {
  local HUB=` + shQuote(base) + ` PIN=` + shQuote(pin) + ` CODE=` + shQuote(code) + `
  local TOKEN=` + shQuote(token) + ` HUBWS=` + shQuote(hubURL) + ` ARCHS=` + shQuote(strings.Join(archs, " ")) + `
  die() { echo "✗ $*" >&2; exit 1; }
  [ "$(id -u)" = 0 ] || die "run it as root: ... | sudo bash"
  command -v curl >/dev/null || die "curl is required"
  command -v tar >/dev/null || die "tar is required"
  local A
  case "$(uname -m)" in
    x86_64|amd64) A=amd64 ;; aarch64|arm64) A=arm64 ;; armv7l|armv7|armv8l|armhf) A=armv7 ;;
    *) die "unsupported CPU $(uname -m)" ;;
  esac
  case " $ARCHS " in *" $A "*) ;; *) die "the hub has no MeshGate build for $A (it has: $ARCHS); install the hub from the universal bundle" ;; esac
  T="$(mktemp -d)"; trap 'rm -rf "${T:-}"' EXIT # T global: the trap runs after main returns
  echo "▸ Downloading MeshGate from the hub..."
  curl -fsSk --pinnedpubkey "$PIN" --retry 3 --connect-timeout 15 --max-time 600 -o "$T/mg.tar.gz" "$HUB/install/$CODE/bundle.tar.gz" \
    || die "download from the hub failed"
  tar --no-same-owner -xzf "$T/mg.tar.gz" -C "$T" || die "the package from the hub is damaged; try again"
  MESHGATE_NO_MENU=1 bash "$T/meshgate-offline/install.sh" </dev/null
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

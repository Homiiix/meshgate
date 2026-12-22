package node

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
)

// maxUpdateBundle bounds the compressed bundle a node will download/extract.
const maxUpdateBundle = 512 << 20

// updateSystemdRun starts the detached installer unit. A variable so unit tests
// can inspect the arguments and script without starting a real update.
var updateSystemdRun = func(args ...string) ([]byte, error) {
	return exec.Command("systemd-run", args...).CombinedOutput()
}

// Update is the node half of the hub's "Update" button. It downloads the
// hub's offline bundle over the pinned TLS certificate, checks the node's
// signed fetch proof, verifies every archive entry stays under
// meshgate-offline/, extracts it to a private temp dir, and starts the
// installer in a transient systemd unit outside meshgate-node's cgroup so the
// node restart does not kill the update. It returns when the installer ends
// (normally the installer's restart of meshgate-node ends this process
// first) and reports an installer failure with its last output lines.
func (e *TunnelExecutor) Update(ctx context.Context) error {
	id, err := LoadIdentity(e.StoreDir)
	if err != nil {
		return fmt.Errorf("not joined to a hub: %w", err)
	}
	u, err := url.Parse(id.Hub)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid hub address %q", id.Hub)
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Minute) // download and unpack
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, "https://"+u.Host+"/v1/node/update-bundle", nil)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	req.Header.Set("X-MG-Node", id.Node)
	req.Header.Set("X-MG-Time", strconv.FormatInt(now, 10))
	req.Header.Set("X-MG-Sig", base64.StdEncoding.EncodeToString(control.SignFetch(id.Key, id.Node, control.UpdateBundleTag, now)))
	resp, err := pinnedHTTPClient(id.CertSHA256).Do(req)
	if err != nil {
		return fmt.Errorf("download update from hub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("hub refused the update bundle: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	dir, err := os.MkdirTemp("", "meshgate-update-")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := extractUpdateBundle(resp.Body, dir); err != nil {
		return fmt.Errorf("unpack update bundle: %w", err)
	}
	install := filepath.Join(dir, "meshgate-offline", "install.sh")
	if st, err := os.Stat(install); err != nil || !st.Mode().IsRegular() {
		return errors.New("update bundle has no install.sh")
	}
	if st, err := os.Stat(filepath.Join(dir, "meshgate-offline", "SHA256SUMS")); err != nil || !st.Mode().IsRegular() {
		return errors.New("update bundle has no SHA256SUMS")
	}
	qdir := shellQuote(dir)
	result := filepath.Join(e.StoreDir, "update.result")
	logPath := filepath.Join(e.StoreDir, "update.log")
	_ = os.Remove(result)
	// The result is written after cleanup, so seeing it means the run is over.
	// Output also goes to the journal of the transient unit (tee).
	script := "#!/usr/bin/env bash\nset -o pipefail\nD=" + qdir + "\nR=" + shellQuote(result) + "\nL=" + shellQuote(logPath) + "\n" +
		"trap 'rc=$?; rm -rf -- \"$D\"; echo \"$rc\" > \"$R.tmp\" && mv -f \"$R.tmp\" \"$R\"' EXIT\n" +
		"MESHGATE_NO_MENU=1 bash \"$D/meshgate-offline/install.sh\" </dev/null 2>&1 | tee \"$L\"\n"
	runner := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(runner, []byte(script), 0o755); err != nil {
		return err
	}
	unit := fmt.Sprintf("meshgate-update-%d", time.Now().Unix())
	out, err := updateSystemdRun("--unit", unit, "--collect", "--quiet", "--description=MeshGate node update", "/bin/bash", runner)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("start updater (systemd-run): %s", msg)
	}
	ok = true // the updater unit owns and removes dir now
	// Wait for the installer. On success it restarts meshgate-node, which
	// ends this process (the hub then sees the new version); a failure is
	// reported to the hub with the installer's last lines.
	return waitUpdateResult(ctx, result, logPath, unit)
}

// updateWaitLimit bounds how long the node waits for the installer.
var updateWaitLimit = 4 * time.Minute

func waitUpdateResult(ctx context.Context, result, logPath, unit string) error {
	ctx, cancel := context.WithTimeout(ctx, updateWaitLimit)
	defer cancel()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		if b, err := os.ReadFile(result); err == nil {
			rc := strings.TrimSpace(string(b))
			if rc == "0" {
				return nil
			}
			return fmt.Errorf("installer failed (exit %s): %s", rc, installerTail(logPath))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("installer still running after %v; on this server run: journalctl -u %s", updateWaitLimit, unit)
		case <-tick.C:
		}
	}
}

var ansiRe = lazyre.New(`\x1b\[[0-9;]*[A-Za-z]`)

// installerTail returns the installer's last few output lines, without colors.
func installerTail(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "no installer output"
	}
	var lines []string
	for _, l := range strings.Split(ansiRe.ReplaceAllString(string(b), ""), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > 6 {
		lines = lines[len(lines)-6:]
	}
	s := strings.Join(lines, " | ")
	if len(s) > 800 {
		s = "…" + s[len(s)-800:]
	}
	return s
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// extractUpdateBundle unpacks a hub bundle tar.gz, accepting only regular
// files and directories under meshgate-offline/ (no symlinks, no traversal).
func extractUpdateBundle(r io.Reader, dir string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	for {
		hd, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(hd.Name)
		if name == "meshgate-offline" || strings.HasPrefix(name, "meshgate-offline/") {
			// allowed
		} else {
			return fmt.Errorf("unexpected entry %q", hd.Name)
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("unsafe entry %q", hd.Name)
		}
		dst := filepath.Join(dir, name)
		if hd.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return err
			}
			continue
		}
		if hd.Typeflag != tar.TypeReg && hd.Typeflag != tar.TypeRegA {
			return fmt.Errorf("unsupported entry type %d for %q", hd.Typeflag, hd.Name)
		}
		if hd.Size < 0 || hd.Size > maxUpdateBundle || total+hd.Size > maxUpdateBundle {
			return errors.New("update bundle is too large")
		}
		total += hd.Size
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if hd.Mode&0o111 != 0 {
			mode = 0o755
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(f, tr, hd.Size)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.Chmod(dst, mode); err != nil {
			return err
		}
	}
	return nil
}

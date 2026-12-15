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
// node restart does not kill the update. It returns once the installer starts.
func (e *TunnelExecutor) Update(ctx context.Context) error {
	id, err := LoadIdentity(e.StoreDir)
	if err != nil {
		return fmt.Errorf("not joined to a hub: %w", err)
	}
	u, err := url.Parse(id.Hub)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid hub address %q", id.Hub)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+u.Host+"/v1/node/update-bundle", nil)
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
	script := "#!/usr/bin/env bash\nset -e\nD=" + qdir + "\ntrap 'rm -rf -- \"$D\"' EXIT\n" +
		"MESHGATE_NO_MENU=1 bash \"$D/meshgate-offline/install.sh\" </dev/null\n"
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
	return nil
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

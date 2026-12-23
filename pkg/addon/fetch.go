// Package addon runs third-party tunnel tools (rathole, frp, hysteria2, …) as
// MeshGate methods. Binaries are pinned by SHA-256 and fetched lazily: from the
// hub first (Iran servers often cannot reach GitHub), then from upstream.
package addon

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"

	"meshgate/pkg/atomicfile"
)

// Archive formats of release assets.
const (
	FormatRaw   = "raw"
	FormatGz    = "gz" // a single gzip-compressed binary
	FormatTarGz = "tar.gz"
	FormatZip   = "zip"
)

// Asset is one pinned release file for one OS/architecture.
type Asset struct {
	URL    string // upstream download URL (empty when Embedded is set)
	SHA256 string // hex SHA-256 of the asset file (archive or raw binary)
	Member string // path of the binary inside the archive ("" for raw)
	Format string
	// Embedded holds the asset's exact bytes when MeshGate carries it in its
	// own binary. It is used before any fetcher or upstream download, so no
	// network request is made for it.
	Embedded []byte
}

var ErrChecksum = errors.New("addon: download does not match the pinned SHA-256")

// budgetReader fails once more than left bytes have been read.
type budgetReader struct {
	r    io.Reader
	left int64
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errors.New("addon: archive expands beyond the size limit")
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// MaxDownload bounds one asset download (variable for tests).
var MaxDownload int64 = 128 << 20

// Fetcher returns the asset bytes from some source (e.g. the hub). Its output
// is checked against the pin like any other download.
type Fetcher func(ctx context.Context, a Asset) ([]byte, error)

var httpClient = &http.Client{Timeout: 5 * time.Minute}

// Upstream downloads a.URL.
func Upstream(ctx context.Context, a Asset) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", a.URL, resp.Status)
	}
	return readLimited(resp.Body)
}

// UpstreamTo downloads a.URL into w and checks it against the pin without
// holding it in memory. On error w holds unverified bytes.
func UpstreamTo(ctx context.Context, a Asset, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", a.URL, resp.Status)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, MaxDownload+1))
	switch {
	case err != nil:
		return err
	case n > MaxDownload:
		return fmt.Errorf("download larger than %d bytes", MaxDownload)
	case hex.EncodeToString(h.Sum(nil)) != a.SHA256:
		return ErrChecksum
	}
	return nil
}

func readLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxDownload+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > MaxDownload {
		return nil, fmt.Errorf("download larger than %d bytes", MaxDownload)
	}
	return b, nil
}

// BinPath is where the verified binary for a lives under cacheDir.
func BinPath(cacheDir string, a Asset) string {
	name := path.Base(a.Member)
	if a.Member == "" {
		name = path.Base(a.URL)
	}
	return filepath.Join(cacheDir, a.SHA256[:16]+"-"+filepath.Base(name))
}

// Ensure returns the path of the verified binary for a, downloading it on
// first use. Each fetcher is tried in order, then upstream; the first source
// whose bytes match the pin wins.
func Ensure(ctx context.Context, cacheDir string, a Asset, fetchers []Fetcher) (string, error) {
	if len(a.SHA256) != 64 {
		return "", fmt.Errorf("addon: asset %s has no valid SHA-256 pin", a.URL)
	}
	dst := BinPath(cacheDir, a)
	if st, err := os.Stat(dst); err == nil && st.Mode().IsRegular() {
		return dst, nil
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}
	if len(a.Embedded) > 0 {
		raw, err := Verify(a, a.Embedded)
		if err != nil {
			return "", err
		}
		bin, err := extract(a, raw)
		if err != nil {
			return "", err
		}
		if err := atomicfile.Write(dst, bin, 0o755); err != nil {
			return "", err
		}
		return dst, nil
	}
	var errs []error
	for _, f := range append(append([]Fetcher(nil), fetchers...), Upstream) {
		raw, err := f(ctx, a)
		if err == nil {
			raw, err = Verify(a, raw)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		bin, err := extract(a, raw)
		if err != nil {
			return "", err
		}
		if err := atomicfile.Write(dst, bin, 0o755); err != nil {
			return "", err
		}
		return dst, nil
	}
	return "", errors.Join(errs...)
}

// Verify returns raw unchanged if it matches the pin.
func Verify(a Asset, raw []byte) ([]byte, error) {
	s := sha256.Sum256(raw)
	if hex.EncodeToString(s[:]) != a.SHA256 {
		return nil, ErrChecksum
	}
	return raw, nil
}

func extract(a Asset, raw []byte) ([]byte, error) {
	switch a.Format {
	case FormatRaw, "":
		return raw, nil
	case FormatGz:
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return readLimited(gz)
	case FormatTarGz:
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		// Skipped members are decompressed too: bound the whole stream, not
		// just the member we keep, or a pinned archive could expand without limit.
		tr := tar.NewReader(&budgetReader{r: gz, left: 4 * MaxDownload})
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if path.Clean(h.Name) == path.Clean(a.Member) && h.Typeflag == tar.TypeReg {
				return readLimited(tr)
			}
		}
	case FormatZip:
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if path.Clean(f.Name) == path.Clean(a.Member) {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return readLimited(rc)
			}
		}
	default:
		return nil, fmt.Errorf("unknown asset format %q", a.Format)
	}
	return nil, fmt.Errorf("%s not found in %s", a.Member, a.URL)
}

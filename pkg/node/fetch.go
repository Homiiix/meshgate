package node

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/control"
)

func pinnedHTTPClient(pin string) *http.Client {
	d := pinnedDialer(pin)
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   d.TLSClientConfig.Clone(),
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}
}

// HubFetcher returns an add-on fetcher that downloads pinned assets from the
// hub this node joined, over the pinned TLS certificate. ok is false when the
// server is not joined to a hub (standalone use downloads from upstream).
func HubFetcher(storeDir string) (addon.Fetcher, bool) {
	id, err := LoadIdentity(storeDir)
	if err != nil {
		return nil, false
	}
	u, err := url.Parse(id.Hub)
	if err != nil {
		return nil, false
	}
	base := "https://" + u.Host
	hc := pinnedHTTPClient(id.CertSHA256)
	return func(ctx context.Context, a addon.Asset) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/addons/"+a.SHA256, nil)
		if err != nil {
			return nil, err
		}
		now := time.Now().Unix()
		req.Header.Set("X-MG-Node", id.Node)
		req.Header.Set("X-MG-Time", strconv.FormatInt(now, 10))
		req.Header.Set("X-MG-Sig", base64.StdEncoding.EncodeToString(control.SignFetch(id.Key, id.Node, a.SHA256, now)))
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("hub mirror: %s: %s", resp.Status, msg)
		}
		return io.ReadAll(io.LimitReader(resp.Body, addon.MaxDownload+1))
	}, true
}

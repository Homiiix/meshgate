package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strings"

	"meshgate/pkg/hub"
)

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// trialCommand asks the running hub (admin socket, root only) to try each
// method and prints results as they arrive, then a ranking.
func trialCommand(dir string, req hub.TrialRequest) error {
	if req.Iran == "" || req.Kharej == "" || len(req.Methods) == 0 {
		return errors.New("usage: meshgate-hub trial -iran NAME -kharej NAME -methods m1,m2,...")
	}
	sock := filepath.Join(dir, "admin.sock")
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	body, _ := json.Marshal(req)
	resp, err := hc.Post("http://hub/trial", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("hub is not running (%v)", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("%v", e["error"])
	}
	fmt.Printf("%-14s %-6s %9s %6s %6s  %s\n", "METHOD", "RESULT", "RTT", "LOSS", "TIME", "DETAIL")
	var ok []hub.TrialResult
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var r struct {
			hub.TrialResult
			Fatal string `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue
		}
		if r.Method == "" {
			return errors.New(r.Fatal)
		}
		r.TrialResult.Error = r.Fatal
		res, rtt := "FAIL", "-"
		if r.OK {
			res, rtt = "ok", fmt.Sprintf("%.1f ms", r.RTTms)
			ok = append(ok, r.TrialResult)
		}
		detail := r.TrialResult.Error
		if len(detail) > 110 {
			detail = detail[:110] + "…"
		}
		fmt.Printf("%-14s %-6s %9s %5.0f%% %5.0fs  %s\n", r.Method, res, rtt, r.Loss, r.Seconds, detail)
	}
	sort.SliceStable(ok, func(i, j int) bool {
		if ok[i].Loss != ok[j].Loss {
			return ok[i].Loss < ok[j].Loss
		}
		return ok[i].RTTms < ok[j].RTTms
	})
	fmt.Printf("\n%d of %d methods worked.", len(ok), len(req.Methods))
	if len(ok) > 0 {
		fmt.Printf(" Best by loss, then latency: %s (%.1f ms)", ok[0].Method, ok[0].RTTms)
	}
	fmt.Println()
	return sc.Err()
}

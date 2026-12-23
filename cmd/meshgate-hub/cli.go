package main

// Apart from offline backup commands, the CLI talks to the hub through its
// root-only admin socket, which serves the dashboard's own API: the command
// line and the dashboard always have the same features and the same rules.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/hub"
)

// opts are the flags every command understands.
type opts struct {
	dir  string
	json bool
	yes  bool
}

var errUsage = errors.New("usage")

// client calls the running hub over its admin socket.
type client struct {
	sock string
	hc   *http.Client
}

func newClient(dir string) *client {
	sock := filepath.Join(dir, "admin.sock")
	return &client{sock: sock, hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}}
}

var errHubDown = errors.New("the hub is not running on this server. Start it with: systemctl start meshgate-hub\n" +
	"(the command line works on the server that hosts the dashboard, as root)")

var errOldHub = errors.New("the running hub is older than this command; restart it (systemctl restart meshgate-hub)")

// do sends a JSON request and decodes the JSON answer into out (if not nil).
// timeout 0 means no limit (waited operations end on the hub's own budget).
func (c *client) do(method, path string, in, out any, timeout time.Duration) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://hub"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if _, serr := os.Stat(c.sock); serr != nil || errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "connection refused") {
			if errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
				return errors.New("permission denied: run it as root (sudo meshgate-hub ...)")
			}
			return errHubDown
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound && strings.HasPrefix(string(raw), "404 page not found") {
		return errOldHub
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("hub answered %s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// apiState is GET /api/state.
type apiState struct {
	Nodes      []hub.NodeView            `json:"nodes"`
	Pairs      []pairInfo                `json:"pairs"`
	Methods    []methodInfo              `json:"methods"`
	Trial      *hub.TrialView            `json:"trial"`
	LastTrials map[string]*hub.TrialView `json:"last_trials"`
	Shortlist  []string                  `json:"trial_shortlist"`
	Presets    map[string][]string       `json:"trial_presets"`
	Testable   []string                  `json:"trial_methods"`
	Groups     []hub.Group               `json:"groups"`
	Cert       hub.CertStatus            `json:"cert"`
	User       string                    `json:"user"`
	Hub        struct {
		Version string `json:"version"`
		URL     string `json:"url"`
	} `json:"hub"`
}

type pairInfo struct {
	hub.Pair
	Hint       string `json:"hint,omitempty"`
	HintAction string `json:"hint_action,omitempty"`
	Testing    bool   `json:"testing,omitempty"`
	TestError  string `json:"test_error,omitempty"`
}

type methodInfo struct {
	Name      string   `json:"name"`
	Title     string   `json:"title"`
	Family    string   `json:"family"`
	Summary   string   `json:"summary,omitempty"`
	Encrypted bool     `json:"encrypted"`
	Backups   []string `json:"backups,omitempty"`
	Groupable bool     `json:"groupable,omitempty"`
	PinsIPs   bool     `json:"pins_ips,omitempty"`
}

func (c *client) state() (*apiState, error) {
	var s apiState
	if err := c.do("GET", "/api/state", nil, &s, 30*time.Second); err != nil {
		return nil, err
	}
	sort.Slice(s.Nodes, func(i, j int) bool { return strings.ToLower(s.Nodes[i].Name) < strings.ToLower(s.Nodes[j].Name) })
	sort.Slice(s.Pairs, func(i, j int) bool { return s.Pairs[i].Name < s.Pairs[j].Name })
	sort.Slice(s.Groups, func(i, j int) bool { return s.Groups[i].Name < s.Groups[j].Name })
	return &s, nil
}

// ---- finding things by what the user typed --------------------------------

func ambiguous(kind, q string, names []string) error {
	return fmt.Errorf("%q matches more than one %s: %s", q, kind, strings.Join(names, ", "))
}

// node finds a server by id, name, address, or a unique prefix of its name or id.
func (s *apiState) node(q string) (hub.NodeView, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return hub.NodeView{}, errors.New("which server? (name, address or id)")
	}
	for _, n := range s.Nodes {
		if n.ID == q || strings.EqualFold(n.Name, q) || (n.Address != "" && n.Address == q) {
			return n, nil
		}
	}
	var hits []hub.NodeView
	for _, n := range s.Nodes {
		if strings.HasPrefix(n.ID, q) || strings.HasPrefix(strings.ToLower(n.Name), strings.ToLower(q)) {
			hits = append(hits, n)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return hub.NodeView{}, fmt.Errorf("no server %q (see: meshgate-hub servers)", q)
	}
	var names []string
	for _, n := range hits {
		names = append(names, n.Name)
	}
	return hub.NodeView{}, ambiguous("server", q, names)
}

// pair finds a tunnel by name, id, or a unique prefix of either.
func (s *apiState) pair(q string) (pairInfo, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return pairInfo{}, errors.New("which tunnel? (name or id)")
	}
	for _, p := range s.Pairs {
		if p.ID == q || strings.EqualFold(p.Name, q) {
			return p, nil
		}
	}
	var hits []pairInfo
	for _, p := range s.Pairs {
		if strings.HasPrefix(p.ID, q) || strings.HasPrefix(p.Name, strings.ToLower(q)) {
			hits = append(hits, p)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return pairInfo{}, fmt.Errorf("no tunnel %q (see: meshgate-hub tunnels)", q)
	}
	var names []string
	for _, p := range hits {
		names = append(names, p.Name)
	}
	return pairInfo{}, ambiguous("tunnel", q, names)
}

func (s *apiState) group(q string) (hub.Group, error) {
	q = strings.TrimSpace(q)
	for _, g := range s.Groups {
		if g.ID == q || strings.EqualFold(g.Name, q) {
			return g, nil
		}
	}
	if q == "" {
		return hub.Group{}, errors.New("which group? (name or id)")
	}
	return hub.Group{}, fmt.Errorf("no group %q (see: meshgate-hub groups)", q)
}

func (s *apiState) method(q string) (methodInfo, bool) {
	for _, m := range s.Methods {
		if strings.EqualFold(m.Name, q) {
			return m, true
		}
	}
	return methodInfo{}, false
}

func (s *apiState) nodeName(id string) string {
	for _, n := range s.Nodes {
		if n.ID == id {
			return n.Name
		}
	}
	return id
}

func (s *apiState) pairName(id string) string {
	for _, p := range s.Pairs {
		if p.ID == id {
			return p.Name
		}
	}
	return id
}

// ---- output ---------------------------------------------------------------

var color = func() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(os.Stdout)
}()

func paint(code, s string) string {
	if !color || s == "" {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func green(s string) string  { return paint("32", s) }
func red(s string) string    { return paint("31", s) }
func yellow(s string) string { return paint("33", s) }
func gray(s string) string   { return paint("90", s) }
func bold(s string) string   { return paint("1", s) }

// table prints aligned columns. Colour codes are added after alignment, so
// they never shift the columns.
type table struct {
	rows [][]string
	tint [][]func(string) string
}

func (t *table) row(cells ...string) { t.rows = append(t.rows, cells); t.tint = append(t.tint, nil) }

// rowc adds a row whose cells may be coloured: pass pairs of (text, colour).
func (t *table) rowc(cells []string, tints []func(string) string) {
	t.rows = append(t.rows, cells)
	t.tint = append(t.tint, tints)
}

func (t *table) print(w io.Writer) {
	width := map[int]int{}
	for _, r := range t.rows {
		for i, c := range r {
			if n := len([]rune(c)); n > width[i] {
				width[i] = n
			}
		}
	}
	for ri, r := range t.rows {
		var b strings.Builder
		for i, c := range r {
			cell := c
			if i < len(r)-1 {
				cell += strings.Repeat(" ", width[i]-len([]rune(c))+2)
			}
			if ri == 0 {
				cell = gray(cell)
			} else if tt := t.tint[ri]; i < len(tt) && tt[i] != nil {
				cell = tt[i](c) + cell[len(c):]
			}
			b.WriteString(cell)
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
}

func kv(k, v string) {
	if v == "" {
		v = "–"
	}
	fmt.Printf("  %-14s %s\n", k, v)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func stateColor(st string) func(string) string {
	switch st {
	case "healthy", "online", "ok", "works", "applied", "active":
		return green
	case "failed", "offline", "degraded", "update failed", "down":
		return red
	case "":
		return nil
	}
	return yellow
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func dur(sec uint64) string {
	d := time.Duration(sec) * time.Second
	switch {
	case sec == 0:
		return "–"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%02dh", int(d.Hours()/24), int(d.Hours())%24)
}

func bytesHuman(b uint64) string {
	const k = 1024
	switch {
	case b >= k*k*k*k:
		return fmt.Sprintf("%.1f TiB", float64(b)/(k*k*k*k))
	case b >= k*k*k:
		return fmt.Sprintf("%.1f GiB", float64(b)/(k*k*k))
	case b >= k*k:
		return fmt.Sprintf("%.1f MiB", float64(b)/(k*k))
	case b >= k:
		return fmt.Sprintf("%.0f KiB", float64(b)/k)
	}
	return fmt.Sprintf("%d B", b)
}

func mbps(v float32) string {
	if v < 0 {
		return "–"
	}
	if v >= 100 {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.1f", v)
}

// isTerminal reports whether fd is an interactive terminal (not /dev/null,
// which is a character device too).
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// confirm asks before something destructive; -yes answers for scripts.
func confirm(o *opts, prompt string) bool {
	if o.yes {
		return true
	}
	if !isTerminal(os.Stdin) {
		fmt.Fprintln(os.Stderr, "refusing without confirmation: add -yes")
		return false
	}
	fmt.Printf("%s [y/N] ", prompt)
	s, _ := in().ReadString('\n')
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "y" || s == "yes"
}

func splitPorts(s string) []string {
	if strings.EqualFold(strings.TrimSpace(s), "none") {
		return []string{}
	}
	return splitList(s)
}

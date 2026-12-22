package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

// scriptedHub answers the admin socket with prepared snapshots: every
// GET /api/state returns the next one, and the last one stays.
type scriptedHub struct {
	mu       sync.Mutex
	states   []string // the "trial" value of each snapshot
	last     string   // the "last_trials" value
	estimate string   // "" = an older hub without the endpoint
	served   int
	onState  func(n int)
	posts    map[string][]string // path -> bodies
}

func (s *scriptedHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path == "/api/state" {
		trial, last := "null", "{}"
		if len(s.states) > 0 {
			trial = s.states[min(s.served, len(s.states)-1)]
		}
		if s.last != "" {
			last = s.last
		}
		s.served++
		_, _ = io.WriteString(w, `{"nodes":[{"id":"n1","name":"tehran","online":true},{"id":"n2","name":"frankfurt","online":true}],"trial":`+
			trial+`,"last_trials":`+last+`}`)
		if s.onState != nil {
			s.onState(s.served)
		}
		return
	}
	b, _ := io.ReadAll(r.Body)
	s.posts[r.URL.Path] = append(s.posts[r.URL.Path], string(b))
	switch {
	case r.URL.Path == "/api/trial/estimate" && s.estimate != "":
		_, _ = io.WriteString(w, s.estimate)
	case r.URL.Path == "/api/trial" || r.URL.Path == "/api/trial/stop":
		_, _ = io.WriteString(w, `{"ok":true}`)
	default:
		http.NotFound(w, r)
	}
}

func (s *scriptedHub) start(t *testing.T) string {
	t.Helper()
	s.posts = map[string][]string{}
	dir, err := os.MkdirTemp("", "mgs") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	return dir
}

// mgStdout is mg with standard error kept apart.
func mgStdout(t *testing.T, dir string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "err")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	r, w, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, f
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	code = runCLI(dir, args[0], args[1:])
	w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	b, _ := os.ReadFile(f.Name())
	return code, <-done, string(b)
}

func testArgs(more ...string) []string {
	return append([]string{"test", "-iran", "tehran", "-kharej", "frankfurt"}, more...)
}

// rowOf returns the first output line that starts with prefix.
func rowOf(t *testing.T, out, prefix string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	t.Fatalf("no line starts with %q:\n%s", prefix, out)
	return ""
}

func TestCLITestsOnlyTheSelectedMethods(t *testing.T) {
	dir := cliHub(t)
	code, out := mg(t, dir, testArgs("-methods", "gre,ipip", "-mode", "quick", "-concurrency", "2")...)
	want(t, code, out, 0, "2 methods · quick mode · ", " at a time · about ", "Testing 2 methods", "2 of 2 methods worked (partial test).")
	if strings.Index(out, "quick mode") > strings.Index(out, "Testing 2 methods") {
		t.Fatalf("the plan came after the start:\n%s", out)
	}

	code, out = mg(t, dir, "test", "status", "-json")
	var tv hub.TrialView
	if err := json.Unmarshal([]byte(out), &tv); code != 0 || err != nil {
		t.Fatalf("exit %d, %v: %s", code, err, out)
	}
	if len(tv.Results) != 2 || tv.Total != 2 || tv.Selection != "custom" || tv.Mode != "quick" || !tv.Partial {
		t.Fatalf("wrong trial: %+v", tv)
	}
	for _, sub := range []string{"status", "watch", "results"} {
		code, out = mg(t, dir, "test", sub)
		want(t, code, out, 0, "quick mode", "partial test")
	}
}

func TestCLITestsAPreset(t *testing.T) {
	dir := cliHub(t)
	code, out := mg(t, dir, testArgs("-preset", "ports", "-concurrency", "auto", "-detach")...)
	want(t, code, out, 0, "11 methods · quick mode", "Test started")
	code, out = mg(t, dir, "test", "status", "-json")
	var tv hub.TrialView
	if err := json.Unmarshal([]byte(out), &tv); code != 0 || err != nil || tv.Selection != "ports" || tv.Total != 11 {
		t.Fatalf("exit %d, %v: %s", code, err, out)
	}
	code, out = mg(t, dir, "test", "stop")
	want(t, code, out, 0, "Stopping the test")
}

func TestCLIRefusesWrongTestOptions(t *testing.T) {
	dir := cliHub(t)
	for _, tc := range []struct {
		args  []string
		code  int
		parts []string
	}{
		{[]string{"-methods", "gre,nope"}, 1, []string{`unknown method "nope"`, "valid methods: 6to4, ", "wireguard"}},
		{[]string{"-preset", "nope"}, 1, []string{`unknown preset "nope"`, "valid presets: shortlist, all, kernel, encrypted, udp, ports, addons"}},
		{[]string{"-mode", "slow"}, 1, []string{`unknown mode "slow"`, "quick, deep"}},
		{[]string{"-concurrency", "5"}, 2, []string{`"5"`, "auto, 1, 2, 3 or 4", "usage: meshgate-hub test"}},
		{[]string{"-concurrency", "0"}, 2, []string{"auto, 1, 2, 3 or 4"}},
		{[]string{"-concurrency", "many"}, 2, []string{"auto, 1, 2, 3 or 4"}},
		{[]string{"-methods", "gre", "-preset", "kernel"}, 2, []string{"only one of -methods, -preset and -all", "usage: meshgate-hub test"}},
		{[]string{"-methods", "gre", "-all"}, 2, []string{"only one of -methods, -preset and -all"}},
		{[]string{"-preset", "kernel", "-all"}, 2, []string{"only one of -methods, -preset and -all"}},
	} {
		code, out := mg(t, dir, testArgs(tc.args...)...)
		want(t, code, out, tc.code, tc.parts...)
		if strings.Contains(out, "Testing") {
			t.Fatalf("%v started a test:\n%s", tc.args, out)
		}
	}
	code, out := mg(t, dir, "test", "status", "-json")
	if code != 0 || strings.TrimSpace(out) != "null" {
		t.Fatalf("a refused test left a trial: %d %s", code, out)
	}
}

const finishedGRE = `{"running":false,"iran":"n1","kharej":"n2","total":1,"mode":"quick","selection":"custom","partial":true,"concurrency":1,
"results":[{"method":"gre","ok":true,"rtt_ms":2,"loss_pct":0,"seconds":3}],"started":"2026-01-02T03:04:05Z","finished":"2026-01-02T03:05:05Z"}`

func TestCLISendsTheTestOptions(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want hub.TrialRequest
	}{
		{nil, hub.TrialRequest{Mode: "quick"}},
		{[]string{"-all"}, hub.TrialRequest{Mode: "quick", Scope: "all"}},
		{[]string{"-preset", "kernel", "-mode", "deep", "-concurrency", "3"}, hub.TrialRequest{Preset: "kernel", Mode: "deep", Concurrency: 3}},
		{[]string{"-methods", "gre, ipip", "-concurrency", "auto"}, hub.TrialRequest{Methods: []string{"gre", "ipip"}, Mode: "quick"}},
	} {
		s := &scriptedHub{states: []string{finishedGRE}, estimate: `{"count":9,"concurrency":3,"seconds":200,"notes":["Something to know."]}`}
		dir := s.start(t)
		code, out := mg(t, dir, testArgs(append(tc.args, "-detach")...)...)
		want(t, code, out, 0, "9 methods · "+tc.want.Mode+" mode · 3 at a time · about 3 min", "Something to know.")
		tc.want.Iran, tc.want.Kharej, tc.want.Ports, tc.want.PerTry = "n1", "n2", []string{"40080"}, 15
		b, _ := json.Marshal(tc.want)
		for _, path := range []string{"/api/trial/estimate", "/api/trial"} {
			if len(s.posts[path]) != 1 || s.posts[path][0] != string(b) {
				t.Errorf("%v: %s got %s, want %s", tc.args, path, s.posts[path], b)
			}
		}
	}
}

// The hub may still run the version from before an update.
func TestCLIWithAnOlderHub(t *testing.T) {
	s := &scriptedHub{states: []string{finishedGRE}}
	dir := s.start(t)
	code, out := mg(t, dir, testArgs("-detach")...)
	want(t, code, out, 0, "Test started")
	if b := s.posts["/api/trial"]; len(b) != 1 || strings.Contains(b[0], "mode") {
		t.Fatalf("an older hub refuses unknown fields: %s", b)
	}
	for _, args := range [][]string{{"-preset", "kernel"}, {"-mode", "quick"}, {"-concurrency", "2"}} {
		code, out = mg(t, dir, testArgs(args...)...)
		want(t, code, out, 1, "the running hub is older")
	}
	if len(s.posts["/api/trial"]) != 1 {
		t.Fatal("options an older hub does not know were ignored")
	}
}

const runningFour = `{"running":true,"iran":"n1","kharej":"n2","total":8,"current":"gre","mode":"quick","selection":"custom","partial":true,"concurrency":4,"estimate_seconds":40,
"notes":["Something to know."],"started":"2026-01-02T03:04:05Z","finished":"0001-01-01T00:00:00Z",
"active":[{"method":"gre","phase":"speed","up_mbps":1850.5,"down_mbps":940},{"method":"backhaul-ipx-icmp","phase":"waiting","up_mbps":0,"down_mbps":0},
{"method":"tcp","phase":"setup","up_mbps":0,"down_mbps":0},{"method":"ws","phase":"cleanup","up_mbps":0,"down_mbps":0}],
"results":[{"method":"ipip","ok":true,"rtt_ms":80.25,"jitter_ms":0.3,"loss_pct":10,"seconds":7,
"speed":{"up_mbps":1810,"down_mbps":1720,"up_peak_mbps":1960,"down_peak_mbps":950,"up_streams":8,"down_streams":8,
"host_limited":true,"host_limit_reason":"Kharej: CPU saturated","complete":true,"measured":true}}]}`

func TestCLIStatusShowsEveryActiveMethod(t *testing.T) {
	dir := (&scriptedHub{states: []string{runningFour}}).start(t)
	code, out := mg(t, dir, "test", "status")
	want(t, code, out, 0, "running (1 of 8 done, now gre, backhaul-ipx-icmp, tcp, ws)",
		"8 methods · quick mode · 4 at a time · about 40 s", "partial test", "Something to know.",
		"SUSTAINED", "PEAK", "JITTER", "LOSS")
	for method, parts := range map[string][]string{
		"ipip":              {"80.2 ms", "0.3 ms", "10%", "1.81/1.72 Gbps", "1.96 Gbps/950 Mbps", "limited by test host: Kharej: CPU saturated"},
		"gre":               {"measuring speed", "1.85 Gbps/940 Mbps"},
		"backhaul-ipx-icmp": {"waiting"},
		"tcp":               {"setting up"},
		"ws":                {"removing"},
	} {
		l := rowOf(t, out, method+" ")
		for _, p := range parts {
			if !strings.Contains(l, p) {
				t.Errorf("row %q lacks %q", l, p)
			}
		}
	}
	if l := rowOf(t, out, "tcp "); strings.Contains(l, "Mbps") {
		t.Errorf("a rate for a method whose speed is not being measured: %q", l)
	}
	code, out = mg(t, dir, "status")
	want(t, code, out, 0, "now gre, backhaul-ipx-icmp, tcp, ws")
}

// With an older Iran server the hub falls back to the fixed-size transfer in
// every mode: its rate is not a sustained one, before and after results exist.
func TestCLIDoesNotCallAFixedSizeRateSustained(t *testing.T) {
	const view = `{"running":true,"iran":"n1","kharej":"n2","total":1,"mode":"quick","selection":"all","concurrency":1,"active":[],
"notes":["Iran lacks trial2: concurrency 1, legacy speed test."],"results":[%s],"started":"2026-01-02T03:04:05Z"}`
	const row = `{"method":"gre","ok":true,"rtt_ms":2,"loss_pct":0,"seconds":70,"speed":{"up_mbps":900,"down_mbps":500,"complete":true,"measured":true}}`
	for name, state := range map[string]string{
		"no result yet": fmt.Sprintf(view, ""),
		"measured":      fmt.Sprintf(view, row),
		"no note":       strings.Replace(fmt.Sprintf(view, row), "legacy speed test", "x", 1),
	} {
		code, out := mg(t, (&scriptedHub{states: []string{state}}).start(t), "test", "status")
		want(t, code, out, 0, "UP/DOWN")
		if strings.Contains(out, "SUSTAINED") {
			t.Errorf("%s: a fixed-size rate is called sustained:\n%s", name, out)
		}
	}
}

// Deep mode measures the best methods twice: their final rows must be shown.
func TestCLIFollowsTheSecondMeasurement(t *testing.T) {
	first := `{"running":true,"iran":"n1","kharej":"n2","total":1,"mode":"deep","selection":"all","concurrency":1,"active":[],"notes":["first note"],
"results":[{"method":"gre","ok":true,"rtt_ms":2,"loss_pct":0,"seconds":70,
"speed":{"up_mbps":900,"down_mbps":500,"up_streams":8,"down_streams":8,"complete":true,"measured":true}}],"started":"2026-01-02T03:04:05Z"}`
	second := strings.NewReplacer(`"running":true`, `"running":false`, `"up_mbps":900`, `"up_mbps":700`,
		`"ok":true`, `"ok":true,"confirmed":true,"unstable":true`, `"first note"`, `"first note","second note"`).Replace(first)
	s := &scriptedHub{states: []string{first, first, second}}
	code, out := mg(t, s.start(t), "test", "watch")
	want(t, code, out, 0, "900/500 Mbps", "700/500 Mbps", "measured twice", "unstable", "first note", "second note", "1 of 1 methods worked.")
	for _, once := range []string{"900/500 Mbps", "first note", "second note"} {
		if n := strings.Count(out, once); n != 1 {
			t.Errorf("%q shown %d times:\n%s", once, n, out)
		}
	}
	if strings.Contains(out, "partial test") {
		t.Errorf("a test of every method is not partial:\n%s", out)
	}
}

// Results saved by v2.10.0 have one fixed-size rate and none of the new fields.
func TestCLIShowsResultsSavedByAnOlderVersion(t *testing.T) {
	s := &scriptedHub{last: `{"n1|n2":{"running":false,"iran":"n1","kharej":"n2","total":2,"best":"gre","recommend":{"primary":"gre","backup_builtin":false,"why":["gre ranked first."]},
"results":[{"method":"tcp","ok":false,"rtt_ms":0,"loss_pct":0,"seconds":15,"error":"no answer","family":"L4","advice":{}},
{"method":"gre","ok":true,"rtt_ms":82.1,"loss_pct":0,"seconds":9,"speed":{"up_mbps":412,"down_mbps":388,"complete":true,"measured":true,"slow":false,"at":"2026-01-02T03:04:05Z"},"family":"L3-Direct","advice":{}}],
"started":"2026-01-02T03:04:05Z","finished":"2026-01-02T03:14:05Z"}}`}
	dir := s.start(t)
	code, out := mg(t, dir, "test", "results")
	want(t, code, out, 0, "tehran", "82.1 ms", "412/388 Mbps", "no answer", "1 of 2 methods worked.", "Recommended: gre")
	for _, no := range []string{"partial test", "SUSTAINED", " mode", "at a time"} {
		if strings.Contains(out, no) {
			t.Errorf("an old result shows %q:\n%s", no, out)
		}
	}
	code, out = mg(t, dir, "test", "results", "-json")
	if code != 0 || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestCLITestJSONIsOnlyJSON(t *testing.T) {
	check := func(name, dir string, args ...string) string {
		t.Helper()
		code, out, _ := mgStdout(t, dir, args...)
		if code != 0 || !json.Valid([]byte(out)) {
			t.Fatalf("%s: exit %d, not JSON: %q", name, code, out)
		}
		return out
	}
	for name, args := range map[string][]string{
		"test": testArgs("-json"), "detach": testArgs("-detach", "-json"), "status": {"test", "status", "-json"},
		"watch": {"test", "watch", "-json"}, "stop": {"test", "stop", "-json"},
	} {
		s := &scriptedHub{states: []string{finishedGRE}, estimate: `{"count":1,"concurrency":1,"seconds":5,"notes":["Something to know."]}`}
		check(name, s.start(t), args...)
	}
	check("watch without a test", (&scriptedHub{}).start(t), "test", "watch", "-json")

	// Ctrl-C: the test goes on, and the output is where it was.
	s := &scriptedHub{states: []string{runningFour}, onState: func(n int) {
		if n == 1 {
			_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		}
	}}
	start := time.Now()
	out := check("ctrl-c", s.start(t), "test", "watch", "-json")
	if !strings.Contains(out, `"running": true`) || time.Since(start) > 5*time.Second || len(s.posts) != 0 {
		t.Fatalf("Ctrl-C did not just stop watching: %v %s", s.posts, out)
	}

	code, out, stderr := mgStdout(t, cliHub(t), testArgs("-json", "-preset", "nope")...)
	if code != 1 || out != "" || !strings.Contains(stderr, "valid presets") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, stderr)
	}
}

func TestCLIListsPresets(t *testing.T) {
	dir := cliHub(t)
	code, out := mg(t, dir, "methods", "-presets")
	want(t, code, out, 0, "shortlist (36)", "all (79)", "kernel (18)", "udp (27)",
		"  tcp, tcpmux, pck, ws, wsmux, wss, wssmux, udp, udpmux, quic-datagram, game-kcp\n")
	if a, b, c := strings.Index(out, "shortlist ("), strings.Index(out, "all ("), strings.Index(out, "addons ("); a > b || b > c {
		t.Errorf("not in the hub's order:\n%s", out)
	}
	code, out = mg(t, dir, "methods", "-presets", "-json")
	var presets map[string][]string
	if err := json.Unmarshal([]byte(out), &presets); code != 0 || err != nil || len(presets) != 7 || len(presets["kernel"]) != 18 {
		t.Fatalf("exit %d, %v: %s", code, err, out)
	}
	code, out = mg(t, dir, "methods", "-presets", "-encrypted")
	want(t, code, out, 2, "usage: meshgate-hub methods")
	code, out = mg(t, dir, "methods", "-json")
	var ms []methodInfo
	if err := json.Unmarshal([]byte(out), &ms); code != 0 || err != nil || len(ms) < 79 {
		t.Fatalf("methods -json changed: exit %d, %v", code, err)
	}
	code, out = mg(t, (&scriptedHub{}).start(t), "methods", "-presets")
	want(t, code, out, 1, "the running hub is older")
}

func TestCompletionOfTestOptions(t *testing.T) {
	dir := cliHub(t)
	for _, tc := range []struct {
		words []string
		want  string
	}{
		{[]string{"test", "-preset"}, "shortlist all kernel encrypted udp ports addons"},
		{[]string{"test", "-iran", "tehran", "-mode"}, "quick deep"},
		{[]string{"test", "-iran", "tehran", "-concurrency"}, "auto 1 2 3 4"},
	} {
		code, out := mg(t, dir, append([]string{"__complete"}, tc.words...)...)
		if code != 0 || strings.Join(strings.Fields(out), " ") != tc.want {
			t.Errorf("%v: exit %d, %q, want %q", tc.words, code, out, tc.want)
		}
	}
	code, out := mg(t, dir, "__complete", "test")
	want(t, code, out, 0, "results", "-preset", "-mode", "-concurrency", "-detach")
	code, out = mg(t, dir, "__complete", "methods")
	want(t, code, out, 0, "-presets")
	// Only methods a test accepts.
	code, out = mg(t, dir, "__complete", "test", "-methods")
	want(t, code, out, 0, "gre\n", "wireguard\n")
	if strings.Contains(out, "backhaul-anytls") || strings.Contains(out, "ip6ip6") {
		t.Errorf("offers methods a test refuses:\n%s", out)
	}
}

func TestMenuOffersPresetsModeAndConcurrency(t *testing.T) {
	dir := cliHub(t)
	m := &menu{o: &opts{dir: dir}, c: newClient(dir)}
	last := func() *hub.TrialView {
		t.Helper()
		s, err := m.c.state()
		if err != nil || s.Trial == nil {
			t.Fatalf("no test ran: %v", err)
		}
		return s.Trial
	}
	// Tehran is 2. A wrong choice and a wrong name ask again.
	out := menuInput(t, "1\n2\n1\n99\n8\ngre,nope\nipip, gre\n9\n1\n7\n2\n\n\n", m.test)
	want(t, 0, out, 0, "shortlist", "36 methods · about ", "all", "79 methods · about ", "kernel", "18 methods", "addons",
		`unknown method "nope"`, "quick", "deep", "at a time", "2 of 2 methods worked (partial test).")
	if strings.Contains(out, "about 15 minutes") {
		t.Errorf("a fixed duration:\n%s", out)
	}
	if v := last(); v.Selection != "custom" || v.Mode != "quick" || v.Total != 2 {
		t.Fatalf("wrong test: %+v", v)
	}
	// Every step has a way back.
	menuInput(t, "1\n2\n1\n0\n", m.test)
	menuInput(t, "1\n2\n1\nkernel\n0\n", m.test)
	menuInput(t, "1\n2\n1\nkernel\nquick\n0\n", m.test)
	if v := last(); v.Selection != "custom" {
		t.Fatalf("a canceled form started a test: %+v", v)
	}
	// Presets by name, defaults for the rest.
	out = menuInput(t, "1\n2\n1\nports\n\n\n40090\n\n", m.test)
	want(t, 0, out, 0, "11 of 11 methods worked (partial test).")
	if v := last(); v.Selection != "ports" || v.Total != 11 {
		t.Fatalf("wrong test: %+v", v)
	}
}

// On a terminal the rows of the methods being tested change in place.
func TestCLIFollowRedrawsActiveMethodsOnATerminal(t *testing.T) {
	b := &liveBlock{on: true}
	out := menuInput(t, "", func() {
		b.draw([]string{"1 of 8 done", strings.Repeat("x", 300)})
		b.clear()
		b.clear() // nothing left to clear
	})
	lines := strings.Split(out, "\n")
	if len(lines) != 3 || lines[0] != "1 of 8 done" || len([]rune(lines[1])) != 79 || lines[2] != "\r\033[2A\033[J" {
		t.Fatalf("%q", out)
	}
	b.on = false // a pipe or -json
	if out = menuInput(t, "", func() { b.draw([]string{"x"}); b.clear() }); out != "" {
		t.Fatalf("%q", out)
	}
}

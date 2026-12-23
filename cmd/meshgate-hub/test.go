package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/hub"
)

const testUsage = "test -iran SERVER -kharej SERVER [-methods a,b | -preset NAME | -all]\n" +
	"       [-iran-ip IP] [-kharej-ip IP] [-mode quick|deep] [-concurrency auto|1|2|3|4]\n" +
	"       [-ports 40080] [-per 15] [-detach]\n" +
	"       meshgate-hub test status | watch | stop | results [-iran SERVER -kharej SERVER]"

func cmdTest(o *opts, sub string, args []string) error {
	c := newClient(o.dir)
	switch sub {
	case "", "start", "run":
		return testStart(c, o, args)
	case "status":
		if _, err := parse(flags(o, "test status", "test status"), args, 0, 0); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(s.Trial)
		}
		if s.Trial == nil {
			fmt.Println("No test has run since the hub started. Results of earlier tests: meshgate-hub test results")
			return nil
		}
		printTrial(s, s.Trial)
		return nil
	case "watch", "follow":
		if _, err := parse(flags(o, "test watch", "test watch"), args, 0, 0); err != nil {
			return err
		}
		return followTrial(c, o, false, map[string]bool{})
	case "stop", "cancel":
		if _, err := parse(flags(o, "test stop", "test stop"), args, 0, 0); err != nil {
			return err
		}
		if err := c.do("POST", "/api/trial/stop", nil, nil, 30*time.Second); err != nil {
			return err
		}
		if o.json {
			return printJSON(map[string]bool{"ok": true})
		}
		fmt.Println(green("✓") + " Stopping the test; what is being tested is removed first.")
		return nil
	case "results", "last":
		fs := flags(o, "test results", "test results [-iran SERVER -kharej SERVER]")
		iran := fs.String("iran", "", "Iran server")
		kharej := fs.String("kharej", "", "Kharej server")
		if _, err := parse(fs, args, 0, 0); err != nil {
			return err
		}
		return testResults(c, o, *iran, *kharej)
	}
	return usageErr(testUsage)
}

func testStart(c *client, o *opts, args []string) error {
	fs := flags(o, "test", testUsage)
	iran := fs.String("iran", "", "Iran server (name, address or id)")
	kharej := fs.String("kharej", "", "Kharej server (name, address or id)")
	methods := fs.String("methods", "", "comma-separated methods (default: the shortlist)")
	preset := fs.String("preset", "", "a group of methods (list them: meshgate-hub methods -presets)")
	all := fs.Bool("all", false, "test every method")
	mode := fs.String("mode", "quick", "quick, or deep: longer measurements, and the best methods are measured twice")
	concurrency := fs.String("concurrency", "auto", "methods set up at once: auto (by the servers' size) or 1 to 4; speed is always measured one at a time")
	ports := fs.String("ports", "40080", "port forwarded through each test tunnel (none: no port)")
	per := fs.Int("per", 15, "seconds a running tunnel gets to answer (installing is not counted)")
	iranIP := fs.String("iran-ip", "", "test over this IP of the Iran server (auto: any)")
	kharejIP := fs.String("kharej-ip", "", "test over this IP of the Kharej server (auto: any)")
	detach := fs.Bool("detach", false, "start it and return; follow with: meshgate-hub test watch")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *iran == "" || *kharej == "" {
		return usageErr(testUsage)
	}
	req := hub.TrialRequest{Methods: splitList(*methods), Preset: *preset, Mode: *mode, Ports: splitPorts(*ports), PerTry: *per,
		IranIP: autoIP(*iranIP), KharejIP: autoIP(*kharejIP)}
	if *all {
		req.Scope = "all"
	}
	if len(req.Methods) > 0 && (req.Preset != "" || *all) || req.Preset != "" && *all {
		fmt.Fprintln(os.Stderr, red("✗")+" choose only one of -methods, -preset and -all")
		return usageErr(testUsage)
	}
	var err error
	if req.Concurrency, err = parseConcurrency(*concurrency); err != nil {
		fmt.Fprintln(os.Stderr, red("✗")+" "+err.Error())
		return usageErr(testUsage)
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	in, err := s.node(*iran)
	if err != nil {
		return err
	}
	kn, err := s.node(*kharej)
	if err != nil {
		return err
	}
	req.Iran, req.Kharej = in.ID, kn.ID

	said := map[string]bool{} // notes already shown
	est, err := c.estimate(req)
	switch {
	case errors.Is(err, errOldHub):
		// Such a hub can still run the test it knows, but must not be given
		// (or silently skip) an option it does not know.
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "preset" || f.Name == "mode" || f.Name == "concurrency" || f.Name == "iran-ip" || f.Name == "kharej-ip" {
				req.Mode = ""
			}
		})
		if req.Mode == "" {
			return err
		}
		req.Mode = ""
	case err != nil:
		return err // also what is wrong with the methods, preset or mode
	case !o.json:
		fmt.Println(planLine(&hub.TrialView{Running: true, Total: est.Count, Mode: strings.ToLower(req.Mode), Concurrency: est.Concurrency, EstimateSeconds: est.Seconds}))
		printNotes(est.Notes, said)
	}
	if err := c.do("POST", "/api/trial", req, nil, 60*time.Second); err != nil {
		if strings.Contains(err.Error(), "already running") {
			return fmt.Errorf("%v (watch it: meshgate-hub test watch)", err)
		}
		return err
	}
	if *detach {
		if o.json {
			if s, err = c.state(); err != nil {
				return err
			}
			return printJSON(s.Trial)
		}
		fmt.Println(green("✓") + " Test started. Follow it: meshgate-hub test watch · stop it: meshgate-hub test stop")
		return nil
	}
	return followTrial(c, o, true, said)
}

func parseConcurrency(v string) (int, error) {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "auto":
		return 0, nil
	case "1", "2", "3", "4":
		return int(v[0] - '0'), nil
	}
	return 0, fmt.Errorf("unknown concurrency %q; choose auto, 1, 2, 3 or 4", v)
}

// estimate asks the hub what a test would do; it also checks the request.
func (c *client) estimate(req hub.TrialRequest) (hub.TrialEstimate, error) {
	var est hub.TrialEstimate
	err := c.do("POST", "/api/trial/estimate", req, &est, 30*time.Second)
	return est, err
}

// about shows an estimated duration.
func about(seconds int) string {
	minutes := (seconds + 30) / 60
	switch {
	case seconds < 90:
		return fmt.Sprintf("about %d s", seconds)
	case minutes < 90:
		return fmt.Sprintf("about %d min", minutes)
	}
	return fmt.Sprintf("about %d h %02d min", minutes/60, minutes%60)
}

// planLine sums up how a test runs; "" for tests of older versions, which did
// not say.
func planLine(t *hub.TrialView) string {
	if t.Mode == "" {
		return ""
	}
	line := fmt.Sprintf("%d methods · %s mode · %d at a time", t.Total, t.Mode, t.Concurrency)
	if t.Running && t.EstimateSeconds > 0 {
		line += " · " + about(t.EstimateSeconds)
	}
	if t.Partial {
		line += " · partial test"
	}
	return line
}

// printNotes prints the notes not in said yet.
func printNotes(notes []string, said map[string]bool) {
	for _, n := range notes {
		if !said[n] {
			said[n] = true
			fmt.Println(yellow("Note: " + n))
		}
	}
}

const trialRow = "%-17s %s %9s %8s %5s %5s  %-23s %-18s %s"

func trialLineOf(cells ...any) string {
	return strings.TrimRight(fmt.Sprintf(trialRow, cells...), " ") + "\n"
}

func trialHeader(t *hub.TrialView) string {
	rate := "SUSTAINED UP/DOWN"
	if fixedSize(t) {
		rate = "UP/DOWN"
	}
	return gray(trialLineOf("METHOD", "RESULT", "RTT", "JITTER", "LOSS", "TIME", rate, "PEAK UP/DOWN", "DETAIL"))
}

// fixedSize: speed is measured by a fixed amount of data, not over a time
// window: by an older hub, or because the Iran server is older. Only windows
// report their streams; before the first result the hub's note tells.
func fixedSize(t *hub.TrialView) bool {
	return t.Mode == "" ||
		slices.ContainsFunc(t.Notes, func(n string) bool { return strings.Contains(n, "legacy speed test") }) ||
		slices.ContainsFunc(t.Results, func(r hub.ResultView) bool {
			return r.Speed != nil && r.Speed.Measured && r.Speed.UpStreams == 0 && r.Speed.DownStreams == 0
		})
}

func trialResultRow(r hub.ResultView) string {
	if !r.OK {
		detail := r.Reason
		if detail == "" {
			detail = r.Error
		}
		if r.Action != "" {
			detail += " → " + r.Action
		}
		if r.Leftover {
			detail += " (test tunnel left behind)"
		}
		return trialLineOf(r.Method, red("FAIL")+"  ", "–", "–", "–", fmt.Sprintf("%.0fs", r.Seconds), "–", "–", clip(detail, 110))
	}
	var detail []string
	if r.Speed != nil {
		if r.Speed.Error != "" {
			detail = append(detail, "speed: "+r.Speed.Error)
		}
		if r.Speed.HostLimited {
			detail = append(detail, "limited by test host: "+r.Speed.HostLimitReason)
		}
	}
	if r.Confirmed {
		detail = append(detail, "measured twice")
	}
	if r.Unstable {
		detail = append(detail, "unstable: the two measurements differ by over 20%")
	}
	jitter := "–"
	if r.JitterMs != nil {
		jitter = fmt.Sprintf("%.1f ms", *r.JitterMs)
	}
	sustained, peak := trialRates(r.Speed)
	// The result is coloured: pad it by its visible width.
	return trialLineOf(r.Method, green("ok")+"    ", fmt.Sprintf("%.1f ms", r.RTTms), jitter, fmt.Sprintf("%.0f%%", r.Loss),
		fmt.Sprintf("%.0fs", r.Seconds), sustained, peak, clip(strings.Join(detail, "; "), 110))
}

// trialRates shows a method's sustained and peak speed. Only measurements over
// a time window, which report their streams, have a peak.
func trialRates(sc *hub.SpeedCheck) (sustained, peak string) {
	if sc == nil || !sc.Measured {
		return speed(sc), "–"
	}
	sustained = upDown(rate(sc.UpMbps), rate(sc.DownMbps))
	if sc.Slow {
		sustained += " slow"
	}
	up, down := "–", "–"
	if sc.UpStreams > 0 {
		up = rate(sc.UpPeakMbps)
	}
	if sc.DownStreams > 0 {
		down = rate(sc.DownPeakMbps)
	}
	return sustained, upDown(up, down)
}

func rate(mbps float64) string {
	if mbps >= 1000 {
		return fmt.Sprintf("%.2f Gbps", mbps/1000)
	}
	return fmt.Sprintf("%.0f Mbps", mbps)
}

// upDown joins two rates and writes a common unit once.
func upDown(up, down string) string {
	if up == "–" && down == "–" {
		return "–"
	}
	u, unit, _ := strings.Cut(up, " ")
	if _, other, _ := strings.Cut(down, " "); unit == other {
		return u + "/" + down
	}
	return up + "/" + down
}

// activeOf lists the methods being tested now. Older hubs name only one.
func activeOf(t *hub.TrialView) []hub.TrialActive {
	if len(t.Active) == 0 && t.Current != "" {
		return []hub.TrialActive{{Method: t.Current}}
	}
	return t.Active
}

func activeNames(t *hub.TrialView) string {
	var names []string
	for _, a := range activeOf(t) {
		names = append(names, a.Method)
	}
	return strings.Join(names, ", ")
}

var phaseText = map[string]string{"setup": "setting up", "probe": "checking the connection", "waiting": "waiting for its turn",
	"speed": "measuring speed", "cleanup": "removing", "": "being tested"}

// activeRows has one line per method being tested now.
func activeRows(t *hub.TrialView) []string {
	var rows []string
	for _, a := range activeOf(t) {
		phase, ok := phaseText[a.Phase]
		if !ok {
			phase = a.Phase
		}
		row := fmt.Sprintf("%-17s %s", a.Method, phase)
		if a.UpMbps > 0 || a.DownMbps > 0 {
			row += "  " + upDown(rate(a.UpMbps), rate(a.DownMbps))
		}
		rows = append(rows, row)
	}
	return rows
}

// progress counts finished methods. Deep mode goes on after the last one: it
// measures the best methods again.
func progress(t *hub.TrialView) string {
	p := fmt.Sprintf("%d of %d done", len(t.Results), t.Total)
	if len(t.Results) == t.Total && len(activeOf(t)) > 0 {
		p += ", measuring the best again"
	}
	return p
}

// liveBlock is a few lines at the bottom of a terminal that change in place.
type liveBlock struct {
	on    bool
	lines int
}

func (b *liveBlock) clear() {
	if b.lines > 0 {
		fmt.Printf("\r\033[%dA\033[J", b.lines)
		b.lines = 0
	}
}

func (b *liveBlock) draw(lines []string) {
	if !b.on {
		return
	}
	width := 80
	if ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 2 {
		width = int(ws.Col)
	}
	for _, l := range lines {
		fmt.Println(gray(clip(l, width-2))) // a wrapped line would break clear
	}
	b.lines = len(lines)
}

// followTrial prints each result as it arrives until the test ends; said
// holds the notes the user has seen. Ctrl-C only stops watching: the test goes
// on in the hub.
func followTrial(c *client, o *opts, fresh bool, said map[string]bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	live := &liveBlock{on: !o.json && isTerminal(os.Stdout) && os.Getenv("TERM") != "dumb"}
	shown, header := map[string]string{}, false
	var last *hub.TrialView
	var s *apiState
	for {
		var err error
		s, err = c.state()
		if err != nil {
			return err
		}
		t := s.Trial
		if o.json {
			if t == nil || !t.Running {
				return printJSON(t)
			}
		} else {
			if t == nil || (!t.Running && !fresh && len(t.Results) == 0) {
				fmt.Println("No test is running. Start one: meshgate-hub " + strings.Split(testUsage, "\n")[0])
				return nil
			}
			live.clear()
			if !header {
				fmt.Printf("Testing %d methods between %s (Iran) and %s (Kharej). Ctrl-C stops watching, not the test.\n",
					t.Total, bold(s.nodeName(t.Iran)), bold(s.nodeName(t.Kharej)))
				if plan := planLine(t); plan != "" && !fresh {
					fmt.Println(plan)
				}
				printNotes(t.Notes, said)
				fmt.Print("\n" + trialHeader(t))
				header = true
			}
			// Deep mode replaces the rows of the methods it measures again.
			for _, r := range t.Results {
				if row := trialResultRow(r); shown[r.Method] != row {
					shown[r.Method] = row
					fmt.Print(row)
				}
			}
			if t.Running {
				live.draw(append([]string{progress(t)}, activeRows(t)...))
			}
		}
		last = t
		if !t.Running {
			break
		}
		select {
		case <-ctx.Done():
			const goesOn = "Stopped watching. The test goes on in the hub: meshgate-hub test watch · meshgate-hub test stop"
			if o.json {
				fmt.Fprintln(os.Stderr, goesOn)
				return printJSON(t)
			}
			live.clear()
			fmt.Println("\n" + goesOn)
			return nil
		case <-time.After(time.Second):
		}
	}
	trialSummary(s, last, said)
	if last.Error != "" {
		return errQuiet
	}
	return nil
}

func trialSummary(s *apiState, t *hub.TrialView, said map[string]bool) {
	ok := 0
	for _, r := range t.Results {
		if r.OK {
			ok++
		}
	}
	fmt.Printf("\n%d of %d methods worked", ok, len(t.Results))
	var more []string
	if len(t.Results) < t.Total {
		more = append(more, fmt.Sprintf("%d not tried", t.Total-len(t.Results)))
	}
	if t.Partial {
		more = append(more, "partial test")
	}
	if len(more) > 0 {
		fmt.Printf(" (%s)", strings.Join(more, ", "))
	}
	fmt.Println(".")
	printNotes(t.Notes, said)
	if t.Error != "" {
		fmt.Println(red("✗") + " " + t.Error)
	}
	if rc := t.Recommend; rc != nil && rc.Primary != "" {
		line := "Recommended: " + bold(rc.Primary)
		if rc.Backup != "" {
			if rc.BackupBuiltIn {
				line += ", with " + rc.Backup + " as its automatic backup"
			} else {
				line += "; as a second tunnel: " + rc.Backup
			}
		}
		fmt.Println(line + ".")
		for _, w := range rc.Why {
			fmt.Println("  " + gray(w))
		}
		fmt.Printf("Create it: meshgate-hub tunnel create NAME -iran %q -kharej %q -method best -ports PORT\n",
			s.nodeName(t.Iran), s.nodeName(t.Kharej))
	}
}

func printTrial(s *apiState, t *hub.TrialView) {
	state := "finished " + ago(t.Finished)
	if t.Running {
		state = "running (" + progress(t)
		if names := activeNames(t); names != "" {
			state += ", now " + names
		}
		state += ")"
	}
	fmt.Printf("Test between %s (Iran) and %s (Kharej): %s, started %s\n", bold(withIP(s.nodeName(t.Iran), t.IranIP)), bold(withIP(s.nodeName(t.Kharej), t.KharejIP)), state, ago(t.Started))
	if plan := planLine(t); plan != "" {
		fmt.Println(plan)
	}
	said := map[string]bool{}
	printNotes(t.Notes, said)
	fmt.Print("\n" + trialHeader(t))
	for _, r := range rankedView(t) {
		fmt.Print(trialResultRow(r))
	}
	if !t.Running {
		trialSummary(s, t, said)
		return
	}
	for _, row := range activeRows(t) {
		fmt.Println(row)
	}
}

// rankedView lists working methods best first (the hub's ranking), then failures.
func rankedView(t *hub.TrialView) []hub.ResultView {
	var raw []hub.TrialResult
	byName := map[string]hub.ResultView{}
	for _, r := range t.Results {
		raw = append(raw, r.TrialResult)
		byName[r.Method] = r
	}
	var out []hub.ResultView
	seen := map[string]bool{}
	for _, r := range hub.RankTrial(raw) {
		out = append(out, byName[r.Method])
		seen[r.Method] = true
	}
	for _, r := range t.Results {
		if !seen[r.Method] {
			out = append(out, r)
		}
	}
	return out
}

func testResults(c *client, o *opts, iran, kharej string) error {
	s, err := c.state()
	if err != nil {
		return err
	}
	var keys []string
	for k := range s.LastTrials {
		keys = append(keys, k)
	}
	if iran != "" || kharej != "" {
		if iran == "" || kharej == "" {
			return errors.New("give both -iran and -kharej, or neither")
		}
		in, err := s.node(iran)
		if err != nil {
			return err
		}
		kn, err := s.node(kharej)
		if err != nil {
			return err
		}
		keys = []string{in.ID + "|" + kn.ID}
		if s.LastTrials[keys[0]] == nil {
			return fmt.Errorf("no test between %s and %s yet", in.Name, kn.Name)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return s.LastTrials[keys[i]].Finished.After(s.LastTrials[keys[j]].Finished) })
	if o.json {
		out := map[string]*hub.TrialView{}
		for _, k := range keys {
			out[k] = s.LastTrials[k]
		}
		return printJSON(out)
	}
	if len(keys) == 0 {
		fmt.Println("No tests yet. Run one: meshgate-hub " + strings.Split(testUsage, "\n")[0])
		return nil
	}
	for i, k := range keys {
		if i > 0 {
			fmt.Println()
			fmt.Println(gray(strings.Repeat("─", 72)))
		}
		printTrial(s, s.LastTrials[k])
	}
	return nil
}

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"meshgate/pkg/hub"
)

const testUsage = "test -iran SERVER -kharej SERVER [-methods a,b | -all] [-ports 40080] [-per 15] [-detach]\n" +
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
		return followTrial(c, o, false)
	case "stop", "cancel":
		if _, err := parse(flags(o, "test stop", "test stop"), args, 0, 0); err != nil {
			return err
		}
		if err := c.do("POST", "/api/trial/stop", nil, nil, 30*time.Second); err != nil {
			return err
		}
		fmt.Println(green("✓") + " Stopping the test; the method being tried is removed first.")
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
	all := fs.Bool("all", false, "test every method")
	ports := fs.String("ports", "40080", "port forwarded through each test tunnel (none: no port)")
	per := fs.Int("per", 15, "seconds a running tunnel gets to answer (installing is not counted)")
	detach := fs.Bool("detach", false, "start it and return; follow with: meshgate-hub test watch")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *iran == "" || *kharej == "" {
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
	req := hub.TrialRequest{Iran: in.ID, Kharej: kn.ID, Methods: splitList(*methods), Ports: splitPorts(*ports), PerTry: *per}
	if *all {
		req.Methods, req.Scope = nil, "all"
	}
	if err := c.do("POST", "/api/trial", req, nil, 60*time.Second); err != nil {
		if strings.Contains(err.Error(), "already running") {
			return fmt.Errorf("%v (watch it: meshgate-hub test watch)", err)
		}
		return err
	}
	if *detach {
		fmt.Println(green("✓") + " Test started. Follow it: meshgate-hub test watch · stop it: meshgate-hub test stop")
		return nil
	}
	return followTrial(c, o, true)
}

const trialRow = "%-14s %-6s %9s %6s %6s  %-15s %s\n"

func trialResultRow(r hub.ResultView) string {
	res, rt, loss, sp, detail := red("FAIL"), "–", "–", "–", r.Reason
	if detail == "" {
		detail = r.Error
	}
	if r.OK {
		res, detail = green("ok  "), ""
		rt = fmt.Sprintf("%.1f ms", r.RTTms)
		loss = fmt.Sprintf("%.0f%%", r.Loss)
		sp = speed(r.Speed)
	} else if r.Action != "" {
		detail += " → " + r.Action
	}
	if r.Leftover {
		detail += " (test tunnel left behind)"
	}
	if r.OK && r.Speed != nil && r.Speed.Error != "" {
		detail = "speed: " + r.Speed.Error
	}
	// res is coloured: pad by its visible width.
	return fmt.Sprintf("%-14s %s %9s %6s %5.0fs  %-15s %s\n", r.Method, res+"  ", rt, loss, r.Seconds, sp, clip(detail, 110))
}

// followTrial prints each result as it arrives until the test ends. Ctrl-C
// only stops watching: the test goes on in the hub.
func followTrial(c *client, o *opts, fresh bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	shown, header := 0, false
	var last *hub.TrialView
	var s *apiState
	for {
		var err error
		s, err = c.state()
		if err != nil {
			return err
		}
		t := s.Trial
		if t == nil || (!t.Running && !fresh && len(t.Results) == 0) {
			fmt.Println("No test is running. Start one: meshgate-hub " + strings.Split(testUsage, "\n")[0])
			return nil
		}
		if o.json {
			if !t.Running {
				return printJSON(t)
			}
		} else {
			if !header {
				fmt.Printf("Testing %d methods between %s (Iran) and %s (Kharej). Ctrl-C stops watching, not the test.\n\n",
					t.Total, bold(s.nodeName(t.Iran)), bold(s.nodeName(t.Kharej)))
				fmt.Print(gray(fmt.Sprintf(trialRow, "METHOD", "RESULT", "RTT", "LOSS", "TIME", "MBPS UP/DOWN", "DETAIL")))
				header = true
			}
			for ; shown < len(t.Results); shown++ {
				fmt.Print(trialResultRow(t.Results[shown]))
			}
		}
		last = t
		if !t.Running {
			break
		}
		select {
		case <-ctx.Done():
			fmt.Println("\nStopped watching. The test goes on in the hub: meshgate-hub test watch · meshgate-hub test stop")
			return nil
		case <-time.After(2 * time.Second):
		}
	}
	if !o.json {
		trialSummary(s, last)
	}
	if last.Error != "" {
		return errQuiet
	}
	return nil
}

func trialSummary(s *apiState, t *hub.TrialView) {
	ok := 0
	for _, r := range t.Results {
		if r.OK {
			ok++
		}
	}
	fmt.Printf("\n%d of %d methods worked", ok, len(t.Results))
	if len(t.Results) < t.Total {
		fmt.Printf(" (%d not tried)", t.Total-len(t.Results))
	}
	fmt.Println(".")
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
		state = fmt.Sprintf("running (%d of %d done", len(t.Results), t.Total)
		if t.Current != "" {
			state += ", now " + t.Current
		}
		state += ")"
	}
	fmt.Printf("Test between %s (Iran) and %s (Kharej): %s, started %s\n\n", bold(s.nodeName(t.Iran)), bold(s.nodeName(t.Kharej)), state, ago(t.Started))
	fmt.Print(gray(fmt.Sprintf(trialRow, "METHOD", "RESULT", "RTT", "LOSS", "TIME", "MBPS UP/DOWN", "DETAIL")))
	for _, r := range rankedView(t) {
		fmt.Print(trialResultRow(r))
	}
	if !t.Running {
		trialSummary(s, t)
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

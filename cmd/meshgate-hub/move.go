package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/lazyre"
)

// cmdMove creates, shows or cancels a one-line move of this hub to a new
// server, or (-undo) makes a moved hub usable again.
func cmdMove(o *opts, args []string) error {
	fs := flags(o, "move", "move -to NEW_SERVER[:PORT] [-force] | move -status | move -cancel | move -undo")
	to := fs.String("to", "", "address of the new server (IP or name; port 8443 unless given)")
	force := fs.Bool("force", false, "move even though some servers are too old or cannot reach the new address now")
	status := fs.Bool("status", false, "show the pending move")
	cancel := fs.Bool("cancel", false, "withdraw the move command and accept changes again")
	undo := fs.Bool("undo", false, "use this hub again after a move (then restart it and repoint servers back)")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	modes := 0
	for _, b := range []bool{*to != "", *status, *cancel, *undo} {
		if b {
			modes++
		}
	}
	if modes != 1 {
		return usageErr("move -to NEW_SERVER[:PORT] [-force] | move -status | move -cancel | move -undo")
	}
	c := newClient(o.dir)
	switch {
	case *undo:
		// Local file, so it works while the moved hub refuses its API.
		err := os.Remove(filepath.Join(o.dir, "moved.json"))
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("this hub is not marked as moved")
		}
		if err != nil {
			return err
		}
		fmt.Println(green("✓") + " This hub is no longer marked as moved. Make sure the new hub is turned off, then:")
		fmt.Println("    systemctl restart meshgate-hub")
		fmt.Println("  and on each server: sudo meshgate node repoint <this server>:8443")
		return nil
	case *cancel:
		if err := c.do("DELETE", "/api/move", nil, nil, 30*time.Second); err != nil {
			return err
		}
		fmt.Println(green("✓") + " Move cancelled. The hub accepts changes again.")
		return nil
	case *status:
		var v hub.MoveView
		if err := c.do("GET", "/api/move", nil, &v, 30*time.Second); err != nil {
			return err
		}
		if o.json {
			return printJSON(v)
		}
		if v.Phase == "" {
			fmt.Println("No move is pending.")
			return nil
		}
		if v.Result != "" {
			fmt.Println(strings.TrimSuffix(v.Result, "\n"))
			return nil
		}
		kv("Moving to", v.To)
		kv("Step", map[string]string{"pending": "waiting for the command on the new server", "frozen": "copied; changes are paused",
			"switching": "moving servers now"}[v.Phase])
		kv("Expires", v.Expires.Local().Format(time.RFC1123))
		return nil
	}
	var v hub.MoveView
	if err := c.do("POST", "/api/move", map[string]any{"to": *to, "force": *force}, &v, 30*time.Second); err != nil {
		return err
	}
	if o.json {
		return printJSON(v)
	}
	fmt.Println("Run this as root on the NEW server (" + v.To + "), a fresh server or one of this hub's servers:")
	fmt.Println()
	fmt.Println("  " + bold(v.Command))
	fmt.Println()
	fmt.Println(gray("It installs MeshGate there with this hub's settings, moves every connected server and leaves"))
	fmt.Println(gray("this hub running only to send late servers on. Single use; valid until " + v.Expires.Local().Format("15:04") + "."))
	if len(v.Older) > 0 {
		fmt.Println(yellow("!") + " Too old to follow on their own (run `sudo meshgate node repoint " + v.To + "` on them later): " + strings.Join(v.Older, ", "))
	}
	if len(v.Offline) > 0 {
		fmt.Println(yellow("!") + " Offline now; they follow when they next reach this hub: " + strings.Join(v.Offline, ", "))
	}
	return nil
}

var moveListenToken = lazyre.New(`^[0-9a-f]{16,128}$`)

// moveListenFor bounds the throwaway listener (shorter in tests).
var moveListenFor = 2 * time.Minute

// moveListen answers the old hub's reachability check during a move: it
// serves sha256(TOKEN) over TLS with a throwaway certificate on ADDR for two
// minutes. TOKEN comes from stdin, never the command line, which every
// process on the server can read.
// The move script runs it before MeshGate is installed here.
func moveListen(args []string) int {
	var token string
	switch len(args) {
	case 1:
		b, _ := io.ReadAll(io.LimitReader(os.Stdin, 257))
		token = strings.TrimSpace(string(b))
	case 2: // tests and older scripts
		token = args[1]
	}
	if !moveListenToken.MatchString(token) {
		fmt.Fprintln(os.Stderr, "usage: meshgate-hub move-listen ADDR < TOKEN_FILE")
		return 2
	}
	cert, err := hub.SelfSignedCert(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ln, err := net.Listen("tcp", args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// Serve only a hash of the token: anyone can read this listener, and
	// the old hub hands out its settings only to whoever holds the token.
	sum := sha256.Sum256([]byte(token))
	answer := hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("GET /meshgate-move-check", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, answer)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	time.AfterFunc(moveListenFor, func() { _ = srv.Close() })
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

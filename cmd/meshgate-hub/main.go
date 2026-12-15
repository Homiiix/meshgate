// meshgate-hub is the MeshGate control plane: one small binary with a web
// dashboard. Servers join it with `meshgate node join`; tunnels configured here
// are deployed to both servers, started and tested automatically.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/hostip"
	"meshgate/pkg/hub"
	"meshgate/pkg/version"
)

func main() {
	fs := flag.NewFlagSet("meshgate-hub", flag.ExitOnError)
	dir := fs.String("dir", envOr("MESHGATE_HUB_DIR", "/etc/meshgate-hub"), "state directory")
	listen := fs.String("listen", ":8443", "HTTPS listen address for the dashboard and nodes")
	public := fs.String("public", "", "address nodes dial (IP or host[:port]); default: detected public IPv4 + listen port")
	tIran := fs.String("iran", "", "trial: Iran server (name, address or id)")
	tKharej := fs.String("kharej", "", "trial: Kharej server (name, address or id)")
	tMethods := fs.String("methods", "", "trial: comma-separated methods")
	tPorts := fs.String("ports", "", "trial: comma-separated forwarded ports (optional)")
	tPer := fs.Int("per", 15, "trial: seconds a running tunnel gets to answer (installing is not counted)")
	raw := fs.Bool("raw", false, "join: print only the token (for scripts)")
	userFlag := fs.String("user", "", "passwd: new dashboard username (default: keep the current one)")
	publicCert := fs.Bool("public-cert", envOr("MESHGATE_HUB_PUBLIC_CERT", "") == "1", "get a free browser-trusted certificate for the public IP from Let's Encrypt (TCP port 80 must be reachable)")
	acmeDir := fs.String("acme-directory", hub.LetsEncrypt, "ACME directory URL (testing)")
	acmeHTTP := fs.String("acme-http", ":80", "where the certificate check (http-01) is answered")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: meshgate-hub [command] [flags]

Commands:
  (none)     run the hub
  passwd     set the dashboard username and password (-user NAME)
  join       print a one-time command that installs MeshGate on a server and joins it
  info       print the dashboard address and certificate fingerprint
  trial      deploy, test and remove each method between two servers:
             meshgate-hub trial -iran NAME -kharej NAME -methods gre,wireguard,rathole
  version

Flags:
`)
		fs.PrintDefaults()
	}
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if cmd == "" && fs.NArg() > 0 { // flags first, command last
		cmd = fs.Arg(0)
	}

	switch cmd {
	case "version":
		fmt.Println("meshgate-hub", version.Version)
		return
	case "trial":
		if err := trialCommand(*dir, hub.TrialRequest{Iran: *tIran, Kharej: *tKharej, Methods: splitList(*tMethods), Ports: splitList(*tPorts), PerTry: *tPer}); err != nil {
			log.Fatal(err)
		}
		return
	case "info":
		pubHost, pubPort := publicAddr(*public, *listen)
		_, pin, err := hub.LoadOrCreateCert(*dir, []string{pubHost})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("dashboard: https://%s\ncertificate SHA-256: %s\n", net.JoinHostPort(pubHost, pubPort), pin)
		return
	case "join", "passwd":
		rawJoin, newUser = *raw, *userFlag
		// Prefer the running hub so its in-memory state stays authoritative.
		if err := adminCommand(*dir, cmd); err == nil {
			return
		} else if !errors.Is(err, errNoHub) {
			log.Fatal(err)
		}
	case "":
	default:
		fs.Usage()
		os.Exit(2)
	}

	if err := os.MkdirAll(*dir, 0o700); err != nil {
		log.Fatal(err)
	}
	pubHost, pubPort := publicAddr(*public, *listen)
	cert, pin, err := hub.LoadOrCreateCert(*dir, []string{pubHost})
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	spki, err := hub.SPKIPin(cert.Certificate[0])
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	h, err := hub.New(hub.Options{Dir: *dir, CertSHA256: pin, SPKIPin: spki, PublicURL: "wss://" + net.JoinHostPort(pubHost, pubPort) + "/v1/node"})
	if err != nil {
		log.Fatal(err)
	}

	switch cmd {
	case "passwd":
		if err := h.SetCredentials(askUser(h.User()), readLine("New dashboard password (min 10 chars): ")); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Login set: username %q.\n", h.User())
		return
	case "join":
		tok, err := h.NewJoinToken(time.Hour)
		if err != nil {
			log.Fatal(err)
		}
		printJoin(tok, h.InstallCommand(tok))
		return
	}

	h.StartMonitor()
	if !h.HasPassword() {
		pw := randomPassword()
		if err := h.SetPassword(pw); err != nil {
			log.Fatal(err)
		}
		// Not printed: under systemd stdout is the journal, kept for months.
		pwFile := filepath.Join(*dir, "initial-password")
		if err := os.WriteFile(pwFile, []byte(pw+"\n"), 0o600); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("\n  First start: dashboard username %q, password in %s (root only).\n  Change them with: meshgate-hub passwd  (that also deletes the file)\n\n", h.User(), pwFile)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sock := filepath.Join(*dir, "admin.sock")
	_ = os.Remove(sock)
	if ln, err := net.Listen("unix", sock); err != nil {
		log.Printf("admin socket unavailable (%v); `meshgate-hub join` will not reach this process", err)
	} else {
		_ = os.Chmod(sock, 0o600)
		asrv := &http.Server{Handler: h.AdminHandler(), ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = asrv.Serve(ln) }()
		defer asrv.Close()
		defer os.Remove(sock)
	}

	certIP := ""
	if *publicCert {
		if ip := net.ParseIP(pubHost); ip != nil && ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			certIP = pubHost
		} else {
			log.Printf("public certificate: %q is not a public IPv4 address; the dashboard keeps its own certificate", pubHost)
		}
	}
	cm, err := hub.NewCertManager(cert, certIP, *dir)
	if err != nil {
		log.Fatal(err)
	}
	cm.Directory, cm.HTTPAddr = *acmeDir, *acmeHTTP
	h.SetCertManager(cm)
	go cm.Run(ctx)
	srv := &http.Server{
		Addr:              *listen,
		Handler:           h.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         &tls.Config{GetCertificate: cm.GetCertificate, MinVersion: tls.VersionTLS12},
		ErrorLog:          log.New(os.Stderr, "http: ", 0),
	}
	go func() {
		<-ctx.Done()
		h.Close()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("MeshGate Hub %s: dashboard https://%s  (certificate SHA-256 %s…)", version.Version, net.JoinHostPort(pubHost, pubPort), pin[:16])
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

var errNoHub = errors.New("hub is not running")

// adminCommand runs join/passwd against a running hub via its unix socket.
func adminCommand(dir, cmd string) error {
	sock := filepath.Join(dir, "admin.sock")
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	var body []byte
	if cmd == "passwd" {
		if _, err := os.Stat(sock); err != nil {
			return errNoHub
		}
		u := askUser("")
		body, _ = json.Marshal(map[string]string{"username": u, "password": readLine("New dashboard password (min 10 chars): ")})
	}
	resp, err := hc.Post("http://hub/"+cmd, "application/json", bytes.NewReader(body))
	if err != nil {
		return errNoHub
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%v", out["error"])
	}
	if cmd == "join" {
		inst, _ := out["install"].(string)
		printJoin(out["token"].(string), inst)
	} else {
		fmt.Println("Login set. Sign in to the dashboard again.")
	}
	return nil
}

var rawJoin bool

func printJoin(tok, install string) {
	if rawJoin {
		fmt.Println(tok)
		return
	}
	if install != "" {
		fmt.Printf("Run on the new server (valid 1 hour, single use). It installs MeshGate from GitHub (from this hub if GitHub is blocked there) and joins it:\n\n  %s\n\n", install)
		fmt.Printf("If MeshGate is already installed there, this is enough:\n\n  meshgate node join '%s'\n\n", tok)
		return
	}
	fmt.Printf("Run on the server (valid 1 hour, single use):\n\n  meshgate node join '%s'\n\n", tok)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// publicAddr returns the host and port nodes should dial.
func publicAddr(public, listen string) (string, string) {
	_, lport, err := net.SplitHostPort(listen)
	if err != nil || lport == "" {
		lport = "8443"
	}
	if public != "" {
		if h, p, err := net.SplitHostPort(public); err == nil {
			return h, p
		}
		return public, lport
	}
	if ip := hostip.Public4(); ip != "" {
		return ip, lport
	}
	return hostip.Local4(), lport
}

func randomPassword() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// readLine reads one whole line (spaces included). On a terminal, echo is off
// while typing so the password does not appear on screen or in scrollback.
func readLine(prompt string) string {
	fmt.Print(prompt)
	fd := int(os.Stdin.Fd())
	if t, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		quiet := *t
		quiet.Lflag &^= unix.ECHO
		if unix.IoctlSetTermios(fd, unix.TCSETS, &quiet) == nil {
			defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, t); fmt.Println() }()
		}
	}
	s, _ := in().ReadString('\n')
	return strings.TrimRight(s, "\r\n")
}

// in returns one reader per os.Stdin, so two prompts never lose input the
// first one buffered.
func in() *bufio.Reader {
	if stdinF != os.Stdin {
		stdinF, stdinR = os.Stdin, bufio.NewReader(os.Stdin)
	}
	return stdinR
}

var (
	stdinF *os.File
	stdinR *bufio.Reader
)

var newUser string // passwd -user

// askUser returns the -user flag, or asks (Enter keeps the current name).
func askUser(current string) string {
	if newUser != "" {
		return newUser
	}
	// Piped input (printf '%s\n' "$pw" | meshgate-hub passwd) carries only the
	// password, as before usernames existed: keep the current name.
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return ""
	}
	hint := "Enter keeps the current one"
	if current != "" {
		hint = "Enter keeps " + current
	}
	fmt.Printf("Dashboard username (%s): ", hint)
	s, _ := in().ReadString('\n')
	return strings.TrimSpace(s)
}

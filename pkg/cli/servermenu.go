package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"meshgate/pkg/catalog"
	"meshgate/pkg/node"
	"meshgate/pkg/tunnel"
	"meshgate/pkg/version"
)

// The server menu. Tunnels are created, edited, tested and removed in the
// dashboard (MeshGate Hub), so on a server the menu only shows what runs here,
// connects the server to a dashboard, updates and uninstalls. The older
// stand-alone menu (tunnels by setup link, without a dashboard) is still there
// as `meshgate classic`.

const hubBin = "/usr/local/bin/meshgate-hub"

func hubInstalled() bool {
	_, err := os.Stat(hubBin)
	return err == nil
}

func serviceState(unit string) string {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	return strings.TrimSpace(string(out))
}

// hubAddress asks the installed hub for its dashboard address.
func hubAddress() string {
	out, err := exec.Command(hubBin, "info").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "dashboard: "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func serverSummary() {
	if hubInstalled() {
		state := serviceState("meshgate-hub")
		KV("Dashboard", fmt.Sprintf("%s  (%s)", orDash(hubAddress()), state))
	}
	if id, err := node.LoadIdentity(StoreDir); err == nil {
		where := hubURL(id.Hub)
		if strings.Contains(where, "://127.0.0.1:") {
			where = "the dashboard on this server"
		}
		KV("Connected to", fmt.Sprintf("%s  (meshgate-node %s)", where, serviceState("meshgate-node")))
	} else {
		KV("Connected to", "no dashboard yet")
	}
	if st, err := catalog.LoadStore(StoreDir); err == nil {
		up := 0
		for _, s := range tunnel.GetStatuses(st.Tunnels) {
			if s.Up() {
				up++
			}
		}
		KV("Tunnels here", fmt.Sprintf("%d (%d running)", len(st.Tunnels), up))
	}
	fmt.Println()
}

// hubURL turns the node channel address into the dashboard address.
func hubURL(ws string) string {
	s := strings.TrimPrefix(ws, "wss://")
	s, _, _ = strings.Cut(s, "/")
	return "https://" + s
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

// RunServerMenu is what `meshgate` opens.
func RunServerMenu() {
	for {
		Header()
		serverSummary()
		hub := hubInstalled()
		_, joinErr := node.LoadIdentity(StoreDir)
		joined := joinErr == nil
		Opt("1", "Status", "tunnels on this server and their traffic")
		if hub {
			Opt("2", "Dashboard login", "address, username, change the password")
		} else {
			Opt("2", "Connect to a dashboard", "paste the line from Add server")
		}
		Opt("3", "Update", "install the latest version")
		Opt("4", "Logs", "last messages of the MeshGate services")
		Opt("5", "Uninstall", "remove MeshGate from this server")
		if hub {
			Opt("6", "Servers and tunnels", "manage everything here, like in the dashboard")
		}
		Opt("0", "Exit", "")
		fmt.Println()
		if hub {
			fmt.Printf(" %sTunnels are managed in the dashboard, with option 6, or with: meshgate-hub help%s\n", Gray, Reset)
		} else {
			fmt.Printf(" %sTunnels are created and changed in the dashboard.%s\n", Gray, Reset)
		}
		Rule()
		switch Ask("Choice", "") {
		case "1":
			Header()
			Title("Status")
			StatusTable()
			Pause()
		case "2":
			if hub {
				dashboardLoginScreen()
			} else {
				connectScreen(joined)
			}
		case "3":
			updateScreen(joined, hub)
		case "4":
			logsScreen()
		case "5":
			uninstallScreen()
		case "6":
			if hub {
				cmd := exec.Command(hubBin, "menu")
				cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
				_ = cmd.Run()
			}
		case "0", "q", "exit", "":
			fmt.Println()
			return
		}
	}
}

func dashboardLoginScreen() {
	Header()
	Title("Dashboard login")
	KV("Address", orDash(hubAddress()))
	if b, err := os.ReadFile("/etc/meshgate-hub/initial-password"); err == nil {
		KV("Username", "admin")
		KV("Password", strings.TrimSpace(string(b))+"  (generated at install)")
	} else {
		KV("Password", "the one you set (forgotten? set a new one below)")
	}
	fmt.Println()
	if Confirm("Set a new username and password now?", false) {
		cmd := exec.Command(hubBin, "passwd")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			Err("Not changed: " + err.Error())
		}
	}
	Pause()
}

// joinTokenFrom accepts the token itself or any line that contains it.
func joinTokenFrom(s string) string {
	for _, f := range strings.Fields(strings.NewReplacer("'", " ", "\"", " ").Replace(s)) {
		if strings.HasPrefix(f, "mgjoin1.") {
			return f
		}
	}
	return ""
}

func connectScreen(joined bool) {
	Header()
	Title("Connect to a dashboard")
	if joined {
		Warn("This server is already connected to a dashboard. Joining again adds it as a new server.")
		if !Confirm("Continue?", false) {
			return
		}
	}
	Info("In the dashboard click  Add server  and copy the line it shows.")
	Info("The easiest is to run that line on this server directly; or paste it here:")
	fmt.Println()
	tok := joinTokenFrom(Ask("Line or token", ""))
	if tok == "" {
		Err("No join token (mgjoin1.…) in that line.")
		Pause()
		return
	}
	cmd := exec.Command("/usr/local/bin/meshgate", "node", "join", tok)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		Err("Joining failed: " + err.Error())
	}
	Pause()
}

func updateScreen(joined, hub bool) {
	Header()
	Title("Update")
	KV("Installed", version.Version)
	fmt.Println()
	if joined && !hub {
		Info("Easiest: in the dashboard click  Add server  and run that line here.")
		Info("It installs the dashboard's version from GitHub, or from the hub if GitHub is blocked here.")
		fmt.Println()
		if !Confirm("Update from GitHub instead?", false) {
			return
		}
	}
	if hub {
		Info("Download the new offline bundle and run:  sudo bash meshgate-offline/install.sh --hub")
		Info("That updates the dashboard and this server; other servers then update with the Add server line.")
		fmt.Println()
		if !Confirm("Update from GitHub now?", false) {
			return
		}
	}
	updateMenu()
}

func logsScreen() {
	Header()
	Title("Logs")
	args := []string{"--no-pager", "-n", "60", "-o", "short-iso"}
	for _, u := range []string{"meshgate-hub", "meshgate-node", "meshgate-agent"} {
		if serviceState(u) != "" {
			args = append(args, "-u", u)
		}
	}
	cmd := exec.Command("journalctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	_ = cmd.Run()
	Pause()
}

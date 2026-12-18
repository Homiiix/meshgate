package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"meshgate/pkg/cli"
	"meshgate/pkg/node"
)

// nodeCommand handles `meshgate node join|repoint|run|status`.
func nodeCommand(args []string) {
	if len(args) == 0 {
		log.Fatal("usage: meshgate node join '<token>' | repoint HOST:PORT | run | status")
	}
	switch args[0] {
	case "join":
		// The token comes first so flags may follow it: meshgate node join 'mgjoin1…' -name tehran
		if len(args) < 2 {
			log.Fatal("usage: meshgate node join '<token>' [-name NAME] [-ip PUBLIC_IP] [-no-service]")
		}
		fs := flag.NewFlagSet("node join", flag.ExitOnError)
		host, _ := os.Hostname()
		name := fs.String("name", host, "name shown in the hub")
		ip := fs.String("ip", "", "public IPv4 peers should use (default: the address the hub sees)")
		noService := fs.Bool("no-service", false, "do not install and start the meshgate-node service")
		via := fs.String("hub", "", "reach the hub at this wss:// address instead of the one in the token (e.g. wss://127.0.0.1:8443/v1/node on the hub's own server)")
		_ = fs.Parse(args[2:])
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		id, err := node.JoinVia(ctx, args[1], *via, cli.StoreDir, *name, *ip)
		if err != nil {
			log.Fatalf("join failed: %v", err)
		}
		fmt.Printf("Joined hub %s as %q (node %s).\n", id.Hub, *name, id.Node)
		if *noService {
			fmt.Println("Run `meshgate node run` to connect.")
			return
		}
		if err := installNodeService(); err != nil {
			log.Fatalf("joined, but starting meshgate-node failed: %v\nstart it with: systemctl enable --now meshgate-node", err)
		}
		fmt.Println("meshgate-node service is running; this server now appears online in the hub.")
	case "repoint":
		if len(args) < 2 || len(args) > 3 || (len(args) == 3 && args[2] != "-no-service") {
			log.Fatal("usage: meshgate node repoint HOST:PORT [-no-service]")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := node.Repoint(ctx, cli.StoreDir, args[1]); err != nil {
			log.Fatalf("hub address unchanged: %v", err)
		}
		if len(args) == 3 {
			fmt.Println("Hub verified and saved. Restart the node control channel to reconnect.")
			return
		}
		if out, err := exec.Command("systemctl", "restart", "meshgate-node").CombinedOutput(); err != nil {
			log.Fatalf("hub address saved but service restart failed: %v: %s; retry: systemctl restart meshgate-node", err, out)
		}
		fmt.Println("Hub verified. Restarted meshgate-node; check meshgate-hub servers on the new hub.")
	case "run":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := node.Run(ctx, cli.StoreDir, &node.TunnelExecutor{StoreDir: cli.StoreDir}); err != nil {
			log.Fatal(err)
		}
	case "status":
		id, err := node.LoadIdentity(cli.StoreDir)
		if err != nil {
			fmt.Println("not joined to a hub")
			os.Exit(1)
		}
		fmt.Printf("hub:  %s\nnode: %s\n", id.Hub, id.Node)
	default:
		log.Fatalf("unknown node command %q", args[0])
	}
}

const nodeUnit = `[Unit]
Description=MeshGate node (control channel to MeshGate Hub)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/local/bin/meshgate node run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`

func installNodeService() error {
	if err := os.WriteFile("/etc/systemd/system/meshgate-node.service", []byte(nodeUnit), 0o644); err != nil {
		return err
	}
	for _, a := range [][]string{{"daemon-reload"}, {"enable", "meshgate-node"}, {"restart", "meshgate-node"}} {
		if out, err := exec.Command("systemctl", a...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %v: %s", a, err, out)
		}
	}
	return nil
}

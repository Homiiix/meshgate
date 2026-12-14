package main

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/node"
)

// runAddon fetches (hub mirror first, then upstream), verifies and runs the
// add-on for this tunnel. Exec'd tools never return; supervised ones return
// nil on a clean SIGTERM.
func runAddon(env map[string]string, storeDir string) error {
	var fetchers []addon.Fetcher
	if f, ok := node.HubFetcher(storeDir); ok {
		fetchers = append(fetchers, f)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	p, err := addon.Prepare(ctx, env, filepath.Join(storeDir, "addons"), fetchers)
	if err != nil {
		return fmt.Errorf("add-on %s: %w", env["KIND"], err)
	}
	log.Printf("%s: starting %s (%s side)", env["NAME"], env["KIND"], env["ROLE"])
	return p.Exec()
}

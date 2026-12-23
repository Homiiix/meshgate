package main

import (
	"fmt"
	"os"
	"strings"
)

// Shell completion: the script asks `meshgate-hub __complete WORDS...` for
// candidates, so server, tunnel, group and method names complete too.

const bashCompletion = `# bash completion for meshgate-hub
_meshgate_hub() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local IFS=$'\n'
  COMPREPLY=($(compgen -W "$(meshgate-hub __complete "${COMP_WORDS[@]:1:COMP_CWORD-1}" 2>/dev/null)" -- "$cur"))
}
complete -o default -F _meshgate_hub meshgate-hub
`

func cmdCompletion(args []string) error {
	if len(args) != 1 || args[0] != "bash" {
		return usageErr("completion bash      (then: source <(meshgate-hub completion bash))")
	}
	fmt.Print(bashCompletion)
	return nil
}

var subcommands = map[string][]string{
	"server": {"add", "show", "rename", "address", "ip", "update", "remove"},
	"tunnel": {"show", "create", "edit", "test", "start", "stop", "redeploy", "backup", "remove"},
	"test":   {"status", "watch", "stop", "results"},
	"group":  {"show", "create", "edit", "remove"},
}

var flagsOf = map[string][]string{
	"tunnel create": {"-iran", "-kharej", "-iran-ip", "-kharej-ip", "-port-ip", "-method", "-ports", "-profile", "-backup", "-no-wait"},
	"tunnel edit":   {"-name", "-iran", "-kharej", "-iran-ip", "-kharej-ip", "-port-ip", "-method", "-ports", "-profile", "-backup", "-no-wait"},
	"test":          {"-iran", "-kharej", "-iran-ip", "-kharej-ip", "-methods", "-preset", "-all", "-mode", "-concurrency", "-ports", "-per", "-detach"},
	"test results":  {"-iran", "-kharej"},
	"group create":  {"-iran", "-port", "-members", "-policy", "-no-wait"},
	"group edit":    {"-name", "-iran", "-port", "-members", "-policy", "-no-wait"},
	"server update": {"-all", "-no-wait"},
	"update":        {"-status", "-no-wait"},
	"live":          {"-watch", "-range", "-every"},
	"methods":       {"-v", "-family", "-goal", "-search", "-encrypted", "-presets"},
	"move":          {"-to", "-force", "-status", "-cancel", "-undo"},
}

// cmdComplete prints candidates for the word after args, one per line.
func cmdComplete(o *opts, args []string) error {
	top := []string{"status", "servers", "server", "tunnels", "tunnel", "methods", "test", "groups", "group",
		"live", "menu", "update", "info", "passwd", "join", "move", "backup", "backup-verify", "restore", "completion", "version", "help"}
	out := func(list []string) error {
		fmt.Println(strings.Join(list, "\n"))
		return nil
	}
	if len(args) == 0 {
		return out(top)
	}
	cmd := args[0]
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	if len(args) == 1 {
		if subs, ok := subcommands[cmd]; ok {
			if cmd == "test" {
				return out(append(subs, flagsOf["test"]...))
			}
			return out(subs)
		}
		if cmd == "help" {
			return out(top)
		}
	}
	key := cmd
	if _, ok := subcommands[cmd]; ok && sub != "" && !strings.HasPrefix(sub, "-") {
		key = cmd + " " + sub
	}
	prev := args[len(args)-1]
	if cmd == "methods" && prev == "-goal" {
		return out(goalKeys())
	}
	switch prev {
	case "-mode":
		return out([]string{"quick", "deep"})
	case "-concurrency":
		return out([]string{"auto", "1", "2", "3", "4"})
	}
	// The value of a flag.
	s, err := newClient(o.dir).state()
	if err != nil {
		return nil
	}
	var servers, tunnels, groups, methods []string
	for _, n := range s.Nodes {
		if strings.ContainsAny(n.Name, " 	'\"") {
			servers = append(servers, n.ID) // a name with spaces would split into words
		} else {
			servers = append(servers, n.Name)
		}
	}
	for _, p := range s.Pairs {
		tunnels = append(tunnels, p.Name)
	}
	for _, g := range s.Groups {
		groups = append(groups, g.Name)
	}
	for _, m := range s.Methods {
		methods = append(methods, m.Name)
	}
	switch prev {
	case "-iran", "-kharej":
		return out(servers)
	case "-iran-ip", "-kharej-ip", "-port-ip":
		ips, side := []string{"auto"}, strings.TrimSuffix(prev, "-ip")
		if prev == "-port-ip" {
			side = "-iran"
		}
		for i, a := range args[:len(args)-1] {
			if a == side {
				if n, err := s.node(args[i+1]); err == nil {
					for _, ip := range n.IPs {
						ips = append(ips, ip.IP)
					}
				}
			}
		}
		return out(ips)
	case "-method":
		return out(append([]string{"best"}, methods...))
	case "-backup":
		return out(append([]string{"none"}, methods...))
	case "-profile":
		return out([]string{"auto", "eco", "turbo", "hyper"})
	case "-policy":
		return out([]string{"failover", "balance", "sticky"})
	case "-range":
		return out([]string{"15m", "1h", "6h", "24h"})
	case "-methods":
		if len(s.Testable) > 0 {
			return out(s.Testable)
		}
		return out(methods)
	case "-preset":
		return out(presetNames(s))
	}
	flags := flagsOf[key]
	switch {
	case cmd == "server" && sub != "add" && sub != "":
		return out(append(servers, flags...))
	case cmd == "tunnel" && sub == "backup" && len(args) == 3:
		return out(append([]string{"none"}, methods...))
	case cmd == "tunnel" && sub != "create" && sub != "":
		return out(append(tunnels, flags...))
	case cmd == "group" && sub != "create" && sub != "":
		return out(append(groups, flags...))
	}
	_ = os.Stdout
	return out(flags)
}

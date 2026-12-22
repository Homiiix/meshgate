package sysinfo

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Load is this host's usage between two readings, in percent; 0 = unavailable.
type Load struct {
	CPUPct  float64 // all cores together
	CorePct float64 // the busiest core
	NICPct  float64 // busier direction of one physical interface, of its link speed
}

// LoadCounters is one reading of the counters behind Load.
type LoadCounters struct {
	at  time.Time
	cpu map[string]cpuTicks // "cpu" (all) and "cpu0"...
	nic nicCounters
}

type cpuTicks struct{ idle, total uint64 }

type nicCounters struct {
	rx, tx uint64 // bytes
	mbps   uint64 // link speed; 0 = unknown or not a physical interface
}

// ReadLoad reads the CPU counters and those of the physical interface that
// holds localIP (an address behind NAT is on none).
func ReadLoad(localIP string) LoadCounters {
	stat, _ := os.ReadFile("/proc/stat")
	return LoadCounters{at: time.Now(), cpu: parseStat(string(stat)), nic: readNIC(localIP)}
}

// Until is the load between two readings. A value that cannot be told (first
// reading, reset counters, unknown link speed) is 0.
func (a LoadCounters) Until(b LoadCounters) Load {
	var l Load
	secs := b.at.Sub(a.at).Seconds()
	if a.at.IsZero() || secs <= 0 {
		return l
	}
	for name, now := range b.cpu {
		was, ok := a.cpu[name]
		if !ok || now.total <= was.total || now.idle < was.idle || now.idle-was.idle > now.total-was.total {
			continue
		}
		busy := 100 * (1 - float64(now.idle-was.idle)/float64(now.total-was.total))
		if name == "cpu" {
			l.CPUPct = busy
		} else {
			l.CorePct = max(l.CorePct, busy)
		}
	}
	if x, y := a.nic, b.nic; x.mbps > 0 && x.mbps == y.mbps && y.rx >= x.rx && y.tx >= x.tx {
		l.NICPct = float64(max(y.rx-x.rx, y.tx-x.tx)) * 8 / secs / (float64(x.mbps) * 1e6) * 100
	}
	return l
}

// parseStat reads the cpu lines of /proc/stat. Idle and iowait are idle time;
// steal counts as busy: the host has no more to give.
func parseStat(s string) map[string]cpuTicks {
	out := map[string]cpuTicks{}
	for line := range strings.Lines(s) {
		f := strings.Fields(line)
		if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		var t cpuTicks
		for i, v := range f[1:9] { // guest time (after these) is already in user
			n, _ := strconv.ParseUint(v, 10, 64)
			t.total += n
			if i == 3 || i == 4 {
				t.idle += n
			}
		}
		out[f[0]] = t
	}
	return out
}

func readNIC(localIP string) nicCounters {
	ip := net.ParseIP(strings.TrimSpace(localIP))
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); !ok || ip == nil || !n.IP.Equal(ip) {
				continue
			}
			dir := filepath.Join("/sys/class/net", ifc.Name)
			if _, err := os.Stat(filepath.Join(dir, "device")); err != nil {
				return nicCounters{} // loopback, veth, tunnel
			}
			read := func(name string) uint64 {
				b, _ := os.ReadFile(filepath.Join(dir, name))
				v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64) // -1 = unknown
				return v
			}
			return nicCounters{rx: read("statistics/rx_bytes"), tx: read("statistics/tx_bytes"), mbps: read("speed")}
		}
	}
	return nicCounters{}
}

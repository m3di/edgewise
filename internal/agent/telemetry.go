package agent

import (
	"context"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/m3di/edgewise/internal/protocol"
)

// Collect takes a best-effort telemetry snapshot of this machine. Anything it
// cannot read is left empty.
func Collect() protocol.Telemetry {
	t := protocol.Telemetry{At: time.Now().UTC(), CPUs: runtime.NumCPU()}
	switch runtime.GOOS {
	case "linux":
		collectLinux(&t)
	case "darwin":
		collectDarwin(&t)
	}
	t.DiskTotalGB, t.DiskFreeGB = diskUsage("/")
	t.TopProcesses = topProcesses(8)
	return t
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func run(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func collectLinux(t *protocol.Telemetry) {
	if f := strings.Fields(readTrim("/proc/loadavg")); len(f) >= 3 {
		t.Load1, _ = strconv.ParseFloat(f[0], 64)
		t.Load5, _ = strconv.ParseFloat(f[1], 64)
		t.Load15, _ = strconv.ParseFloat(f[2], 64)
	}
	for _, line := range strings.Split(readTrim("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			t.MemTotalMB = kb / 1024
		case "MemAvailable:":
			t.MemAvailableMB = kb / 1024
		}
	}
	if f := strings.Fields(readTrim("/proc/uptime")); len(f) >= 1 {
		up, _ := strconv.ParseFloat(f[0], 64)
		t.UptimeSec = int64(up)
	}
	if v, err := strconv.ParseFloat(readTrim("/sys/class/thermal/thermal_zone0/temp"), 64); err == nil {
		c := round1(v / 1000)
		t.TempC = &c
	}
	if bats, _ := filepath.Glob("/sys/class/power_supply/BAT*"); len(bats) > 0 {
		if p, err := strconv.ParseFloat(readTrim(filepath.Join(bats[0], "capacity")), 64); err == nil {
			t.Battery = &protocol.Battery{Percent: p, State: strings.ToLower(readTrim(filepath.Join(bats[0], "status")))}
		}
	}
}

var (
	pageSizeRe = regexp.MustCompile(`page size of (\d+) bytes`)
	vmStatRe   = regexp.MustCompile(`^(Pages [a-z ]+):\s+(\d+)\.`)
	bootRe     = regexp.MustCompile(`sec = (\d+)`)
	battRe     = regexp.MustCompile(`(\d+)%;\s*([a-zA-Z ]+)`)
)

func collectDarwin(t *protocol.Telemetry) {
	if f := strings.Fields(strings.Trim(strings.TrimSpace(run("sysctl", "-n", "vm.loadavg")), "{}")); len(f) >= 3 {
		t.Load1, _ = strconv.ParseFloat(f[0], 64)
		t.Load5, _ = strconv.ParseFloat(f[1], 64)
		t.Load15, _ = strconv.ParseFloat(f[2], 64)
	}
	if b, err := strconv.ParseUint(strings.TrimSpace(run("sysctl", "-n", "hw.memsize")), 10, 64); err == nil {
		t.MemTotalMB = b / (1 << 20)
	}
	vm := run("vm_stat")
	if m := pageSizeRe.FindStringSubmatch(vm); m != nil {
		page, _ := strconv.ParseUint(m[1], 10, 64)
		var avail uint64
		for _, line := range strings.Split(vm, "\n") {
			if m := vmStatRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				switch m[1] {
				case "Pages free", "Pages inactive", "Pages speculative", "Pages purgeable":
					n, _ := strconv.ParseUint(m[2], 10, 64)
					avail += n
				}
			}
		}
		t.MemAvailableMB = avail * page / (1 << 20)
	}
	if m := bootRe.FindStringSubmatch(run("sysctl", "-n", "kern.boottime")); m != nil {
		if sec, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			t.UptimeSec = time.Now().Unix() - sec
		}
	}
	if m := battRe.FindStringSubmatch(run("pmset", "-g", "batt")); m != nil {
		p, _ := strconv.ParseFloat(m[1], 64)
		t.Battery = &protocol.Battery{Percent: p, State: strings.TrimSpace(m[2])}
	}
}

func topProcesses(n int) []protocol.Process {
	out := run("ps", "-Ao", "pid,pcpu,pmem,comm")
	var ps []protocol.Process
	for i, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		cpu, _ := strconv.ParseFloat(f[1], 64)
		mem, _ := strconv.ParseFloat(f[2], 64)
		ps = append(ps, protocol.Process{PID: pid, CPU: cpu, Mem: mem, Name: filepath.Base(strings.Join(f[3:], " "))})
	}
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].CPU+ps[i].Mem > ps[j].CPU+ps[j].Mem })
	if len(ps) > n {
		ps = ps[:n]
	}
	return ps
}

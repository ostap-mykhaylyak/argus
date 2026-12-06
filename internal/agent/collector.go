package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"argus/internal/proto"
)

// Version is set at build time with -ldflags "-X argus/internal/agent.Version=…".
var Version = "dev"

// Root is prepended to /proc, /etc and /var paths; tests point it at fixtures.
var Root = ""

func rootPath(p string) string { return filepath.Join(Root, p) }

func openRoot(p string) (*os.File, error) { return os.Open(rootPath(p)) }

// Collector samples the machine every Interval and keeps the latest report.
// HTTP requests only read that report, so polling never runs commands.
type Collector struct {
	cfg *Config
	log *slog.Logger

	mu     sync.RWMutex
	report *proto.Report

	prevCPU  cpuTimes
	haveCPU  bool
	prevRX   uint64
	prevTX   uint64
	prevNet  time.Time
	hostname string

	updates   *proto.Check // cached: apt is slow and its lists change daily
	updatesAt time.Time
}

// NewCollector prepares a collector; call Run to start sampling.
func NewCollector(cfg *Config, log *slog.Logger) *Collector {
	h, _ := os.Hostname()
	return &Collector{cfg: cfg, log: log, hostname: h}
}

// Report returns the latest report, or nil before the first sample.
func (c *Collector) Report() *proto.Report {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.report
}

// Run samples until ctx is cancelled. The first report is ready about one
// second after start, so CPU usage has two samples to compare.
func (c *Collector) Run(ctx context.Context) {
	c.sampleCPU()
	c.sampleNet()
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Second):
	}
	t := time.NewTicker(c.cfg.Interval)
	defer t.Stop()
	for {
		c.Collect(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Collect takes one sample and stores the report.
func (c *Collector) Collect(ctx context.Context) *proto.Report {
	r := &proto.Report{
		Agent:    Version,
		Hostname: c.hostname,
		Time:     time.Now().UTC(),
	}
	if f, err := openRoot("/etc/os-release"); err == nil {
		r.OS = parseOSRelease(f)
		f.Close()
	}
	if b, err := os.ReadFile(rootPath("/proc/sys/kernel/osrelease")); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
	}
	if f, err := openRoot("/proc/uptime"); err == nil {
		r.Uptime, _ = parseUptime(f)
		f.Close()
	}

	th := c.cfg.Thresholds
	r.Checks = append(r.Checks, c.checkCPU(th.CPU))
	r.Checks = append(r.Checks, c.checkLoad(th.Load))
	r.Checks = append(r.Checks, c.checkMemory(th.Memory, th.Swap)...)
	r.Checks = append(r.Checks, c.checkDisks(th.Disk, th.Inodes)...)
	r.Checks = append(r.Checks, c.checkNet())
	if rb := checkReboot(); rb != nil {
		r.Checks = append(r.Checks, *rb)
	}
	r.Checks = append(r.Checks, checkCertFiles(c.cfg.CertFiles, !c.cfg.certFilesDefault(), th.CertDays)...)

	// Services and commands can block, so they run in parallel with a deadline.
	var wg sync.WaitGroup
	var svc []proto.Check
	var failed *proto.Check
	cmds := make([]proto.Check, len(c.cfg.Commands))
	if len(c.cfg.Services) > 0 {
		wg.Go(func() { svc = checkServices(ctx, c.cfg.Services) })
	}
	if c.cfg.FailedUnitsOn() {
		wg.Go(func() { failed = checkFailedUnits(ctx, c.cfg.IgnoreFailedUnits) })
	}
	if c.cfg.UpdatesOn() && time.Since(c.updatesAt) > updatesEvery {
		// apt can take a while: it runs on its own and the next reports
		// carry its result.
		c.updatesAt = time.Now()
		go func() {
			u := checkUpdates(ctx)
			c.mu.Lock()
			c.updates = u
			c.mu.Unlock()
		}()
	}
	for i, cmd := range c.cfg.Commands {
		wg.Go(func() { cmds[i] = runCommand(ctx, cmd) })
	}
	wg.Wait()
	r.Checks = append(r.Checks, svc...)
	if failed != nil {
		r.Checks = append(r.Checks, *failed)
	}
	c.mu.RLock()
	if c.updates != nil {
		r.Checks = append(r.Checks, *c.updates)
	}
	c.mu.RUnlock()
	r.Checks = append(r.Checks, cmds...)

	c.mu.Lock()
	c.report = r
	c.mu.Unlock()
	return r
}

// level maps a value onto a threshold pair.
func level(v float64, t Threshold) proto.State {
	switch {
	case !t.enabled():
		return proto.OK
	case t.Crit > 0 && v >= t.Crit:
		return proto.Critical
	case t.Warn > 0 && v >= t.Warn:
		return proto.Warning
	}
	return proto.OK
}

func pct(v float64) *float64 { return &v }

func unknown(id, name string, err error) proto.Check {
	return proto.Check{ID: id, Name: name, State: proto.Unknown, Summary: err.Error()}
}

func (c *Collector) sampleCPU() (cpuTimes, error) {
	f, err := openRoot("/proc/stat")
	if err != nil {
		return cpuTimes{}, err
	}
	defer f.Close()
	return parseStat(f)
}

func (c *Collector) checkCPU(t Threshold) proto.Check {
	cur, err := c.sampleCPU()
	if err != nil {
		return unknown("cpu", "CPU", err)
	}
	prev, had := c.prevCPU, c.haveCPU
	c.prevCPU, c.haveCPU = cur, true
	if !had {
		return proto.Check{ID: "cpu", Name: "CPU", State: proto.OK, Summary: "warming up"}
	}
	p, ok := cpuPercent(prev, cur)
	if !ok {
		return proto.Check{ID: "cpu", Name: "CPU", State: proto.OK, Summary: "no new sample"}
	}
	return proto.Check{
		ID: "cpu", Name: "CPU", State: level(p, t),
		Summary: fmt.Sprintf("%.0f%% busy on %d cores", p, runtime.NumCPU()),
		Value:   p, Unit: "%", Percent: pct(p),
	}
}

func (c *Collector) checkLoad(t Threshold) proto.Check {
	f, err := openRoot("/proc/loadavg")
	if err != nil {
		return unknown("load", "Load", err)
	}
	defer f.Close()
	l, err := parseLoadAvg(f)
	if err != nil {
		return unknown("load", "Load", err)
	}
	cores := float64(runtime.NumCPU())
	per := l.five / cores
	return proto.Check{
		ID: "load", Name: "Load", State: level(per, t),
		Summary: fmt.Sprintf("%.2f %.2f %.2f (%.2f per core)", l.one, l.five, l.fifteen, per),
		Value:   l.five, Unit: "",
	}
}

func (c *Collector) checkMemory(mem, swap Threshold) []proto.Check {
	f, err := openRoot("/proc/meminfo")
	if err != nil {
		return []proto.Check{unknown("memory", "Memory", err)}
	}
	defer f.Close()
	m, err := parseMemInfo(f)
	if err != nil {
		return []proto.Check{unknown("memory", "Memory", err)}
	}
	used := m.total - min(m.available, m.total)
	p := float64(used) / float64(m.total) * 100
	out := []proto.Check{{
		ID: "memory", Name: "Memory", State: level(p, mem),
		Summary: fmt.Sprintf("%.0f%% used, %s of %s", p, humanBytes(used), humanBytes(m.total)),
		Value:   p, Unit: "%", Percent: pct(p),
	}}
	if m.swapTotal > 0 {
		su := m.swapTotal - min(m.swapFree, m.swapTotal)
		sp := float64(su) / float64(m.swapTotal) * 100
		out = append(out, proto.Check{
			ID: "swap", Name: "Swap", State: level(sp, swap),
			Summary: fmt.Sprintf("%.0f%% used, %s of %s", sp, humanBytes(su), humanBytes(m.swapTotal)),
			Value:   sp, Unit: "%", Percent: pct(sp),
		})
	}
	return out
}

func (c *Collector) checkDisks(space, inodes Threshold) []proto.Check {
	f, err := openRoot("/proc/self/mounts")
	if err != nil {
		return []proto.Check{unknown("disk", "Disk", err)}
	}
	mounts := parseMounts(f, c.cfg.IgnoreMounts)
	f.Close()
	var out []proto.Check
	for _, m := range mounts {
		id := "disk:" + m.path
		name := "Disk " + m.path
		if fi, err := os.Stat(rootPath(m.path)); err == nil && !fi.IsDir() {
			continue // a single file bind-mounted, as containers do with resolv.conf
		}
		u, err := diskUsage(rootPath(m.path))
		if err != nil {
			out = append(out, unknown(id, name, err))
			continue
		}
		if u.total == 0 {
			continue
		}
		p := float64(u.used) / float64(u.used+u.avail) * 100
		st := level(p, space)
		sum := fmt.Sprintf("%.0f%% used, %s free of %s", p, humanBytes(u.avail), humanBytes(u.total))
		if u.files > 0 {
			ip := float64(u.files-u.ffree) / float64(u.files) * 100
			if is := level(ip, inodes); is.Worse(st) {
				st = is
				sum += fmt.Sprintf(", inodes %.0f%% used", ip)
			}
		}
		out = append(out, proto.Check{
			ID: id, Name: name, State: st, Summary: sum,
			Value: p, Unit: "%", Percent: pct(p),
		})
	}
	return out
}

func (c *Collector) sampleNet() (rx, tx uint64, err error) {
	f, err := openRoot("/proc/net/dev")
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	return parseNetDev(f)
}

func (c *Collector) checkNet() proto.Check {
	rx, tx, err := c.sampleNet()
	if err != nil {
		return unknown("network", "Network", err)
	}
	now := time.Now()
	prevRX, prevTX, prevT := c.prevRX, c.prevTX, c.prevNet
	c.prevRX, c.prevTX, c.prevNet = rx, tx, now
	if prevT.IsZero() || rx < prevRX || tx < prevTX {
		return proto.Check{ID: "network", Name: "Network", State: proto.OK, Summary: "warming up"}
	}
	sec := now.Sub(prevT).Seconds()
	return proto.Check{
		ID: "network", Name: "Network", State: proto.OK,
		Summary: fmt.Sprintf("in %s/s, out %s/s", humanBytes(uint64(float64(rx-prevRX)/sec)), humanBytes(uint64(float64(tx-prevTX)/sec))),
	}
}

// checkReboot reports Debian/Ubuntu's pending-reboot flag; nil elsewhere.
func checkReboot() *proto.Check {
	if _, err := os.Stat(rootPath("/var/lib/dpkg")); err != nil {
		return nil
	}
	c := proto.Check{ID: "reboot", Name: "Reboot", State: proto.OK, Summary: "not required"}
	if _, err := os.Stat(rootPath("/var/run/reboot-required")); err == nil {
		c.State = proto.Warning
		c.Summary = "required"
		if b, err := os.ReadFile(rootPath("/var/run/reboot-required.pkgs")); err == nil {
			if n := len(strings.Fields(string(b))); n > 0 {
				c.Summary = fmt.Sprintf("required by %d package updates", n)
			}
		}
	}
	return &c
}

// checkServices asks systemd for every unit in one call.
func checkServices(ctx context.Context, units []string) []proto.Check {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := append([]string{"is-active", "--"}, units...)
	out, err := exec.CommandContext(ctx, "systemctl", args...).Output()
	// is-active exits non-zero when any unit is not active; the lines still come.
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		lines = append(lines, strings.TrimSpace(sc.Text()))
	}
	res := make([]proto.Check, len(units))
	for i, u := range units {
		c := proto.Check{ID: "service:" + u, Name: "Service " + u}
		if i >= len(lines) {
			c.State = proto.Unknown
			c.Summary = "systemctl gave no answer"
			if err != nil && !errors.As(err, new(*exec.ExitError)) {
				c.Summary = err.Error()
			}
			res[i] = c
			continue
		}
		c.Summary = lines[i]
		switch lines[i] {
		case "active":
			c.State = proto.OK
		case "activating", "reloading", "refreshing":
			c.State = proto.Warning
		default: // inactive, failed, deactivating, unknown
			c.State = proto.Critical
		}
		res[i] = c
	}
	return res
}

// maxPluginOutput caps what a plugin may print.
const maxPluginOutput = 8 << 10

// runCommand runs a Nagios-style plugin without a shell.
func runCommand(ctx context.Context, cmd Command) proto.Check {
	c := proto.Check{ID: "command:" + cmd.Name, Name: cmd.Name}
	ctx, cancel := context.WithTimeout(ctx, cmd.Timeout)
	defer cancel()
	x := exec.CommandContext(ctx, cmd.Command[0], cmd.Command[1:]...)
	x.WaitDelay = time.Second
	var buf limitedBuffer
	buf.max = maxPluginOutput
	x.Stdout = &buf
	x.Stderr = &buf
	err := x.Run()
	first, _, _ := strings.Cut(strings.TrimSpace(buf.String()), "\n")
	first, _, _ = strings.Cut(first, "|")
	c.Summary = strings.TrimSpace(first)
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		c.State = proto.Unknown
		c.Summary = fmt.Sprintf("timed out after %s", cmd.Timeout)
	case err == nil:
		c.State = proto.OK
	default:
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() >= 0 && ee.ExitCode() <= 3 {
			c.State = proto.State(ee.ExitCode())
		} else {
			c.State = proto.Unknown
			if c.Summary == "" {
				c.Summary = err.Error()
			}
		}
	}
	if c.Summary == "" {
		c.Summary = c.State.String()
	}
	return c
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

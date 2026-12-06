package agent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The parsers below take readers so they can be tested with fixtures on any OS.

// cpuTimes is the aggregate "cpu" line of /proc/stat, in clock ticks.
type cpuTimes struct {
	busy, total uint64
}

func parseStat(r io.Reader) (cpuTimes, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var vals []uint64
		for _, s := range f[1:] {
			v, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return cpuTimes{}, fmt.Errorf("stat: %w", err)
			}
			vals = append(vals, v)
		}
		// user nice system idle iowait irq softirq steal [guest guest_nice]
		// guest time is already counted in user, so only the first 8 add up.
		var total uint64
		for i, v := range vals {
			if i >= 8 {
				break
			}
			total += v
		}
		idle := vals[3]
		if len(vals) > 4 {
			idle += vals[4]
		}
		return cpuTimes{busy: total - idle, total: total}, nil
	}
	return cpuTimes{}, errors.New("stat: no cpu line")
}

// cpuPercent is the busy share between two samples.
func cpuPercent(prev, cur cpuTimes) (float64, bool) {
	if cur.total <= prev.total || cur.busy < prev.busy {
		return 0, false
	}
	return float64(cur.busy-prev.busy) / float64(cur.total-prev.total) * 100, true
}

type loadAvg struct{ one, five, fifteen float64 }

func parseLoadAvg(r io.Reader) (loadAvg, error) {
	b, err := io.ReadAll(io.LimitReader(r, 256))
	if err != nil {
		return loadAvg{}, err
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return loadAvg{}, errors.New("loadavg: short line")
	}
	var l loadAvg
	for i, p := range []*float64{&l.one, &l.five, &l.fifteen} {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return loadAvg{}, fmt.Errorf("loadavg: %w", err)
		}
		*p = v
	}
	return l, nil
}

// memInfo holds /proc/meminfo values in bytes.
type memInfo struct {
	total, available, swapTotal, swapFree uint64
}

func parseMemInfo(r io.Reader) (memInfo, error) {
	var m memInfo
	var free, buffers, cached uint64
	haveAvail := false
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			v *= 1024
		}
		switch key {
		case "MemTotal":
			m.total = v
		case "MemAvailable":
			m.available, haveAvail = v, true
		case "MemFree":
			free = v
		case "Buffers":
			buffers = v
		case "Cached":
			cached = v
		case "SwapTotal":
			m.swapTotal = v
		case "SwapFree":
			m.swapFree = v
		}
	}
	if m.total == 0 {
		return m, errors.New("meminfo: no MemTotal")
	}
	if !haveAvail { // kernels before 3.14
		m.available = free + buffers + cached
	}
	return m, nil
}

func parseUptime(r io.Reader) (float64, error) {
	b, err := io.ReadAll(io.LimitReader(r, 128))
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, errors.New("uptime: empty")
	}
	return strconv.ParseFloat(f[0], 64)
}

// netBytes sums receive and transmit bytes over all interfaces but loopback.
func parseNetDev(r io.Reader) (rx, tx uint64, err error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "lo" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(f[0], 10, 64)
		t, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += r
		tx += t
	}
	return rx, tx, sc.Err()
}

// mount is one line of /proc/self/mounts we care about.
type mount struct {
	device, path, fstype string
}

// localFS are the filesystem types checked for space. Network filesystems are
// left out on purpose: statfs on a dead NFS server blocks.
var localFS = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
	"zfs": true, "f2fs": true, "vfat": true, "exfat": true, "jfs": true,
	"reiserfs": true, "bcachefs": true, "ntfs": true, "ntfs3": true,
}

func parseMounts(r io.Reader, ignore []string) []mount {
	skip := map[string]bool{}
	for _, p := range ignore {
		skip[p] = true
	}
	seenDev := map[string]bool{}
	var out []mount
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || !localFS[f[2]] {
			continue
		}
		path := unescapeMount(f[1])
		if skip[path] || seenDev[f[0]] {
			continue // btrfs subvolumes and bind mounts share the device
		}
		seenDev[f[0]] = true
		out = append(out, mount{device: f[0], path: path, fstype: f[2]})
	}
	return out
}

// unescapeMount decodes the octal escapes /proc/mounts uses for spaces etc.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseOSRelease(r io.Reader) string {
	var name, pretty string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			pretty = v
		case "NAME":
			name = v
		}
	}
	if pretty != "" {
		return pretty
	}
	return name
}

package agent

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"argus/internal/proto"
)

// checkFailedUnits asks systemd for the units in the failed state. It
// returns nil where there is no systemd.
func checkFailedUnits(ctx context.Context, ignore []string) *proto.Check {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager").Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) && strings.Contains(string(ee.Stderr), "booted with systemd") {
			return nil
		}
		c := unknown("failed-units", "Failed units", fmt.Errorf("systemctl: %v", err))
		return &c
	}
	units := parseFailedUnits(string(out), ignore)
	c := proto.Check{ID: "failed-units", Name: "Failed units", State: proto.OK, Summary: "none", Value: float64(len(units))}
	if len(units) > 0 {
		c.State = proto.Critical
		shown := units
		if len(shown) > 4 {
			shown = append(shown[:4:4], fmt.Sprintf("and %d more", len(units)-4))
		}
		c.Summary = fmt.Sprintf("%d failed: %s", len(units), strings.Join(shown, ", "))
	}
	return &c
}

// parseFailedUnits reads `systemctl list-units --plain --no-legend`: the
// unit name is the first field of each line.
func parseFailedUnits(out string, ignore []string) []string {
	var units []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(strings.TrimLeft(sc.Text(), "●* "))
		if len(f) == 0 {
			continue
		}
		u := f[0]
		skip := false
		for _, p := range ignore {
			if ok, _ := path.Match(p, u); ok || p == u {
				skip = true
			}
		}
		if !skip {
			units = append(units, u)
		}
	}
	return units
}

// updatesEvery is how often the package lists are simulated: the result
// only changes when apt refreshes its lists (daily, usually).
const updatesEvery = time.Hour

// checkUpdates simulates an upgrade with apt (no lock, nothing installed)
// and counts the pending packages. nil where apt is missing.
func checkUpdates(ctx context.Context) *proto.Check {
	if _, err := os.Stat(rootPath("/usr/bin/apt-get")); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "upgrade")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		c := unknown("updates", "Updates", fmt.Errorf("apt-get -s upgrade: %v", err))
		return &c
	}
	total, security := parseAptSimulation(string(out))
	c := proto.Check{ID: "updates", Name: "Updates", State: proto.OK, Value: float64(security)}
	switch {
	case total == 0:
		c.Summary = "up to date"
	case security > 0:
		c.State = proto.Warning
		c.Summary = fmt.Sprintf("%d pending, %d for security", total, security)
	default:
		c.Summary = fmt.Sprintf("%d pending, none for security", total)
	}
	return &c
}

// parseAptSimulation counts the "Inst" lines of `apt-get -s upgrade`, and
// those coming from a security archive (Debian-Security, jammy-security).
func parseAptSimulation(out string) (total, security int) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, "Inst ") {
			continue
		}
		total++
		if strings.Contains(strings.ToLower(l), "security") {
			security++
		}
	}
	return total, security
}

// checkCertFiles reports the days left on each certificate file matching
// the patterns. With the default patterns an unreadable directory (certbot
// keeps it root-only on some systems) is skipped; with patterns written in
// the config it is reported.
func checkCertFiles(patterns []string, explicit bool, th Threshold) []proto.Check {
	var out []proto.Check
	for _, p := range patterns {
		matches, _ := filepath.Glob(rootPath(p))
		if len(matches) == 0 && explicit {
			dir := filepath.Dir(rootPath(p))
			for strings.ContainsAny(dir, "*?[") {
				dir = filepath.Dir(dir)
			}
			if _, err := os.ReadDir(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
				out = append(out, unknown("certfile:"+p, "Certificate files", fmt.Errorf("cannot read %s: %v", strings.TrimPrefix(dir, Root), errors.Unwrap(err))))
			}
		}
		for _, m := range matches {
			out = append(out, certFileCheck(m, th))
		}
	}
	return out
}

func certFileCheck(file string, th Threshold) proto.Check {
	shown := filepath.ToSlash(strings.TrimPrefix(file, Root))
	name := "Certificate " + path.Base(shown)
	if strings.Contains(shown, "/live/") { // certbot: name it after the domain
		name = "Certificate " + path.Base(path.Dir(shown))
	}
	c := proto.Check{ID: "certfile:" + shown, Name: name, Unit: "days"}
	b, err := os.ReadFile(file)
	if err != nil {
		return unknown(c.ID, name, err)
	}
	var blk *pem.Block
	for rest := b; ; {
		if blk, rest = pem.Decode(rest); blk == nil || blk.Type == "CERTIFICATE" {
			break
		}
	}
	if blk == nil {
		return unknown(c.ID, name, fmt.Errorf("%s: no PEM certificate", shown))
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return unknown(c.ID, name, err)
	}
	left := time.Until(cert.NotAfter)
	days := int(left.Hours() / 24)
	c.Value = float64(days)
	until := cert.NotAfter.UTC().Format("2 Jan 2006")
	switch {
	case left <= 0:
		c.State, c.Summary = proto.Critical, "expired on "+until+" ("+shown+")"
		return c
	case th.Crit > 0 && float64(days) <= th.Crit:
		c.State = proto.Critical
	case th.Warn > 0 && float64(days) <= th.Warn:
		c.State = proto.Warning
	default:
		c.State = proto.OK
	}
	c.Summary = fmt.Sprintf("expires in %d days (%s), %s", days, until, shown)
	return c
}

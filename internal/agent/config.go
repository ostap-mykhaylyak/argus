// Package agent is the Linux side of argus: it samples the machine, evaluates
// the checks and serves the result over HTTPS to authenticated consoles.
package agent

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Default file locations.
const (
	DefaultConfigPath = "/etc/argus/agent.yaml"
	DefaultCertPath   = "/etc/argus/agent.crt"
	DefaultKeyPath    = "/etc/argus/agent.key"
)

// Threshold is a warning/critical pair. A value at or above Warn is WARNING,
// at or above Crit is CRITICAL. A zero pair disables the check's alerting.
type Threshold struct {
	Warn float64 `yaml:"warn"`
	Crit float64 `yaml:"crit"`
}

func (t Threshold) enabled() bool { return t.Warn > 0 || t.Crit > 0 }

// Thresholds groups the built-in checks' limits.
type Thresholds struct {
	CPU    Threshold `yaml:"cpu"`    // percent busy
	Load   Threshold `yaml:"load"`   // 5-minute load divided by CPU count
	Memory Threshold `yaml:"memory"` // percent used (MemAvailable based)
	Swap   Threshold `yaml:"swap"`   // percent used
	Disk   Threshold `yaml:"disk"`   // percent used, per mount
	Inodes Threshold `yaml:"inodes"` // percent used, per mount
	// CertDays is the days left on a certificate file, at or BELOW which
	// it is a warning or critical.
	CertDays Threshold `yaml:"cert_days"`
}

// Command is a Nagios-compatible plugin: exit code 0/1/2/3 is the state, the
// first output line is the summary (perfdata after "|" is dropped).
type Command struct {
	Name    string        `yaml:"name"`
	Command []string      `yaml:"command"`
	Timeout time.Duration `yaml:"timeout"`
}

// Config is /etc/argus/agent.yaml.
type Config struct {
	Listen string `yaml:"listen"`
	// Token is the shared secret consoles send as a bearer token.
	Token string `yaml:"token"`
	// Allow lists the networks allowed to connect; empty allows any.
	Allow []string `yaml:"allow"`
	// Consoles lists the SHA-256 fingerprints of the consoles' client
	// certificates. When set, a client without one of them fails the TLS
	// handshake, from any address.
	Consoles []string      `yaml:"consoles"`
	Cert     string        `yaml:"cert"`
	Key      string        `yaml:"key"`
	Interval time.Duration `yaml:"interval"`

	Thresholds Thresholds `yaml:"thresholds"`
	// IgnoreMounts are mount points left out of the disk checks.
	IgnoreMounts []string  `yaml:"ignore_mounts"`
	Services     []string  `yaml:"services"`
	Commands     []Command `yaml:"commands"`
	// FailedUnits reports systemd units in the failed state (default on);
	// IgnoreFailedUnits lists unit names or patterns (foo-*.service) left
	// out.
	FailedUnits       *bool    `yaml:"failed_units"`
	IgnoreFailedUnits []string `yaml:"ignore_failed_units"`
	// Updates reports pending package updates, security ones first
	// (Debian and Ubuntu; default on).
	Updates *bool `yaml:"updates"`
	// CertFiles are glob patterns of PEM certificates whose expiry is
	// checked. The default covers Let's Encrypt; an empty list turns it off.
	CertFiles []string `yaml:"cert_files"`

	allow    []netip.Prefix
	consoles map[string]bool
}

// Defaults returns the configuration used for keys the file leaves out.
func Defaults() Config {
	return Config{
		Listen:   fmt.Sprintf(":%d", 7979),
		Cert:     DefaultCertPath,
		Key:      DefaultKeyPath,
		Interval: 10 * time.Second,
		Thresholds: Thresholds{
			CPU:      Threshold{Warn: 85, Crit: 95},
			Load:     Threshold{Warn: 1.5, Crit: 3},
			Memory:   Threshold{Warn: 85, Crit: 95},
			Swap:     Threshold{Warn: 50, Crit: 80},
			Disk:     Threshold{Warn: 85, Crit: 95},
			Inodes:   Threshold{Warn: 85, Crit: 95},
			CertDays: Threshold{Warn: 21, Crit: 7},
		},
		CertFiles: defaultCertFiles,
	}
}

// defaultCertFiles is where certbot keeps the live certificates.
var defaultCertFiles = []string{"/etc/letsencrypt/live/*/cert.pem"}

// on reads an optional switch that defaults to true.
func on(b *bool) bool { return b == nil || *b }

// FailedUnitsOn reports whether failed systemd units are checked.
func (c *Config) FailedUnitsOn() bool { return on(c.FailedUnits) }

// UpdatesOn reports whether pending updates are checked.
func (c *Config) UpdatesOn() bool { return on(c.Updates) }

// certFilesDefault reports whether CertFiles is the built-in default, whose
// unreadable directories are skipped quietly.
func (c *Config) certFilesDefault() bool { return slices.Equal(c.CertFiles, defaultCertFiles) }

var unitName = regexp.MustCompile(`^[A-Za-z0-9@._:-]+$`)

// LoadConfig reads and validates the file at path.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

// ParseConfig decodes and validates a configuration document.
func ParseConfig(b []byte) (*Config, error) {
	c := Defaults()
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	if len(c.Token) < 32 {
		return errors.New("config: token must be at least 32 characters (run argus-agent --init)")
	}
	if c.Listen == "" {
		return errors.New("config: listen is empty")
	}
	if c.Interval < time.Second {
		return errors.New("config: interval must be at least 1s")
	}
	c.allow = c.allow[:0]
	for _, a := range c.Allow {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			addr, aerr := netip.ParseAddr(a)
			if aerr != nil {
				return fmt.Errorf("config: allow %q: not an address or CIDR", a)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.allow = append(c.allow, p.Masked())
	}
	c.consoles = map[string]bool{}
	for _, f := range c.Consoles {
		fp, err := NormalizeFingerprint(f)
		if err != nil {
			return fmt.Errorf("config: consoles %q: %w", f, err)
		}
		c.consoles[fp] = true
	}
	for _, s := range c.Services {
		if !unitName.MatchString(s) {
			return fmt.Errorf("config: service %q: invalid unit name", s)
		}
	}
	for _, p := range c.IgnoreFailedUnits {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("config: ignore_failed_units %q: %w", p, err)
		}
	}
	for _, p := range c.CertFiles {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("config: cert_files %q: use an absolute path", p)
		}
		if _, err := filepath.Match(p, ""); err != nil {
			return fmt.Errorf("config: cert_files %q: %w", p, err)
		}
	}
	seen := map[string]bool{}
	for i := range c.Commands {
		cmd := &c.Commands[i]
		if cmd.Name == "" || len(cmd.Command) == 0 {
			return fmt.Errorf("config: commands[%d] needs name and command", i)
		}
		if seen[cmd.Name] {
			return fmt.Errorf("config: command %q defined twice", cmd.Name)
		}
		seen[cmd.Name] = true
		if cmd.Timeout <= 0 {
			cmd.Timeout = 10 * time.Second
		}
	}
	return nil
}

// NormalizeFingerprint accepts a SHA-256 fingerprint in hex, with or without
// colons or spaces, and returns it as 64 lower-case hex characters.
func NormalizeFingerprint(f string) (string, error) {
	f = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(f)))
	if len(f) != 64 {
		return "", errors.New("must be 64 hex characters (SHA-256)")
	}
	if _, err := hex.DecodeString(f); err != nil {
		return "", errors.New("not hex")
	}
	return f, nil
}

// ConsolesRequired reports whether clients must present a console certificate.
func (c *Config) ConsolesRequired() bool { return len(c.consoles) > 0 }

// ConsoleAllowed reports whether a client certificate fingerprint is listed.
func (c *Config) ConsoleAllowed(fp string) bool { return c.consoles[fp] }

// Allowed reports whether a client address may connect.
func (c *Config) Allowed(a netip.Addr) bool {
	if len(c.allow) == 0 {
		return true
	}
	a = a.Unmap()
	for _, p := range c.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// CheckPrivate refuses a secret file that other users could read, or that
// anyone but its owner and group could change. The config holds the token and
// the commands the agent runs; the key is the agent's identity.
func CheckPrivate(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o027 != 0 {
		return fmt.Errorf("%s has mode %#o: it must not be readable by others nor writable by the group (chmod 640)", path, perm)
	}
	return nil
}

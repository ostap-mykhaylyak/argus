// Package monitor is the console's engine: the host list on disk, the pollers
// and Nagios-style soft/hard state tracking. It has no UI and runs anywhere.
package monitor

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"argus/internal/proto"
)

// Host is one monitored server.
type Host struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"` // host:port
	// Token is kept sealed on disk (DPAPI on Windows); see SealedToken.
	Token       string `json:"-"`
	SealedToken string `json:"token"`
	// Fingerprint pins the agent's certificate (SHA-256 hex). Empty means
	// trust on first use: the first certificate seen is pinned.
	Fingerprint string `json:"fingerprint,omitempty"`
	Paused      bool   `json:"paused,omitempty"`
}

// Rect is a saved window position, in physical pixels.
type Rect struct{ X, Y, W, H int32 }

// Settings is the console's whole configuration file.
type Settings struct {
	// IntervalSeconds between polls while everything is stable.
	IntervalSeconds int `json:"interval_seconds"`
	// RetrySeconds between polls while a state change is being confirmed.
	RetrySeconds int `json:"retry_seconds"`
	// Attempts is how many consecutive polls must agree before a change is
	// "hard" and notified (Nagios max_check_attempts).
	Attempts int  `json:"attempts"`
	Muted    bool `json:"muted,omitempty"`
	// ShowAll lists every check instead of the problems only.
	ShowAll bool   `json:"show_all,omitempty"`
	Window  *Rect  `json:"window,omitempty"`
	Hosts   []Host `json:"hosts"`
}

// DefaultSettings is used when no file exists.
func DefaultSettings() Settings {
	return Settings{IntervalSeconds: 30, RetrySeconds: 10, Attempts: 2}
}

func (s *Settings) normalize() {
	d := DefaultSettings()
	if s.IntervalSeconds < 5 {
		s.IntervalSeconds = d.IntervalSeconds
	}
	if s.RetrySeconds < 2 {
		s.RetrySeconds = d.RetrySeconds
	}
	if s.Attempts < 1 || s.Attempts > 10 {
		s.Attempts = d.Attempts
	}
}

// Dir is where the console keeps its files: ARGUS_HOME, else %APPDATA%\argus.
func Dir() (string, error) {
	if d := os.Getenv("ARGUS_HOME"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "argus"), nil
}

func settingsPath() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "config.json"), nil
}

// LoadSettings reads the file, unsealing tokens. A missing file gives defaults.
func LoadSettings() (Settings, error) {
	s := DefaultSettings()
	p, err := settingsPath()
	if err != nil {
		return s, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return DefaultSettings(), fmt.Errorf("%s: %w", p, err)
	}
	s.normalize()
	for i := range s.Hosts {
		h := &s.Hosts[i]
		if h.ID == "" {
			h.ID = NewID()
		}
		tok, err := unseal(h.SealedToken)
		if err != nil {
			return s, fmt.Errorf("host %s: token: %w", h.Name, err)
		}
		h.Token = tok
	}
	return s, nil
}

// SaveSettings writes the file atomically, sealing tokens.
func SaveSettings(s Settings) error {
	p, err := settingsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	out := s
	out.Hosts = make([]Host, len(s.Hosts))
	for i, h := range s.Hosts {
		sealed, err := seal(h.Token)
		if err != nil {
			return err
		}
		h.SealedToken = sealed
		out.Hosts[i] = h
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// NewID returns a short random identifier.
func NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NormalizeAddress adds the default port and checks the shape.
func NormalizeAddress(a string) (string, error) {
	a = strings.TrimSpace(a)
	if a == "" {
		return "", errors.New("address is empty")
	}
	if _, _, err := net.SplitHostPort(a); err != nil {
		// Bare host or bare IPv6 address.
		a = net.JoinHostPort(strings.Trim(a, "[]"), strconv.Itoa(proto.DefaultPort))
	}
	h, port, err := net.SplitHostPort(a)
	if err != nil || h == "" {
		return "", fmt.Errorf("address %q is not host or host:port", a)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("port %q is not valid", port)
	}
	return a, nil
}

// NormalizeFingerprint accepts hex with or without colons or spaces.
func NormalizeFingerprint(f string) (string, error) {
	f = strings.ToLower(strings.NewReplacer(":", "", " ", "", "sha256", "").Replace(strings.TrimSpace(f)))
	if f == "" {
		return "", nil
	}
	if len(f) != 64 {
		return "", errors.New("fingerprint must be 64 hex characters (SHA-256)")
	}
	if _, err := hex.DecodeString(f); err != nil {
		return "", errors.New("fingerprint is not hex")
	}
	return f, nil
}

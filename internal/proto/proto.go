// Package proto holds the wire format shared by argus-agent and the argus console.
//
// The agent serves one JSON document over HTTPS at ReportPath. Check states use
// the Nagios plugin exit codes, so a Nagios plugin's exit status maps onto them
// directly.
package proto

import (
	"encoding/json"
	"fmt"
	"time"
)

// ReportPath is the only endpoint the agent serves.
const ReportPath = "/v1/report"

// DefaultPort is the agent's default TCP port.
const DefaultPort = 7979

// State is a check result, numbered like Nagios plugin exit codes.
type State int

const (
	OK       State = 0
	Warning  State = 1
	Critical State = 2
	Unknown  State = 3
)

func (s State) String() string {
	switch s {
	case OK:
		return "OK"
	case Warning:
		return "WARNING"
	case Critical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// Severity orders states for "worst of": OK < UNKNOWN < WARNING < CRITICAL.
func (s State) Severity() int {
	switch s {
	case OK:
		return 0
	case Unknown:
		return 1
	case Warning:
		return 2
	case Critical:
		return 3
	default:
		return 1
	}
}

// Worse reports whether s is more severe than o.
func (s State) Worse(o State) bool { return s.Severity() > o.Severity() }

// MarshalJSON writes the state as its name, so the report reads well with curl.
func (s State) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON accepts the name or the number.
func (s *State) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err == nil {
		switch name {
		case "OK":
			*s = OK
		case "WARNING":
			*s = Warning
		case "CRITICAL":
			*s = Critical
		case "UNKNOWN":
			*s = Unknown
		default:
			return fmt.Errorf("unknown state %q", name)
		}
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if n < 0 || n > 3 {
		n = int(Unknown)
	}
	*s = State(n)
	return nil
}

// Check is one evaluated check.
type Check struct {
	// ID is stable across reports ("cpu", "disk:/var", "service:nginx").
	ID string `json:"id"`
	// Name is the label shown to people.
	Name    string `json:"name"`
	State   State  `json:"state"`
	Summary string `json:"summary"`
	// Value is the measured value in Unit; Percent is set for gauges
	// (CPU, memory, disk) so the console can draw a bar.
	Value   float64  `json:"value,omitempty"`
	Unit    string   `json:"unit,omitempty"`
	Percent *float64 `json:"percent,omitempty"`
}

// Report is what the agent returns.
type Report struct {
	Agent    string    `json:"agent"`
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`
	Kernel   string    `json:"kernel"`
	Uptime   float64   `json:"uptime_seconds"`
	Time     time.Time `json:"time"`
	Checks   []Check   `json:"checks"`
}

// Worst returns the most severe state among the checks.
func (r *Report) Worst() State {
	w := OK
	for _, c := range r.Checks {
		if c.State.Worse(w) {
			w = c.State
		}
	}
	return w
}

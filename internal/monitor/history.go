package monitor

import (
	"slices"
	"time"

	"argus/internal/proto"
)

// Incident is one confirmed problem of one check (or of the host itself),
// from the moment it began until it recovered. The history lives in memory
// only: it starts empty with the console and is gone when it exits.
type Incident struct {
	ID     uint64
	HostID string
	Host   string
	Key    string // HostKey for "host down", else the check ID
	Name   string
	// Start is when the failing state was first observed (before it was
	// confirmed); End is when the recovery was first observed. End is zero
	// while the incident is open.
	Start, End time.Time
	State      proto.State // current (or last) confirmed state
	Worst      proto.State
	Summary    string // the latest problem summary
	// Reason says why a closed incident ended: "recovered", or the reason
	// it stopped being watched.
	Reason string
}

// Open reports whether the problem is still going on.
func (i Incident) Open() bool { return i.End.IsZero() }

// Down reports whether the incident is the host being unreachable.
func (i Incident) Down() bool { return i.Key == HostKey }

// maxIncidents bounds the memory: past it the oldest closed incidents go.
const maxIncidents = 1000

type history struct {
	next  uint64
	items []*Incident // oldest first
}

func (h *history) open(hostID string) map[string]*Incident {
	out := map[string]*Incident{}
	for _, in := range h.items {
		if in.HostID == hostID && in.Open() {
			out[in.Key] = in
		}
	}
	return out
}

// reconcile brings the open incidents of one host in line with the
// tracker's confirmed states: a key confirmed in a problem state has exactly
// one open incident, every other key has none. Working from the states
// rather than from the events also covers a poller restarted after an edit,
// whose new tracker announces old problems again.
func (h *history) reconcile(host Host, t *tracker, now time.Time) {
	open := h.open(host.ID)
	for key, in := range open {
		k := t.keys[key]
		if k != nil && k.hard != proto.OK {
			in.Host, in.Name = host.Name, k.name
			in.State = k.hard
			if k.soft != proto.OK { // a recovery being confirmed keeps the problem's text
				in.Summary = k.summary
			}
			if k.hard.Worse(in.Worst) {
				in.Worst = k.hard
			}
			continue
		}
		in.End, in.Reason = now, "check removed"
		if k != nil {
			in.Reason = "recovered"
			if k.since.After(in.Start) && k.since.Before(now) {
				in.End = k.since
			}
		}
	}
	for key, k := range t.keys {
		if k.hard == proto.OK || open[key] != nil {
			continue
		}
		start := k.since
		if start.IsZero() || start.After(now) {
			start = now
		}
		h.next++
		h.items = append(h.items, &Incident{
			ID: h.next, HostID: host.ID, Host: host.Name, Key: key, Name: k.name,
			Start: start, State: k.hard, Worst: k.hard, Summary: k.summary,
		})
	}
	h.trim()
}

// stop closes the open incidents of a host that is no longer watched.
func (h *history) stop(hostID, reason string, now time.Time) {
	for _, in := range h.open(hostID) {
		in.End, in.Reason = now, reason
	}
}

func (h *history) trim() {
	for len(h.items) > maxIncidents {
		i := slices.IndexFunc(h.items, func(in *Incident) bool { return !in.Open() })
		if i < 0 {
			i = 0
		}
		h.items = slices.Delete(h.items, i, i+1)
	}
}

// clear drops the closed incidents; open ones are still going on.
func (h *history) clear() {
	h.items = slices.DeleteFunc(h.items, func(in *Incident) bool { return !in.Open() })
}

// snapshot copies the incidents, newest first.
func (h *history) snapshot() []Incident {
	out := make([]Incident, 0, len(h.items))
	for i := len(h.items) - 1; i >= 0; i-- {
		out = append(out, *h.items[i])
	}
	slices.SortStableFunc(out, func(a, b Incident) int { return b.Start.Compare(a.Start) })
	return out
}

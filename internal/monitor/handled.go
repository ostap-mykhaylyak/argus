package monitor

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"argus/internal/proto"
)

// Acknowledge marks a problem as known: key is HostKey or a check ID, or ""
// for every current problem of the host. The acknowledgement ends by itself
// when the problem recovers or gets worse.
func (m *Monitor) Acknowledge(hostID, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[hostID]
	if r == nil {
		return
	}
	acks := m.acks[hostID]
	if acks == nil {
		acks = map[string]proto.State{}
		m.acks[hostID] = acks
	}
	for k, st := range observedProblems(r.status) {
		if key == "" || key == k {
			acks[k] = st
		}
	}
	m.decorateLocked(r, &r.status)
	m.changed()
}

// Unacknowledge removes the acknowledgement of key ("" for all of the host).
func (m *Monitor) Unacknowledge(hostID, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key == "" {
		delete(m.acks, hostID)
	} else {
		delete(m.acks[hostID], key)
	}
	if r := m.runs[hostID]; r != nil {
		m.decorateLocked(r, &r.status)
	}
	m.changed()
}

// SetDowntime starts a maintenance window until the given time, or ends it
// with a zero time. Problems still open when it ends are notified then.
func (m *Monitor) SetDowntime(hostID string, until time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if until.IsZero() || !until.After(time.Now()) {
		delete(m.downtime, hostID)
	} else {
		m.downtime[hostID] = until
	}
	if r := m.runs[hostID]; r != nil {
		m.decorateLocked(r, &r.status)
		select { // poll now, so an early end announces what is still wrong
		case r.wake <- struct{}{}:
		default:
		}
	}
	m.changed()
}

// observedProblems maps every key that is not OK in the last status.
func observedProblems(st Status) map[string]proto.State {
	out := map[string]proto.State{}
	if !st.Polled {
		return out
	}
	if !st.Reachable {
		out[HostKey] = proto.Critical
		return out
	}
	if st.Report != nil {
		for _, c := range st.Report.Checks {
			if c.State != proto.OK {
				out[c.ID] = c.State
			}
		}
	}
	return out
}

// dropStaleAcksLocked ends acknowledgements whose problem is over (seen OK
// and confirmed OK) or confirmed in another state, which notifies again.
func (m *Monitor) dropStaleAcksLocked(hostID string, t *tracker) {
	acks := m.acks[hostID]
	for key, st := range acks {
		k := t.keys[key]
		switch {
		case k == nil,
			k.hard == proto.OK && k.soft == proto.OK,
			k.hard != proto.OK && k.hard != st:
			delete(acks, key)
		}
	}
	if len(acks) == 0 {
		delete(m.acks, hostID)
	}
}

// maintenanceLocked drops the events of a host in maintenance. When the
// window ends, the problems still confirmed are announced once.
func (m *Monitor) maintenanceLocked(hostID string, r *hostRun, events []Event, now time.Time) []Event {
	until, ok := m.downtime[hostID]
	if ok && !now.Before(until) {
		delete(m.downtime, hostID)
		ok = false
	}
	if ok {
		r.maint = true
		return nil
	}
	if !r.maint {
		return events
	}
	r.maint = false
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Key] = true
	}
	acks := m.acks[hostID]
	keys := slices.Sorted(maps.Keys(r.tracker.keys))
	for _, key := range keys {
		k := r.tracker.keys[key]
		if k.hard == proto.OK || seen[key] {
			continue
		}
		if _, acked := acks[key]; acked {
			continue
		}
		events = append(events, Event{Key: key, Name: k.name, To: k.hard, Summary: k.summary, Initial: true})
	}
	return events
}

// decorateLocked fills the fields that depend on acknowledgements and
// maintenance.
func (m *Monitor) decorateLocked(r *hostRun, st *Status) {
	id := st.Host.ID
	st.Acked = nil
	acks := m.acks[id]
	for key := range acks {
		if st.Acked == nil {
			st.Acked = map[string]bool{}
		}
		st.Acked[key] = true
	}
	st.Downtime = time.Time{}
	if until, ok := m.downtime[id]; ok && until.After(time.Now()) {
		st.Downtime = until
	}
	st.Unhandled = proto.OK
	if st.Downtime.IsZero() {
		for key, s := range observedProblems(*st) {
			if !st.Acked[key] && s.Worse(st.Unhandled) {
				st.Unhandled = s
			}
		}
	}
	st.Samples = make(map[string][]float64, len(r.samples))
	for k, v := range r.samples {
		st.Samples[k] = slices.Clone(v)
	}
}

// addSamples records the measured values of a report.
func (r *hostRun) addSamples(rep *proto.Report) {
	if rep == nil {
		return
	}
	seen := map[string]bool{}
	for _, c := range rep.Checks {
		if c.Unit != "ms" && c.Percent == nil {
			continue
		}
		seen[c.ID] = true
		v := append(r.samples[c.ID], c.Value)
		if len(v) > maxSamples {
			v = slices.Delete(v, 0, len(v)-maxSamples)
		}
		r.samples[c.ID] = v
	}
	for k := range r.samples {
		if !seen[k] {
			delete(r.samples, k)
		}
	}
}

// versionCheck compares an agent's version with the console's.
func versionCheck(agent string) proto.Check {
	c := proto.Check{ID: "agent-version", Name: "Agent version", State: proto.OK, Summary: "argus-agent " + agent}
	if agent == "" {
		c.Summary = "argus-agent (version not reported)"
	}
	a, aok := semver(agent)
	v, vok := semver(Version)
	if aok && vok && slices.Compare(a, v) < 0 {
		c.State = proto.Warning
		c.Summary = fmt.Sprintf("argus-agent %s is older than this console (%s): update it on the server", agent, Version)
	}
	return c
}

func semver(s string) ([]int, bool) {
	s = strings.TrimPrefix(s, "v")
	s, _, _ = strings.Cut(s, "-")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, false
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

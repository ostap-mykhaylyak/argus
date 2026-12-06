package monitor

import (
	"time"

	"argus/internal/proto"
)

// tracker turns observed ("soft") states into confirmed ("hard") ones, like
// Nagios: a change is hard after `attempts` consecutive polls agree.
type tracker struct {
	attempts int
	keys     map[string]*keyState
}

type keyState struct {
	hard    proto.State
	soft    proto.State
	count   int
	name    string
	summary string
	since   time.Time // when the observed state last changed
}

// CheckMeta is the tracker's view of one check, for the UI.
type CheckMeta struct {
	// Since is when the current observed state began (or when argus first
	// saw it).
	Since time.Time
	// Attempt counts the polls confirming a change; it equals Attempts when
	// the state is confirmed.
	Attempt, Attempts int
	Pending           bool
}

func newTracker(attempts int) *tracker {
	return &tracker{attempts: max(attempts, 1), keys: map[string]*keyState{}}
}

type observation struct {
	key, name, summary string
	state              proto.State
}

func observations(st Status) []observation {
	if !st.Reachable {
		// While the host is down its checks are not evaluated: their last
		// confirmed states stay as they were.
		return []observation{{key: HostKey, name: "Host", summary: st.Err, state: proto.Critical}}
	}
	obs := []observation{{key: HostKey, name: "Host", summary: "reachable", state: proto.OK}}
	for _, c := range st.Report.Checks {
		obs = append(obs, observation{key: c.ID, name: c.Name, summary: c.Summary, state: c.State})
	}
	return obs
}

// observe records one poll and returns the hard changes it caused.
func (t *tracker) observe(st Status) []Event {
	obs := observations(st)
	now := st.LastCheck
	if now.IsZero() {
		now = time.Now()
	}
	var events []Event
	seen := map[string]bool{}
	for _, o := range obs {
		seen[o.key] = true
		k := t.keys[o.key]
		if k == nil && o.key == HostKey && o.state != proto.OK {
			// An unreachable host on first contact is confirmed like any
			// change: the agent may just be starting or the network blinked.
			t.keys[o.key] = &keyState{hard: proto.OK, soft: o.state, count: 1, name: o.name, summary: o.summary, since: now}
			if t.attempts <= 1 {
				t.keys[o.key].hard, t.keys[o.key].count = o.state, 0
				events = append(events, Event{Key: o.key, Name: o.name, To: o.state, Summary: o.summary, Initial: true})
			}
			continue
		}
		if k == nil {
			// First sight of a check: the state is hard at once, and problems
			// are announced.
			t.keys[o.key] = &keyState{hard: o.state, soft: o.state, name: o.name, summary: o.summary, since: now}
			if o.state != proto.OK {
				events = append(events, Event{Key: o.key, Name: o.name, To: o.state, Summary: o.summary, Initial: true})
			}
			continue
		}
		k.name, k.summary = o.name, o.summary
		if o.state != k.soft {
			k.since = now
		}
		if o.state == k.hard {
			k.soft, k.count = o.state, 0
			continue
		}
		if o.state == k.soft && k.count > 0 {
			k.count++
		} else {
			k.soft, k.count = o.state, 1
		}
		if k.count >= t.attempts {
			events = append(events, Event{Key: o.key, Name: o.name, From: k.hard, To: o.state, Summary: o.summary})
			k.hard, k.count = o.state, 0
		}
	}
	if st.Reachable {
		// A check that disappeared from the report (removed from the agent
		// config, unmounted disk) is forgotten without a notification.
		for key := range t.keys {
			if !seen[key] {
				delete(t.keys, key)
			}
		}
	}
	return events
}

// pending reports whether some change is waiting for confirmation.
func (t *tracker) pending() bool {
	for _, k := range t.keys {
		if k.count > 0 {
			return true
		}
	}
	return false
}

// meta returns a copy of every key's state for the UI.
func (t *tracker) meta() map[string]CheckMeta {
	m := make(map[string]CheckMeta, len(t.keys))
	for key, k := range t.keys {
		cm := CheckMeta{Since: k.since, Attempt: t.attempts, Attempts: t.attempts}
		if k.count > 0 {
			cm.Attempt, cm.Pending = k.count, true
		}
		m[key] = cm
	}
	return m
}

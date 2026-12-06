package monitor

import (
	"testing"
	"time"

	"argus/internal/proto"
)

func TestAcknowledgeAndMaintenance(t *testing.T) {
	m := New(DefaultSettings(), Callbacks{})
	r := &hostRun{tracker: newTracker(1), samples: map[string][]float64{}}
	m.runs["h"] = r
	poll := func(s proto.State) []Event {
		st := Status{Host: Host{ID: "h"}, Polled: true, Reachable: true, LastCheck: time.Now(),
			Report: &proto.Report{Checks: []proto.Check{{ID: "disk", Name: "Disk", State: s, Value: 91, Percent: new(91.0)}}}}
		m.mu.Lock()
		defer m.mu.Unlock()
		ev := r.tracker.observe(st)
		m.dropStaleAcksLocked("h", r.tracker)
		ev = m.maintenanceLocked("h", r, ev, st.LastCheck)
		r.addSamples(st.Report)
		m.decorateLocked(r, &st)
		r.status = st
		return ev
	}
	poll(proto.OK)
	if ev := poll(proto.Warning); len(ev) != 1 {
		t.Fatalf("warning not notified: %+v", ev)
	}
	m.Acknowledge("h", "")
	if !r.status.Acked["disk"] || r.status.Unhandled != proto.OK {
		t.Fatalf("ack: %+v %v", r.status.Acked, r.status.Unhandled)
	}
	poll(proto.Warning)
	if !r.status.Acked["disk"] {
		t.Fatal("ack lost while the problem is unchanged")
	}
	if ev := poll(proto.Critical); len(ev) != 1 || r.status.Acked["disk"] || r.status.Unhandled != proto.Critical {
		t.Fatalf("worse state must end the ack and notify: %+v %+v", ev, r.status.Acked)
	}
	if got := r.status.Samples["disk"]; len(got) != 4 || got[3] != 91 {
		t.Fatalf("samples: %v", got)
	}

	// Maintenance: nothing is notified, the end announces what is still wrong.
	m.SetDowntime("h", time.Now().Add(time.Hour))
	poll(proto.OK)
	if ev := poll(proto.Warning); len(ev) != 0 || r.status.Downtime.IsZero() || r.status.Unhandled != proto.OK {
		t.Fatalf("maintenance: %+v %+v", ev, r.status)
	}
	m.SetDowntime("h", time.Time{})
	ev := poll(proto.Warning)
	if len(ev) != 1 || ev[0].To != proto.Warning || !ev[0].Initial {
		t.Fatalf("end of maintenance: %+v", ev)
	}
	if ev := poll(proto.Warning); len(ev) != 0 {
		t.Fatalf("announced twice: %+v", ev)
	}
}

func TestVersionCheck(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "v1.3.0"
	for agent, want := range map[string]proto.State{"v1.2.9": proto.Warning, "v1.3.0": proto.OK, "v1.10.0": proto.OK, "dev": proto.OK, "": proto.OK} {
		if c := versionCheck(agent); c.State != want {
			t.Errorf("%q: %v %s", agent, c.State, c.Summary)
		}
	}
}

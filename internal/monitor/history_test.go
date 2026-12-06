package monitor

import (
	"testing"
	"time"

	"argus/internal/proto"
)

func TestHistory(t *testing.T) {
	var h history
	tr := newTracker(2)
	host := Host{ID: "1", Name: "web-01"}
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	poll := func(min int, s proto.State, summary string) {
		at := t0.Add(time.Duration(min) * time.Minute)
		tr.observe(Status{Reachable: true, LastCheck: at, Report: &proto.Report{Checks: []proto.Check{{ID: "disk:/", Name: "Disk /", State: s, Summary: summary}}}})
		h.reconcile(host, tr, at)
	}
	poll(0, proto.OK, "40%")
	poll(1, proto.Warning, "86%") // soft: no incident yet
	if len(h.snapshot()) != 0 {
		t.Fatal("unconfirmed change recorded")
	}
	poll(2, proto.Warning, "87%")
	poll(3, proto.Critical, "95%")
	poll(4, proto.Critical, "96%")
	in := h.snapshot()
	if len(in) != 1 || !in[0].Open() || !in[0].Start.Equal(t0.Add(time.Minute)) || in[0].State != proto.Critical || in[0].Worst != proto.Critical || in[0].Summary != "96%" {
		t.Fatalf("open incident: %+v", in)
	}
	poll(5, proto.OK, "50%")
	poll(6, proto.OK, "50%")
	in = h.snapshot()
	if len(in) != 1 || in[0].Open() || !in[0].End.Equal(t0.Add(5*time.Minute)) || in[0].Reason != "recovered" || in[0].Summary != "96%" {
		t.Fatalf("closed incident: %+v", in)
	}

	// A restarted poller announces the same problem again: still one incident.
	poll(7, proto.Warning, "88%")
	poll(8, proto.Warning, "88%")
	tr = newTracker(2)
	poll(9, proto.Warning, "88%")
	if in = h.snapshot(); len(in) != 2 || !in[0].Open() {
		t.Fatalf("after restart: %+v", in)
	}
	// Host down: its own incident, the check's stays open.
	down := t0.Add(10 * time.Minute)
	for i := range 2 {
		at := down.Add(time.Duration(i) * time.Minute)
		tr.observe(Status{Err: "refused", LastCheck: at})
		h.reconcile(host, tr, at)
	}
	in = h.snapshot()
	if len(in) != 3 || !in[0].Down() || !in[0].Open() || !in[1].Open() {
		t.Fatalf("host down: %+v", in)
	}
	h.stop(host.ID, "host removed", down.Add(5*time.Minute))
	h.clear()
	if in = h.snapshot(); len(in) != 0 {
		t.Fatalf("clear: %+v", in)
	}
}

func TestHistoryBounded(t *testing.T) {
	var h history
	for i := range maxIncidents + 50 {
		h.items = append(h.items, &Incident{ID: uint64(i), End: time.Now()})
	}
	h.items[0].End = time.Time{} // the oldest is still open: it stays
	h.trim()
	if len(h.items) != maxIncidents || h.items[0].ID != 0 || h.items[1].ID != 51 {
		t.Fatalf("trim kept %d, first %d %d", len(h.items), h.items[0].ID, h.items[1].ID)
	}
}

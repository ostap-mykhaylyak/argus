package monitor

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"argus/internal/agent"
	"argus/internal/proto"
)

func TestTrackerSoftHard(t *testing.T) {
	tr := newTracker(2)
	st := func(s proto.State) Status {
		return Status{Reachable: true, Report: &proto.Report{Checks: []proto.Check{{ID: "disk:/", Name: "Disk /", State: s}}}}
	}
	if ev := tr.observe(st(proto.OK)); len(ev) != 0 {
		t.Fatalf("baseline OK notified: %+v", ev)
	}
	if ev := tr.observe(st(proto.Critical)); len(ev) != 0 || !tr.pending() {
		t.Fatalf("first CRITICAL must be soft: %+v", ev)
	}
	ev := tr.observe(st(proto.Critical))
	if len(ev) != 1 || ev[0].To != proto.Critical || ev[0].From != proto.OK {
		t.Fatalf("second CRITICAL must be hard: %+v", ev)
	}
	// A flap back and forth never becomes hard.
	tr.observe(st(proto.OK))
	if ev := tr.observe(st(proto.Critical)); len(ev) != 0 {
		t.Fatalf("flap notified: %+v", ev)
	}
	// Unreachable: host key changes, the check keeps its state.
	down := Status{Err: "refused"}
	tr.observe(down)
	ev = tr.observe(down)
	if len(ev) != 1 || ev[0].Key != HostKey {
		t.Fatalf("host down not hard: %+v", ev)
	}
	if tr.keys["disk:/"] == nil {
		t.Fatal("check forgotten while host down")
	}
}

func TestInitialProblemNotified(t *testing.T) {
	tr := newTracker(3)
	ev := tr.observe(Status{Reachable: true, Report: &proto.Report{Checks: []proto.Check{{ID: "x", State: proto.Warning}}}})
	if len(ev) != 1 || !ev[0].Initial {
		t.Fatalf("got %+v", ev)
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{"web01": "web01:7979", "10.0.0.1:9000": "10.0.0.1:9000", "::1": "[::1]:7979", "[::1]:80": "[::1]:80"}
	for in, want := range cases {
		if got, err := NormalizeAddress(in); err != nil || got != want {
			t.Errorf("%q → %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeAddress("host:99999"); err == nil {
		t.Error("bad port accepted")
	}
	fp := strings.Repeat("AB:", 31) + "AB"
	if got, err := NormalizeFingerprint(fp); err != nil || got != strings.Repeat("ab", 32) {
		t.Errorf("fingerprint %q %v", got, err)
	}
}

// End to end: a real agent server over TLS, pinning and token handling.
func TestPollAgent(t *testing.T) {
	dir := t.TempDir()
	if err := agent.GenerateCert(dir+"/a.crt", dir+"/a.key"); err != nil {
		t.Fatal(err)
	}
	token := agent.NewToken()
	cfg, err := agent.ParseConfig([]byte("token: " + token + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	col := agent.NewCollector(cfg, log)
	col.Collect(context.Background())
	srv := httptest.NewUnstartedServer(agent.NewServer(cfg, col, log))
	cert, _ := tls.LoadX509KeyPair(dir+"/a.crt", dir+"/a.key")
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	wantFP, _ := agent.CertFingerprint(dir + "/a.crt")

	var mu sync.Mutex
	var pinned string
	m := New(DefaultSettings(), Callbacks{Pinned: func(_, fp string) { mu.Lock(); pinned = fp; mu.Unlock() }})
	defer m.Stop()

	h := Host{ID: "1", Name: "t", Address: addr, Token: token}
	c := newClient(h, nil, func(fp string) { mu.Lock(); pinned = fp; mu.Unlock() })
	st := m.poll(context.Background(), c, h)
	if !st.Reachable || st.Report == nil || len(st.Report.Checks) == 0 {
		t.Fatalf("poll failed: %+v", st)
	}
	mu.Lock()
	if pinned != wantFP {
		t.Fatalf("pinned %q, want %q", pinned, wantFP)
	}
	mu.Unlock()

	bad := h
	bad.Token = "wrong"
	if st := m.poll(context.Background(), newClient(bad, nil, func(string) {}), bad); st.Reachable || !strings.Contains(st.Err, "token") {
		t.Fatalf("bad token: %+v", st)
	}
	other := h
	other.Fingerprint = strings.Repeat("0", 64)
	if st := m.poll(context.Background(), newClient(other, nil, func(string) {}), other); st.Reachable || !strings.Contains(st.Err, "pinned") {
		t.Fatalf("wrong pin: %+v", st)
	}

	// The full loop delivers a status through SetHosts.
	changed := make(chan struct{}, 10)
	m2 := New(DefaultSettings(), Callbacks{Changed: func() { changed <- struct{}{} }, Pinned: func(string, string) {}})
	defer m2.Stop()
	m2.SetHosts([]Host{h})
	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-changed:
			if s := m2.Snapshot(); len(s) == 1 && s[0].Polled {
				if !s[0].Reachable {
					t.Fatalf("loop: %+v", s[0])
				}
				return
			}
		case <-deadline:
			t.Fatal("no status from the loop")
		}
	}
}

func TestHostDownOnFirstContactIsConfirmed(t *testing.T) {
	tr := newTracker(2)
	down := Status{Err: "agent is starting"}
	if ev := tr.observe(down); len(ev) != 0 || !tr.pending() {
		t.Fatalf("first failure notified: %+v", ev)
	}
	up := Status{Reachable: true, Report: &proto.Report{}}
	if ev := tr.observe(up); len(ev) != 0 {
		t.Fatalf("recovery from unconfirmed failure notified: %+v", ev)
	}
	tr2 := newTracker(2)
	tr2.observe(down)
	ev := tr2.observe(down)
	if len(ev) != 1 || ev[0].Key != HostKey || ev[0].To != proto.Critical {
		t.Fatalf("confirmed failure not notified: %+v", ev)
	}
}

func TestMetaDuration(t *testing.T) {
	tr := newTracker(2)
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	st := func(at time.Time, s proto.State) Status {
		return Status{Reachable: true, LastCheck: at, Report: &proto.Report{Checks: []proto.Check{{ID: "c", State: s}}}}
	}
	tr.observe(st(t0, proto.OK))
	tr.observe(st(t0.Add(time.Minute), proto.OK))
	if m := tr.meta()["c"]; !m.Since.Equal(t0) || m.Attempt != 2 || m.Pending {
		t.Fatalf("stable: %+v", m)
	}
	tr.observe(st(t0.Add(2*time.Minute), proto.Warning))
	if m := tr.meta()["c"]; !m.Since.Equal(t0.Add(2*time.Minute)) || m.Attempt != 1 || !m.Pending {
		t.Fatalf("pending: %+v", m)
	}
	tr.observe(st(t0.Add(3*time.Minute), proto.Warning))
	if m := tr.meta()["c"]; !m.Since.Equal(t0.Add(2*time.Minute)) || m.Attempt != 2 || m.Pending {
		t.Fatalf("confirmed: %+v", m)
	}
}

// With consoles listed, only a console presenting a listed certificate gets
// through the TLS handshake; the others get a clear error.
func TestConsoleCertificates(t *testing.T) {
	t.Setenv("ARGUS_HOME", t.TempDir())
	id, err := LoadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadIdentity()
	if err != nil || again.Key != id.Key {
		t.Fatalf("identity not stable: %v %q %q", err, again.Key, id.Key)
	}

	dir := t.TempDir()
	if err := agent.GenerateCert(dir+"/a.crt", dir+"/a.key"); err != nil {
		t.Fatal(err)
	}
	token := agent.NewToken()
	cfg, err := agent.ParseConfig([]byte("token: " + token + "\nconsoles: [\"" + id.Key + "\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	col := agent.NewCollector(cfg, log)
	col.Collect(context.Background())
	as := agent.NewServer(cfg, col, log)
	srv := httptest.NewUnstartedServer(as)
	cert, _ := tls.LoadX509KeyPair(dir+"/a.crt", dir+"/a.key")
	srv.TLS = as.TLSConfig(cert)
	srv.StartTLS()
	defer srv.Close()

	m := New(DefaultSettings(), Callbacks{})
	defer m.Stop()
	h := Host{ID: "1", Name: "t", Address: strings.TrimPrefix(srv.URL, "https://"), Token: token}
	if st := m.poll(context.Background(), newClient(h, id, func(string) {}), h); !st.Reachable {
		t.Fatalf("listed console refused: %+v", st)
	}
	if st := m.poll(context.Background(), newClient(h, nil, func(string) {}), h); st.Reachable || !strings.Contains(st.Err, "not authorised") {
		t.Fatalf("console without certificate: %+v", st)
	}
	t.Setenv("ARGUS_HOME", t.TempDir())
	stranger, err := LoadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if st := m.poll(context.Background(), newClient(h, stranger, func(string) {}), h); st.Reachable || !strings.Contains(st.Err, "not authorised") {
		t.Fatalf("unlisted console: %+v", st)
	}
}

// A probe host goes through the same loop, tracker and snapshot as an agent.
func TestProbeHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hello")) }))
	defer srv.Close()
	changed := make(chan struct{}, 10)
	m := New(DefaultSettings(), Callbacks{Changed: func() { changed <- struct{}{} }})
	defer m.Stop()
	m.SetHosts([]Host{{ID: "p", Name: "site", Kind: KindProbe, Target: srv.URL, Expect: "hello"}})
	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-changed:
			s := m.Snapshot()
			if len(s) != 1 || !s[0].Polled {
				continue
			}
			if !s[0].Reachable || s[0].Report == nil || len(s[0].Report.Checks) != 3 {
				t.Fatalf("probe status: %+v", s[0])
			}
			return
		case <-deadline:
			t.Fatal("no probe result")
		}
	}
}

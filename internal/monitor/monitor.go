package monitor

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"argus/internal/probe"
	"argus/internal/proto"
)

// HostKey is the tracker key for reachability.
const HostKey = "__host__"

// Event is a confirmed ("hard") state change worth a notification.
type Event struct {
	Key     string // HostKey or a check ID
	Name    string
	From    proto.State
	To      proto.State
	Summary string
	// Initial marks the first result after start: From is meaningless.
	Initial bool
}

// Status is what the UI draws for one host.
type Status struct {
	Host      Host
	Polled    bool // at least one poll finished
	Reachable bool
	Err       string
	Report    *proto.Report // last good report; kept while unreachable
	Latency   time.Duration
	LastCheck time.Time
	State     proto.State // current observed state of the host as a whole
	Pending   bool        // a change is being confirmed
	// Meta holds duration and attempt per check ID, and HostKey.
	Meta map[string]CheckMeta
	// Acked holds the keys (HostKey or check IDs) whose problem was
	// acknowledged: they stay listed, dimmed, and notify again only when
	// their state changes.
	Acked map[string]bool
	// Downtime is the end of a maintenance window; zero when none. During
	// it the host notifies nothing.
	Downtime time.Time
	// Unhandled is the worst state that is neither acknowledged nor in
	// maintenance: what the tray icon and the counters show.
	Unhandled proto.State
	// Samples holds the recent values of the measured checks (response
	// times, CPU, memory, disks), oldest first, for the trend lines.
	Samples map[string][]float64
}

// Callbacks run on poller goroutines; the UI must hop to its own thread.
type Callbacks struct {
	Changed func()
	Events  func(host Host, events []Event)
	// Pinned is called when a certificate was trusted on first use.
	Pinned func(hostID, fingerprint string)
}

// Monitor polls every host on its own goroutine.
type Monitor struct {
	cb Callbacks
	// Identity, when set before SetHosts, is presented to every agent.
	Identity *Identity

	// Started is when the monitor was created: the history begins here.
	Started time.Time

	mu       sync.Mutex
	settings Settings
	runs     map[string]*hostRun
	history  history
	// acks and downtime outlive pollers restarted by an edit; like the
	// history they are kept in memory only.
	acks     map[string]map[string]proto.State // host ID → key → acknowledged state
	downtime map[string]time.Time              // host ID → end of maintenance
}

// Version is the console's version, set at build time; agents older than it
// get a warning to update.
var Version = "dev"

// maxSamples is how many values a trend line keeps (half an hour at the
// default 30 s interval).
const maxSamples = 60

type hostRun struct {
	cancel  context.CancelFunc
	wake    chan struct{}
	status  Status
	tracker *tracker
	pinned  string // fingerprint trusted on first use by this poller
	samples map[string][]float64
	maint   bool // the last poll was inside a maintenance window
}

// New creates a monitor; call SetHosts to start polling.
func New(s Settings, cb Callbacks) *Monitor {
	s.normalize()
	return &Monitor{cb: cb, settings: s, runs: map[string]*hostRun{}, Started: time.Now(),
		acks: map[string]map[string]proto.State{}, downtime: map[string]time.Time{}}
}

// SetHosts starts, restarts or stops pollers so they match hosts. A host
// whose address, token or fingerprint changed starts over.
func (m *Monitor) SetHosts(hosts []Host) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := map[string]bool{}
	for _, h := range hosts {
		keep[h.ID] = true
		if r, ok := m.runs[h.ID]; ok {
			old := r.status.Host
			samePin := old.Fingerprint == h.Fingerprint || (old.Fingerprint == "" && h.Fingerprint == r.pinned)
			sameProbe := old.probeKey() == h.probeKey()
			if old.Address == h.Address && old.Token == h.Token && samePin && sameProbe && old.Paused == h.Paused {
				r.status.Host = h // name or group only
				continue
			}
			r.cancel()
			delete(m.runs, h.ID)
		}
		if h.Paused {
			m.history.stop(h.ID, "monitoring paused", time.Now())
		}
		m.startLocked(h)
	}
	for id, r := range m.runs {
		if !keep[id] {
			r.cancel()
			delete(m.runs, id)
			m.history.stop(id, "host removed", time.Now())
			delete(m.acks, id)
			delete(m.downtime, id)
		}
	}
	m.changed()
}

func (m *Monitor) startLocked(h Host) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &hostRun{
		cancel:  cancel,
		wake:    make(chan struct{}, 1),
		status:  Status{Host: h, State: proto.Unknown},
		tracker: newTracker(m.settings.Attempts),
		samples: map[string][]float64{},
	}
	m.runs[h.ID] = r
	if !h.Paused {
		go m.loop(ctx, r, h)
	}
}

// Stop ends every poller.
func (m *Monitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, r := range m.runs {
		r.cancel()
		delete(m.runs, id)
	}
}

// CheckNow wakes one host's poller, or all with id "".
func (m *Monitor) CheckNow(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for hid, r := range m.runs {
		if id == "" || hid == id {
			select {
			case r.wake <- struct{}{}:
			default:
			}
		}
	}
}

// History returns the incidents seen since the monitor started, newest
// first. Nothing of it is ever written to disk.
func (m *Monitor) History() []Incident {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.history.snapshot()
}

// ClearHistory forgets the incidents that are over.
func (m *Monitor) ClearHistory() {
	m.mu.Lock()
	m.history.clear()
	m.mu.Unlock()
	m.changed()
}

// Snapshot returns all statuses, worst first, then by name.
func (m *Monitor) Snapshot() []Status {
	m.mu.Lock()
	out := make([]Status, 0, len(m.runs))
	for _, r := range m.runs {
		out = append(out, r.status)
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b Status) int {
		if c := cmp.Compare(rank(b), rank(a)); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.Host.Name), strings.ToLower(b.Host.Name))
	})
	return out
}

func rank(s Status) int {
	if s.Host.Paused || !s.Polled {
		return -1
	}
	return s.Unhandled.Severity()
}

func (m *Monitor) changed() {
	if m.cb.Changed != nil {
		go m.cb.Changed()
	}
}

func (m *Monitor) loop(ctx context.Context, r *hostRun, h Host) {
	var client *http.Client
	if !h.IsProbe() {
		client = m.agentClient(r, h)
		defer client.CloseIdleConnections()
	}
	for {
		st := m.poll(ctx, client, h)
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		if m.runs[h.ID] != r {
			m.mu.Unlock()
			return
		}
		events := r.tracker.observe(st)
		m.history.reconcile(r.status.Host, r.tracker, st.LastCheck)
		m.dropStaleAcksLocked(h.ID, r.tracker)
		events = m.maintenanceLocked(h.ID, r, events, st.LastCheck)
		st.Pending = r.tracker.pending()
		st.Meta = r.tracker.meta()
		if !st.Reachable && st.Report == nil {
			st.Report = r.status.Report
		}
		if st.Reachable {
			r.addSamples(st.Report)
		}
		st.Host = r.status.Host // SetHosts may have renamed it meanwhile
		m.decorateLocked(r, &st)
		r.status = st
		wait := time.Duration(m.settings.IntervalSeconds) * time.Second
		if st.Pending {
			wait = time.Duration(m.settings.RetrySeconds) * time.Second
		}
		m.mu.Unlock()
		m.changed()
		if len(events) > 0 && m.cb.Events != nil {
			m.cb.Events(st.Host, events)
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-time.After(wait):
		}
	}
}

func (m *Monitor) agentClient(r *hostRun, h Host) *http.Client {
	return newClient(h, m.Identity, func(fp string) {
		m.mu.Lock()
		r.pinned = fp
		m.mu.Unlock()
		if m.cb.Pinned != nil {
			m.cb.Pinned(h.ID, fp)
		}
	})
}

func (m *Monitor) poll(ctx context.Context, c *http.Client, h Host) Status {
	st := Status{Host: h, Polled: true, LastCheck: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	start := time.Now()
	var rep *proto.Report
	var err error
	if h.IsProbe() {
		rep, err = m.runProbe(ctx, h)
	} else {
		rep, err = fetch(ctx, c, h)
	}
	st.Latency = time.Since(start)
	if err != nil {
		st.Err = err.Error()
		st.State = proto.Critical
		return st
	}
	if !h.IsProbe() {
		rep.Checks = append(rep.Checks, versionCheck(rep.Agent))
	}
	st.Reachable = true
	st.Report = rep
	st.State = rep.Worst()
	return st
}

func (m *Monitor) runProbe(ctx context.Context, h Host) (*proto.Report, error) {
	t, err := probe.Parse(h.Target)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	m.mu.Lock()
	th := m.settings.Probe
	m.mu.Unlock()
	return probe.Run(ctx, t, h.ProbeOptions(th))
}

// errPinMismatch is returned when the agent's certificate is not the pinned one.
var errPinMismatch = errors.New("certificate does not match the pinned fingerprint: the agent was reinstalled or the connection is intercepted")

func newClient(h Host, id *Identity, pinned func(string)) *http.Client {
	var once sync.Once
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The agent uses a self-signed certificate; identity comes from the
		// pinned fingerprint checked below, not from a CA.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("agent sent no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			fp := hex.EncodeToString(sum[:])
			if h.Fingerprint == "" {
				h.Fingerprint = fp // later connections of this poller must match
				once.Do(func() { pinned(fp) })
				return nil
			}
			if subtle.ConstantTimeCompare([]byte(fp), []byte(h.Fingerprint)) != 1 {
				return errPinMismatch
			}
			return nil
		},
	}
	if id != nil {
		tlsCfg.Certificates = []tls.Certificate{id.Cert}
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			TLSHandshakeTimeout: 8 * time.Second,
			MaxIdleConnsPerHost: 1,
			IdleConnTimeout:     2 * time.Minute,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// errConsoleNotListed is returned when the agent requires console
// certificates and this console's key is not among them.
var errConsoleNotListed = errors.New("this console is not authorised: right-click, Copy console key, then argus-agent --add-console <key> on the server")

func fetch(ctx context.Context, c *http.Client, h Host) (*proto.Report, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+h.Address+proto.ReportPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)
	resp, err := c.Do(req)
	if err != nil {
		return nil, friendlyErr(err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, errors.New("token rejected by the agent")
	case http.StatusForbidden:
		return nil, errors.New("this address is not in the agent's allow list")
	case http.StatusTooManyRequests:
		return nil, errors.New("blocked after too many bad tokens; retry in 10 minutes")
	case http.StatusServiceUnavailable:
		return nil, errors.New("agent is starting")
	default:
		return nil, fmt.Errorf("agent answered %s", resp.Status)
	}
	var rep proto.Report
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rep); err != nil {
		return nil, fmt.Errorf("bad report: %w", err)
	}
	return &rep, nil
}

func friendlyErr(err error) error {
	switch {
	case errors.Is(err, errPinMismatch):
		return errPinMismatch
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("no answer (timed out)")
	case strings.Contains(err.Error(), "bad certificate"), strings.Contains(err.Error(), "certificate required"):
		return errConsoleNotListed
	case strings.Contains(err.Error(), "connection reset"), strings.Contains(err.Error(), "forcibly closed"),
		errors.Is(err, io.EOF), strings.HasSuffix(err.Error(), ": EOF"):
		// A reset before TLS can also arrive as a bare EOF (through NAT or a
		// port proxy).
		return errors.New("connection reset by the agent: this address is outside its allow list or blocked for 10 minutes after failed attempts")
	}
	var ne *net.OpError
	if errors.As(err, &ne) {
		if ne.Op == "dial" {
			msg := ne.Err.Error()
			switch {
			case strings.Contains(msg, "refused"):
				return errors.New("connection refused: agent not running or port closed")
			case strings.Contains(msg, "timeout"), strings.Contains(msg, "did not properly respond"):
				return errors.New("no answer: host down or firewall")
			case strings.Contains(msg, "no such host"):
				return errors.New("name does not resolve")
			}
			return fmt.Errorf("cannot connect: %v", ne.Err)
		}
	}
	return err
}

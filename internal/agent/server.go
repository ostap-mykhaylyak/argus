package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"argus/internal/proto"
)

// GenerateCert writes a new self-signed ECDSA P-256 certificate and key.
// Consoles pin its fingerprint, so there is no CA and no expiry worry: it is
// valid for 20 years. The subject is generic on purpose: anyone can complete
// a TLS handshake, and the certificate must not tell them the host name.
func GenerateCert(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "argus-agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeNew(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return writeNew(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// writeNew creates a file that must not exist yet, so a planted symlink or
// an old file with loose permissions is never reused.
func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Fingerprint is the SHA-256 of a certificate's DER, as the console shows it.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// CertFingerprint reads a PEM certificate file and returns its fingerprint.
func CertFingerprint(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s: no PEM certificate", path)
	}
	return Fingerprint(blk.Bytes), nil
}

// NewToken returns a random 256-bit token, hex encoded.
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Server answers report requests.
//
// Defence in depth, from the outside in:
//  1. the listener drops, before the TLS handshake, addresses outside the
//     allow list and sources blocked after failed attempts, and caps
//     connections globally and per address;
//  2. with consoles listed, the TLS handshake fails for any client without
//     one of their certificates, so strangers never reach the HTTP code
//     whatever their address;
//  3. TLS 1.3 only, HTTP/1.1 only (no HTTP/2 parser exposed), tight
//     timeouts and header limits;
//  4. every request needs the bearer token before anything else is looked
//     at, so unauthenticated clients learn nothing about the service;
//  5. 10 failures (unknown certificate or bad token) block the source
//     (IPv6 by /64) for 10 minutes;
//  6. the handler only serves a report built earlier by the collector:
//     no request can run a command or read a file.
type Server struct {
	cfg  *Config
	col  *Collector
	log  *slog.Logger
	fail *failures
}

// NewServer ties a collector to the HTTP handler.
func NewServer(cfg *Config, col *Collector, log *slog.Logger) *Server {
	return &Server{cfg: cfg, col: col, log: log, fail: newFailures()}
}

// ServeHTTP implements the single endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ip := ap.Addr().Unmap()
	if !s.cfg.Allowed(ip) { // the listener already refuses these
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.fail.blocked(ip) {
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	if !tokenOK(r.Header.Get("Authorization"), s.cfg.Token) {
		s.refuse(ip, "refused: bad token")
		time.Sleep(300 * time.Millisecond)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != proto.ReportPath {
		http.NotFound(w, r)
		return
	}
	rep := s.col.Report()
	if rep == nil {
		http.Error(w, "first sample not ready", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rep)
}

// refuse records a failed attempt. It logs one line per source and window,
// not one per attempt, so a flood cannot flood the journal.
func (s *Server) refuse(ip netip.Addr, reason string) {
	first, nowBlocked := s.fail.add(ip)
	switch {
	case nowBlocked:
		s.log.Warn("blocked for 10 minutes after repeated failures", "remote", ip, "last", reason)
	case first:
		s.log.Warn(reason, "remote", ip)
	}
}

var errUnknownConsole = errors.New("client certificate is not a listed console")

// TLSConfig builds the server's TLS settings. With consoles listed it asks
// every client for a certificate and fails the handshake unless its
// fingerprint is listed; a missing or unknown certificate counts as a
// failure for the source.
func (s *Server) TLSConfig(cert tls.Certificate) *tls.Config {
	base := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	if !s.cfg.ConsolesRequired() {
		return base
	}
	base.ClientAuth = tls.RequireAnyClientCert
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		ip := addrOf(hello.Conn.RemoteAddr())
		c := base.Clone()
		c.GetConfigForClient = nil
		// RequestClientCert, not Require: a client sending no certificate
		// must still reach VerifyConnection so the attempt is counted.
		c.ClientAuth = tls.RequestClientCert
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 && s.cfg.ConsoleAllowed(Fingerprint(cs.PeerCertificates[0].Raw)) {
				return nil
			}
			reason := "refused: unknown console certificate"
			if len(cs.PeerCertificates) == 0 {
				reason = "refused: no console certificate"
			}
			s.refuse(ip, reason)
			return errUnknownConsole
		}
		return c, nil
	}
	return base
}

func addrOf(a net.Addr) netip.Addr {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func tokenOK(header, token string) bool {
	got, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || token == "" {
		return false
	}
	// Hash both sides so the comparison time does not depend on length.
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// failures blocks a source after failLimit bad tokens in failWindowDur.
// IPv6 sources are grouped by /64, the smallest block a customer usually
// gets, so rotating addresses inside it does not help. Expired entries are
// pruned; the table never resets as a whole, so spraying addresses cannot
// lift a block.
type failures struct {
	mu sync.Mutex
	m  map[netip.Prefix]*failWindow
}

type failWindow struct {
	start time.Time
	n     int
}

const (
	failLimit      = 10
	failWindowDur  = 10 * time.Minute
	failMaxSources = 50000
)

func newFailures() *failures { return &failures{m: map[netip.Prefix]*failWindow{}} }

func sourceOf(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p
	}
	return netip.PrefixFrom(ip, 32)
}

// add records a failure; first is true on the first failure of a window,
// nowBlocked when this failure crosses the limit.
func (f *failures) add(ip netip.Addr) (first, nowBlocked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	src := sourceOf(ip)
	w := f.m[src]
	if w == nil || now.Sub(w.start) > failWindowDur {
		if len(f.m) >= failMaxSources {
			f.pruneLocked(now)
			if len(f.m) >= failMaxSources {
				// Bounded memory under a distributed spray: new sources
				// are not tracked (they still pay the delay and still
				// have to guess a 256-bit token); blocks are kept.
				return false, false
			}
		}
		w = &failWindow{start: now}
		f.m[src] = w
		first = true
	}
	w.n++
	return first, w.n == failLimit
}

func (f *failures) pruneLocked(now time.Time) {
	for k, w := range f.m {
		if now.Sub(w.start) > failWindowDur {
			delete(f.m, k)
		}
	}
}

func (f *failures) blocked(ip netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.m[sourceOf(ip)]
	return w != nil && w.n >= failLimit && time.Since(w.start) <= failWindowDur
}

// Connection limits. The console needs one connection; these leave plenty
// of room while keeping a flood from exhausting file descriptors or CPU.
const (
	maxConns        = 128
	maxConnsPerAddr = 8
)

// guardListener filters connections before any TLS or HTTP code sees them.
type guardListener struct {
	net.Listener
	cfg     *Config
	blocked func(netip.Addr) bool
	log     *slog.Logger
	slot    chan struct{}

	mu       sync.Mutex
	perAddr  map[netip.Prefix]int
	lastNote time.Time
}

func newGuardListener(ln net.Listener, cfg *Config, blocked func(netip.Addr) bool, log *slog.Logger) *guardListener {
	return &guardListener{Listener: ln, cfg: cfg, blocked: blocked, log: log, slot: make(chan struct{}, maxConns), perAddr: map[netip.Prefix]int{}}
}

func (g *guardListener) Accept() (net.Conn, error) {
	for {
		c, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil {
			c.Close()
			continue
		}
		ip := ap.Addr().Unmap()
		if !g.cfg.Allowed(ip) {
			g.note("dropped connection from an address outside the allow list", ip)
			abort(c)
			continue
		}
		if g.blocked(ip) {
			g.note("dropped connection from a source blocked after failed attempts", ip)
			abort(c)
			continue
		}
		src := sourceOf(ip)
		g.mu.Lock()
		if g.perAddr[src] >= maxConnsPerAddr {
			g.mu.Unlock()
			g.note("dropped connection: too many from one address", ip)
			abort(c)
			continue
		}
		select {
		case g.slot <- struct{}{}:
		default:
			g.mu.Unlock()
			g.note("dropped connection: connection limit reached", ip)
			abort(c)
			continue
		}
		g.perAddr[src]++
		g.mu.Unlock()
		return &guardedConn{Conn: c, release: func() {
			g.mu.Lock()
			if g.perAddr[src]--; g.perAddr[src] <= 0 {
				delete(g.perAddr, src)
			}
			g.mu.Unlock()
			<-g.slot
		}}, nil
	}
}

// note logs at most one line every 10 seconds.
func (g *guardListener) note(msg string, ip netip.Addr) {
	g.mu.Lock()
	quiet := time.Since(g.lastNote) < 10*time.Second
	if !quiet {
		g.lastNote = time.Now()
	}
	g.mu.Unlock()
	if !quiet {
		g.log.Warn(msg, "remote", ip)
	}
}

// abort closes with a reset, so a dropped peer gets no handshake at all.
func abort(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	c.Close()
}

type guardedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *guardedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// ListenAndServe serves until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context) error {
	cert, err := tls.LoadX509KeyPair(s.cfg.Cert, s.cfg.Key)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    4 << 10,
		TLSConfig:         s.TLSConfig(cert),
		// A non-nil empty map turns HTTP/2 off: one protocol, one parser.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     slog.NewLogLogger(slog.DiscardHandler, slog.LevelDebug),
	}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sh)
	}()
	if len(s.cfg.Allow) == 0 && !s.cfg.ConsolesRequired() {
		s.log.Warn("neither consoles nor allow is set: any address can reach the HTTP layer and try the token; run argus-agent --add-console with the key the console shows")
	}
	s.log.Info("listening", "addr", ln.Addr().String(), "fingerprint", Fingerprint(cert.Certificate[0]),
		"consoles", len(s.cfg.Consoles), "allow", len(s.cfg.Allow))
	err = srv.ServeTLS(newGuardListener(ln, s.cfg, s.fail.blocked, s.log), "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

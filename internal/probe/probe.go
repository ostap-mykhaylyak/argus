// Package probe checks a service from the console, with no agent on the
// server: a web page (status, response time, expected text, certificate,
// domain expiry), a TCP port, a TLS or STARTTLS service's certificate, or
// ping. A probe returns the same
// report an agent does, so the console tracks, lists and notifies both alike.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"argus/internal/proto"
)

// Kind is what a target checks.
type Kind int

const (
	HTTP Kind = iota // http:// or https:// URL
	TCP              // host:port
	TLS              // tls://host:port, a TLS service such as SMTPS or IMAPS
	Ping             // a bare host name or address
	SMTP             // smtp://host[:port], STARTTLS on a mail server
	IMAP             // imap://host[:port], STARTTLS
	POP3             // pop3://host[:port], STLS
)

// startTLS are the STARTTLS schemes and their default ports.
var startTLS = map[string]struct {
	kind Kind
	port string
}{"smtp": {SMTP, "25"}, "imap": {IMAP, "143"}, "pop3": {POP3, "110"}}

func (k Kind) scheme() string {
	for s, v := range startTLS {
		if v.kind == k {
			return s
		}
	}
	return ""
}

// mail reports whether the kind upgrades the connection with STARTTLS.
func (k Kind) mail() bool { return k == SMTP || k == IMAP || k == POP3 }

// Target is a parsed probe target.
type Target struct {
	Kind Kind
	URL  *url.URL // HTTP only
	Host string
	Port string // empty for Ping
}

// String is the normalised form, as stored in the settings.
func (t Target) String() string {
	switch t.Kind {
	case HTTP:
		return t.URL.String()
	case TLS:
		return "tls://" + net.JoinHostPort(t.Host, t.Port)
	case SMTP, IMAP, POP3:
		return t.Kind.scheme() + "://" + net.JoinHostPort(t.Host, t.Port)
	case TCP:
		return net.JoinHostPort(t.Host, t.Port)
	}
	return t.Host
}

// Describe says in a few words what the target checks.
func (t Target) Describe() string {
	switch t.Kind {
	case HTTP:
		if t.URL.Scheme == "https" {
			return "web page, response time and certificate"
		}
		return "web page and response time"
	case TLS:
		return "port " + t.Port + " and its certificate"
	case SMTP, IMAP, POP3:
		return "port " + t.Port + ", STARTTLS and its certificate"
	case TCP:
		return "port " + t.Port
	}
	return "ping"
}

// Parse reads a target:
//
//	https://example.com/path   web page (http:// too)
//	example.com:25             TCP port
//	tls://mail.example.com:465 TLS port and certificate
//	smtp://mail.example.com    STARTTLS certificate (imap://, pop3:// too)
//	example.com                ping
func Parse(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("the target is required")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return Target{}, errors.New("the target cannot contain spaces")
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Target{}, errors.New("not a valid URL")
		}
		u.Scheme = strings.ToLower(u.Scheme)
		if u.Path == "" {
			u.Path = "/"
		}
		if u.User != nil {
			return Target{}, errors.New("credentials in the URL are not supported")
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		if err := checkPort(port); err != nil {
			return Target{}, err
		}
		return Target{Kind: HTTP, URL: u, Host: u.Hostname(), Port: port}, nil
	case strings.HasPrefix(lower, "tls://"):
		host, port, err := net.SplitHostPort(s[len("tls://"):])
		if err != nil || host == "" {
			return Target{}, errors.New("write tls://host:port, for example tls://mail.example.com:465")
		}
		if err := checkPort(port); err != nil {
			return Target{}, err
		}
		return Target{Kind: TLS, Host: host, Port: port}, nil
	case strings.Contains(s, "://"):
		scheme, rest, _ := strings.Cut(lower, "://")
		st, ok := startTLS[scheme]
		if !ok {
			return Target{}, errors.New("use http://, https://, tls://, smtp://, imap://, pop3://, host:port or a bare host name")
		}
		rest = strings.TrimSuffix(s[len(scheme)+3:], "/")
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = strings.Trim(rest, "[]"), st.port
		}
		if host == "" || strings.ContainsAny(host, "/?#@") {
			return Target{}, fmt.Errorf("write %s://host or %s://host:port", scheme, scheme)
		}
		if err := checkPort(port); err != nil {
			return Target{}, err
		}
		return Target{Kind: st.kind, Host: host, Port: port}, nil
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if host == "" {
			return Target{}, errors.New("the host is missing")
		}
		if err := checkPort(port); err != nil {
			return Target{}, err
		}
		return Target{Kind: TCP, Host: host, Port: port}, nil
	}
	host := strings.Trim(s, "[]")
	if strings.ContainsAny(host, "/?#@") {
		return Target{}, errors.New("not a host name; for a web page write the full https:// address")
	}
	return Target{Kind: Ping, Host: host}, nil
}

func checkPort(p string) error {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port %q is not valid", p)
	}
	return nil
}

// Thresholds turn measurements into states. Zero values take the defaults.
type Thresholds struct {
	SlowWarnMs   int `json:"slow_warn_ms,omitempty"` // response or connect time
	SlowCritMs   int `json:"slow_crit_ms,omitempty"`
	CertWarnDays int `json:"cert_warn_days,omitempty"` // days left before expiry
	CertCritDays int `json:"cert_crit_days,omitempty"`
	PingWarnMs   int `json:"ping_warn_ms,omitempty"`
	PingCritMs   int `json:"ping_crit_ms,omitempty"`
	// Days left before the domain registration expires.
	DomainWarnDays int `json:"domain_warn_days,omitempty"`
	DomainCritDays int `json:"domain_crit_days,omitempty"`
}

// Normalize fills the zero values with the defaults.
func (t *Thresholds) Normalize() {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&t.SlowWarnMs, 1500)
	def(&t.SlowCritMs, 5000)
	def(&t.CertWarnDays, 21)
	def(&t.CertCritDays, 7)
	def(&t.PingWarnMs, 150)
	def(&t.PingCritMs, 500)
	def(&t.DomainWarnDays, 30)
	def(&t.DomainCritDays, 7)
}

// Options are the per-target settings of a probe.
type Options struct {
	// Expect is text a web page must contain, Reject text it must not.
	Expect, Reject string
	// Status lists the HTTP status codes that are fine, such as "200",
	// "301" or "200-299,304". Empty means anything below 400. When set,
	// redirects are not followed: the first answer is judged.
	Status     string
	Thresholds Thresholds
}

// CheckStatus validates a status list.
func CheckStatus(spec string) error {
	_, err := statusMatcher(spec)
	return err
}

func statusMatcher(spec string) (func(int) bool, error) {
	spec = strings.ReplaceAll(strings.TrimSpace(spec), " ", "")
	if spec == "" {
		return func(code int) bool { return code < 400 }, nil
	}
	type span struct{ lo, hi int }
	var spans []span
	for part := range strings.SplitSeq(spec, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 100 || b > 599 || a > b {
			return nil, fmt.Errorf("status %q: write codes like 200, 301 or 200-299, separated by commas", part)
		}
		spans = append(spans, span{a, b})
	}
	return func(code int) bool {
		for _, s := range spans {
			if code >= s.lo && code <= s.hi {
				return true
			}
		}
		return false
	}, nil
}

// Unreachable is returned when the service cannot be reached at all; the
// console shows the target as DOWN.
type Unreachable struct{ Reason string }

func (u *Unreachable) Error() string { return u.Reason }

// Run checks a target once. It returns *Unreachable when nothing answered.
func Run(ctx context.Context, t Target, o Options) (*proto.Report, error) {
	th := o.Thresholds
	th.Normalize()
	rep := &proto.Report{Agent: "probe", Hostname: t.Host, Time: time.Now()}
	addrs, err := net.DefaultResolver.LookupHost(ctx, t.Host)
	if err != nil || len(addrs) == 0 {
		return nil, &Unreachable{Reason: "name does not resolve: " + t.Host}
	}
	switch t.Kind {
	case HTTP:
		err = runHTTP(ctx, t, o, th, rep)
	case TCP, TLS, SMTP, IMAP, POP3:
		err = runPort(ctx, t, th, rep)
	case Ping:
		err = runPing(ctx, t, addrs, th, rep)
	}
	if err != nil {
		return nil, err
	}
	if t.Kind != TCP && t.Kind != Ping {
		if c := domainCheck(t.Host, th); c != nil {
			rep.Checks = append(rep.Checks, *c)
		}
	}
	return rep, nil
}

func slowState(d time.Duration, warnMs, critMs int) proto.State {
	switch ms := d.Milliseconds(); {
	case ms >= int64(critMs):
		return proto.Critical
	case ms >= int64(warnMs):
		return proto.Warning
	}
	return proto.OK
}

func ms(d time.Duration) string {
	if d < 10*time.Millisecond {
		return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

func timeCheck(id, name string, d time.Duration, warnMs, critMs int) proto.Check {
	v := float64(d.Microseconds()) / 1000
	return proto.Check{ID: id, Name: name, State: slowState(d, warnMs, critMs), Summary: ms(d), Value: v, Unit: "ms"}
}

func withConnect(c proto.Check, connect time.Duration) proto.Check {
	if connect > 0 {
		c.Summary += " (connect " + ms(connect) + ")"
	}
	return c
}

// dialer dials, remembering how long the TCP connection took.
func dialer(connect *time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		start := time.Now()
		c, err := d.DialContext(ctx, network, addr)
		if err == nil && *connect == 0 {
			*connect = time.Since(start)
		}
		return c, err
	}
}

func runHTTP(ctx context.Context, t Target, o Options, th Thresholds, rep *proto.Report) error {
	fine, err := statusMatcher(o.Status)
	if err != nil {
		return err
	}
	var connect time.Duration
	var first *tls.ConnectionState
	tr := &http.Transport{
		DialContext:         dialer(&connect),
		TLSHandshakeTimeout: 8 * time.Second,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
		TLSClientConfig: &tls.Config{
			// The certificate is judged on its own below, so an expired or
			// untrusted one is reported as such while the page is still
			// checked.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if first == nil {
					c := cs
					first = &c
				}
				return nil
			},
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if o.Status != "" {
				return http.ErrUseLastResponse // the expected code may be the redirect itself
			}
			if len(via) >= 5 {
				return errors.New("more than 5 redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL.String(), nil)
	if err != nil {
		return &Unreachable{Reason: err.Error()}
	}
	req.Header.Set("User-Agent", "argus-monitor")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return &Unreachable{Reason: friendly(err)}
	}
	ttfb := time.Since(start)
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()

	st := proto.OK
	if !fine(resp.StatusCode) {
		st = proto.Critical
	}
	summary := resp.Status
	if o.Status != "" && st != proto.OK {
		summary += " (expected " + o.Status + ")"
	}
	if loc := resp.Header.Get("Location"); o.Status != "" && loc != "" {
		summary += " to " + loc
	}
	if resp.Request.URL.String() != t.URL.String() {
		summary += " from " + resp.Request.URL.String()
	}
	summary += ", " + size(len(body))
	if rerr != nil {
		st, summary = proto.Critical, resp.Status+", body cut off: "+friendly(rerr)
	}
	code := float64(resp.StatusCode)
	rep.Checks = append(rep.Checks,
		proto.Check{ID: "http", Name: "HTTP", State: st, Summary: summary, Value: code},
		withConnect(timeCheck("time", "Response time", ttfb, th.SlowWarnMs, th.SlowCritMs), connect))
	if o.Expect != "" || o.Reject != "" {
		rep.Checks = append(rep.Checks, contentCheck(string(body), o.Expect, o.Reject))
	}
	if t.URL.Scheme == "https" && first != nil {
		rep.Checks = append(rep.Checks, certCheck(*first, t.Host, th))
	}
	return nil
}

// contentCheck looks for the text a page must contain and the text it must
// not (an error message, a maintenance notice).
func contentCheck(body, expect, reject string) proto.Check {
	c := proto.Check{ID: "content", Name: "Content", State: proto.OK}
	var ok []string
	if expect != "" {
		if !strings.Contains(body, expect) {
			c.State, c.Summary = proto.Critical, fmt.Sprintf("%q not found in the page", expect)
			return c
		}
		ok = append(ok, fmt.Sprintf("%q found", expect))
	}
	if reject != "" {
		if strings.Contains(body, reject) {
			c.State, c.Summary = proto.Critical, fmt.Sprintf("%q is in the page", reject)
			return c
		}
		ok = append(ok, fmt.Sprintf("no %q", reject))
	}
	c.Summary = strings.Join(ok, ", ")
	return c
}

func runPort(ctx context.Context, t Target, th Thresholds, rep *proto.Report) error {
	addr := net.JoinHostPort(t.Host, t.Port)
	var connect time.Duration
	c, err := dialer(&connect)(ctx, "tcp", addr)
	if err != nil {
		return &Unreachable{Reason: "port " + t.Port + ": " + friendly(err)}
	}
	defer c.Close()
	pc := timeCheck("port", "Port "+t.Port, connect, th.SlowWarnMs, th.SlowCritMs)
	pc.Summary = "open, connected in " + pc.Summary
	rep.Checks = append(rep.Checks, pc)
	if t.Kind == TCP {
		return nil
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if t.Kind.mail() {
		if err := upgrade(c, t.Kind); err != nil {
			rep.Checks = append(rep.Checks, proto.Check{ID: "cert", Name: "Certificate", State: proto.Critical, Summary: err.Error()})
			return nil
		}
	}
	tc := tls.Client(c, &tls.Config{ServerName: serverName(t.Host), InsecureSkipVerify: true})
	if err := tc.HandshakeContext(ctx); err != nil {
		rep.Checks = append(rep.Checks, proto.Check{ID: "cert", Name: "Certificate", State: proto.Critical,
			Summary: "TLS handshake failed: " + friendly(err)})
		return nil
	}
	rep.Checks = append(rep.Checks, certCheck(tc.ConnectionState(), t.Host, th))
	return nil
}

// serverName is the SNI to send: none for an IP address.
func serverName(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// certCheck judges the leaf certificate: trusted for the host, then the days
// left before it expires.
func certCheck(cs tls.ConnectionState, host string, th Thresholds) proto.Check {
	c := proto.Check{ID: "cert", Name: "Certificate", Unit: "days"}
	if len(cs.PeerCertificates) == 0 {
		c.State, c.Summary = proto.Critical, "no certificate"
		return c
	}
	leaf := cs.PeerCertificates[0]
	left := time.Until(leaf.NotAfter)
	days := int(left.Hours() / 24)
	c.Value = float64(days)
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	until := leaf.NotAfter.Local().Format("2 Jan 2006")
	if left <= 0 {
		c.State, c.Summary = proto.Critical, "expired on "+until
		return c
	}
	pool := x509.NewCertPool()
	for _, ic := range cs.PeerCertificates[1:] {
		pool.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool}); err != nil {
		c.State, c.Summary = proto.Critical, "not trusted: "+certErr(err)
		return c
	}
	switch {
	case days < th.CertCritDays:
		c.State = proto.Critical
	case days < th.CertWarnDays:
		c.State = proto.Warning
	default:
		c.State = proto.OK
	}
	c.Summary = fmt.Sprintf("expires in %d days (%s), %s, %s", days, until, issuer, tls.VersionName(cs.Version))
	if days == 1 {
		c.Summary = strings.Replace(c.Summary, "1 days", "1 day", 1)
	}
	return c
}

func certErr(err error) string {
	var he x509.HostnameError
	var ua x509.UnknownAuthorityError
	switch {
	case errors.As(err, &he):
		return "issued for another name (" + strings.Join(he.Certificate.DNSNames, ", ") + ")"
	case errors.As(err, &ua):
		return "unknown issuer (self-signed or missing intermediate)"
	}
	return err.Error()
}

func size(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// friendly shortens network errors for the status column.
func friendly(err error) string {
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		msg = ue.Err.Error()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(msg, "Client.Timeout"), strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "did not properly respond"):
		return "no answer (timed out)"
	case strings.Contains(msg, "refused"):
		return "connection refused"
	case strings.Contains(msg, "no such host"):
		return "name does not resolve"
	case strings.Contains(msg, "unreachable"):
		return "network unreachable"
	case strings.Contains(msg, "reset"), strings.Contains(msg, "forcibly closed"):
		return "connection reset"
	}
	if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg) > 90 {
		msg = msg[i+2:]
	}
	return msg
}

package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"argus/internal/proto"
)

func TestParse(t *testing.T) {
	good := map[string]struct {
		kind Kind
		norm string
	}{
		"https://Example.com":           {HTTP, "https://Example.com/"},
		"http://example.com:8080/x?y=1": {HTTP, "http://example.com:8080/x?y=1"},
		"example.com:25":                {TCP, "example.com:25"},
		"[2001:db8::1]:443":             {TCP, "[2001:db8::1]:443"},
		"tls://mail.example.com:465":    {TLS, "tls://mail.example.com:465"},
		"example.com":                   {Ping, "example.com"},
		"192.0.2.7":                     {Ping, "192.0.2.7"},
		"smtp://mail.example.com":       {SMTP, "smtp://mail.example.com:25"},
		"SMTP://mail.example.com:587/":  {SMTP, "smtp://mail.example.com:587"},
		"imap://mail.example.com":       {IMAP, "imap://mail.example.com:143"},
		"pop3://mail.example.com":       {POP3, "pop3://mail.example.com:110"},
	}
	for in, want := range good {
		got, err := Parse(in)
		if err != nil || got.Kind != want.kind || got.String() != want.norm {
			t.Errorf("Parse(%q) = %v %q %v; want %v %q", in, got.Kind, got.String(), err, want.kind, want.norm)
		}
	}
	for _, in := range []string{"", "ftp://x", "example.com:0", "example.com:99999", "tls://example.com", "https://u:p@example.com", "example.com/path", "a b", "smtp://", "smtp://x:0", "imap://u@x"} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
}

func checks(r *proto.Report) map[string]proto.Check {
	m := map[string]proto.Check{}
	for _, c := range r.Checks {
		m[c.ID] = c
	}
	return m
}

func TestHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Write([]byte("<h1>Welcome to the shop</h1>"))
	}))
	defer srv.Close()

	tg, err := Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), tg, Options{Expect: "the shop"})
	if err != nil {
		t.Fatal(err)
	}
	c := checks(rep)
	if c["http"].State != proto.OK || !strings.HasPrefix(c["http"].Summary, "200") {
		t.Errorf("http: %+v", c["http"])
	}
	if c["content"].State != proto.OK || c["time"].State != proto.OK {
		t.Errorf("content/time: %+v %+v", c["content"], c["time"])
	}
	// httptest's certificate is self-signed for example.com: not trusted here.
	if c["cert"].State != proto.Critical || !strings.Contains(c["cert"].Summary, "not trusted") {
		t.Errorf("cert: %+v", c["cert"])
	}

	tg, _ = Parse(srv.URL + "/broken")
	rep, err = Run(context.Background(), tg, Options{Expect: "the shop"})
	if err != nil {
		t.Fatal(err)
	}
	c = checks(rep)
	if c["http"].State != proto.Critical || c["content"].State != proto.Critical {
		t.Errorf("broken page: %+v %+v", c["http"], c["content"])
	}
}

func TestPortAndTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	tg, _ := Parse(addr)
	rep, err := Run(context.Background(), tg, Options{})
	if err != nil || len(rep.Checks) != 1 || rep.Checks[0].State != proto.OK {
		t.Fatalf("tcp: %+v %v", rep, err)
	}
	tg, _ = Parse("tls://" + addr)
	rep, err = Run(context.Background(), tg, Options{})
	if err != nil || checks(rep)["cert"].Summary == "" {
		t.Fatalf("tls: %+v %v", rep, err)
	}

	// A closed port is DOWN.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	tg, _ = Parse(closed)
	_, err = Run(context.Background(), tg, Options{})
	var u *Unreachable
	if !errors.As(err, &u) || !strings.Contains(u.Reason, "refused") {
		t.Fatalf("closed port: %v", err)
	}
}

func TestThresholds(t *testing.T) {
	var th Thresholds
	th.Normalize()
	if th.SlowWarnMs != 1500 || th.CertCritDays != 7 {
		t.Fatalf("defaults: %+v", th)
	}
}

func TestStatusAndReject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
			return
		}
		w.Write([]byte("Error establishing a database connection"))
	}))
	defer srv.Close()
	run := func(path string, o Options) map[string]proto.Check {
		tg, _ := Parse(srv.URL + path)
		rep, err := Run(context.Background(), tg, o)
		if err != nil {
			t.Fatal(err)
		}
		return checks(rep)
	}
	if c := run("/old", Options{Status: "301"}); c["http"].State != proto.OK || !strings.Contains(c["http"].Summary, "/new") {
		t.Errorf("expected redirect: %+v", c["http"])
	}
	if c := run("/old", Options{Status: "200"}); c["http"].State != proto.Critical || !strings.Contains(c["http"].Summary, "expected 200") {
		t.Errorf("unexpected redirect: %+v", c["http"])
	}
	if c := run("/old", Options{}); c["http"].State != proto.OK || !strings.Contains(c["http"].Summary, "from") {
		t.Errorf("followed redirect: %+v", c["http"])
	}
	if c := run("/", Options{Reject: "Error establishing"}); c["content"].State != proto.Critical {
		t.Errorf("reject: %+v", c["content"])
	}
	if c := run("/", Options{Expect: "database", Reject: "maintenance"}); c["content"].State != proto.OK || c["content"].Summary != `"database" found, no "maintenance"` {
		t.Errorf("both: %+v", c["content"])
	}
	for _, bad := range []string{"abc", "99", "300-200", "200-", "600"} {
		if CheckStatus(bad) == nil {
			t.Errorf("status %q accepted", bad)
		}
	}
	if CheckStatus("200-299, 304") != nil {
		t.Error("good status list refused")
	}
}

// fakeMail serves the plain-text start of a mail protocol, then TLS.
func fakeMail(t *testing.T, script func(r *bufio.Reader, w io.Writer) bool) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := httptest.NewTLSServer(http.NotFoundHandler()).TLS.Certificates[0]
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				if script(r, c) {
					tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
					_ = tc.Handshake()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestStartTLS(t *testing.T) {
	expectLine := func(r *bufio.Reader, prefix string) bool {
		l, _ := r.ReadString('\n')
		return strings.HasPrefix(l, prefix)
	}
	smtp := func(offer bool, inject bool) func(*bufio.Reader, io.Writer) bool {
		return func(r *bufio.Reader, w io.Writer) bool {
			io.WriteString(w, "220 mx ready\r\n")
			if !expectLine(r, "EHLO ") {
				return false
			}
			io.WriteString(w, "250-mx\r\n250-SIZE 1000\r\n")
			if offer {
				io.WriteString(w, "250-STARTTLS\r\n")
			}
			io.WriteString(w, "250 8BITMIME\r\n")
			if !expectLine(r, "STARTTLS") {
				return false
			}
			reply := "220 go ahead\r\n"
			if inject {
				reply += "250 injected\r\n"
			}
			io.WriteString(w, reply)
			return true
		}
	}
	imap := func(r *bufio.Reader, w io.Writer) bool {
		io.WriteString(w, "* OK IMAP ready\r\n")
		if !expectLine(r, "a1 STARTTLS") {
			return false
		}
		io.WriteString(w, "a1 OK begin TLS\r\n")
		return true
	}
	pop := func(r *bufio.Reader, w io.Writer) bool {
		io.WriteString(w, "+OK POP3 ready\r\n")
		if !expectLine(r, "STLS") {
			return false
		}
		io.WriteString(w, "+OK begin TLS\r\n")
		return true
	}
	cases := []struct {
		scheme string
		script func(*bufio.Reader, io.Writer) bool
		want   string
	}{
		{"smtp", smtp(true, false), "not trusted"}, // reached the certificate
		{"smtp", smtp(false, false), "STARTTLS not offered"},
		{"smtp", smtp(true, true), "before TLS"},
		{"imap", imap, "not trusted"},
		{"pop3", pop, "not trusted"},
	}
	for _, tc := range cases {
		tg, err := Parse(tc.scheme + "://" + fakeMail(t, tc.script))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Run(context.Background(), tg, Options{})
		if err != nil {
			t.Fatalf("%s: %v", tc.scheme, err)
		}
		c := checks(rep)
		if c["port"].State != proto.OK || c["cert"].State != proto.Critical || !strings.Contains(c["cert"].Summary, tc.want) {
			t.Errorf("%s: want %q, got %+v", tc.scheme, tc.want, c["cert"])
		}
	}
}

func TestDomain(t *testing.T) {
	for in, want := range map[string]string{"www.shop.example.co.uk": "example.co.uk", "Example.COM.": "example.com", "192.0.2.1": "", "localhost": "", "printer.lan": "", "x.blogspot.com": ""} {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
	calls := make(chan string, 10)
	lookupExpiry = func(_ context.Context, d string) (time.Time, string, error) {
		calls <- d
		return time.Now().Add(10*24*time.Hour + time.Hour), "RDAP", nil
	}
	defer func() { lookupExpiry = registryExpiry }()
	var th Thresholds
	th.Normalize()
	if c := domainCheck("www.argus-test.com", th); c != nil {
		t.Fatalf("first poll must not wait for the registry: %+v", c)
	}
	if d := <-calls; d != "argus-test.com" {
		t.Fatalf("looked up %q", d)
	}
	var c *proto.Check
	for range 100 {
		if c = domainCheck("argus-test.com", th); c != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c == nil || c.State != proto.Warning || !strings.Contains(c.Summary, "expires in 10 days") {
		t.Fatalf("domain: %+v", c)
	}
	select {
	case d := <-calls:
		t.Fatalf("cached entry looked up again: %s", d)
	default:
	}
}

func TestWhoisParse(t *testing.T) {
	for _, out := range []string{
		"Domain Name: EXAMPLE.COM\r\nRegistry Expiry Date: 2027-08-13T04:00:00Z\r\n",
		"Domain:             example.it\nStatus:             ok\nExpire Date:        2027-08-13\n",
		"domain: EXAMPLE.RU\npaid-till: 2027-08-13T21:00:00Z\n",
	} {
		got, err := parseWhoisExpiry(out)
		if err != nil || got.Year() != 2027 || got.Month() != 8 || got.Day() != 13 {
			t.Errorf("%q → %v %v", out, got, err)
		}
	}
	if _, err := parseWhoisExpiry("No match for domain"); err == nil {
		t.Error("no date accepted")
	}
}

// TestLive probes real internet services; run with ARGUS_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("ARGUS_LIVE") == "" {
		t.Skip("set ARGUS_LIVE=1 to probe real services")
	}
	for _, s := range []string{"https://example.com", "http://example.com", "one.one.one.one:53", "tls://smtp.gmail.com:465", "smtp://smtp.gmail.com:587", "imap://outlook.office365.com", "pop3://outlook.office365.com", "one.one.one.one", "127.0.0.1", "https://expired.badssl.com", "https://wrong.host.badssl.com", "no-such-host.invalid"} {
		tg, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Run(context.Background(), tg, Options{})
		if err != nil {
			t.Logf("%-32s DOWN  %v", s, err)
			continue
		}
		for _, c := range rep.Checks {
			t.Logf("%-32s %-8s %-14s %s", s, c.State, c.Name, c.Summary)
		}
	}
	for _, d := range []string{"wikipedia.org", "google.it", "bbc.co.uk", "example.com"} {
		ctx, cancel := context.WithTimeout(context.Background(), domainDeadline)
		exp, src, err := registryExpiry(ctx, d)
		cancel()
		t.Logf("domain %-16s %s %s %v", d, exp.Format("2006-01-02"), src, err)
	}
}

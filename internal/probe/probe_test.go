package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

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
	}
	for in, want := range good {
		got, err := Parse(in)
		if err != nil || got.Kind != want.kind || got.String() != want.norm {
			t.Errorf("Parse(%q) = %v %q %v; want %v %q", in, got.Kind, got.String(), err, want.kind, want.norm)
		}
	}
	for _, in := range []string{"", "ftp://x", "example.com:0", "example.com:99999", "tls://example.com", "https://u:p@example.com", "example.com/path", "a b"} {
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
	rep, err := Run(context.Background(), tg, "the shop", Thresholds{})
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
	rep, err = Run(context.Background(), tg, "the shop", Thresholds{})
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
	rep, err := Run(context.Background(), tg, "", Thresholds{})
	if err != nil || len(rep.Checks) != 1 || rep.Checks[0].State != proto.OK {
		t.Fatalf("tcp: %+v %v", rep, err)
	}
	tg, _ = Parse("tls://" + addr)
	rep, err = Run(context.Background(), tg, "", Thresholds{})
	if err != nil || checks(rep)["cert"].Summary == "" {
		t.Fatalf("tls: %+v %v", rep, err)
	}

	// A closed port is DOWN.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	tg, _ = Parse(closed)
	_, err = Run(context.Background(), tg, "", Thresholds{})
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

// TestLive probes real internet services; run with ARGUS_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("ARGUS_LIVE") == "" {
		t.Skip("set ARGUS_LIVE=1 to probe real services")
	}
	for _, s := range []string{"https://example.com", "http://example.com", "one.one.one.one:53", "tls://smtp.gmail.com:465", "one.one.one.one", "127.0.0.1", "https://expired.badssl.com", "https://wrong.host.badssl.com", "no-such-host.invalid"} {
		tg, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Run(context.Background(), tg, "", Thresholds{})
		if err != nil {
			t.Logf("%-32s DOWN  %v", s, err)
			continue
		}
		for _, c := range rep.Checks {
			t.Logf("%-32s %-8s %-14s %s", s, c.State, c.Name, c.Summary)
		}
	}
}

package agent

import (
	"strings"
	"testing"
)

func TestParseStat(t *testing.T) {
	a, err := parseStat(strings.NewReader("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := parseStat(strings.NewReader("cpu  200 0 200 1300 100 0 0 0 0 0\n"))
	p, ok := cpuPercent(a, b)
	if !ok || p < 24.9 || p > 25.1 {
		t.Fatalf("cpu = %v %v, want 25", p, ok)
	}
}

func TestParseMemInfo(t *testing.T) {
	m, err := parseMemInfo(strings.NewReader("MemTotal:  1000 kB\nMemFree: 100 kB\nMemAvailable:  400 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.total != 1000*1024 || m.available != 400*1024 {
		t.Fatalf("got %+v", m)
	}
	old, _ := parseMemInfo(strings.NewReader("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 50 kB\n"))
	if old.available != 200*1024 {
		t.Fatalf("pre-3.14 available = %d", old.available)
	}
}

func TestParseMounts(t *testing.T) {
	in := `/dev/sda1 / ext4 rw 0 0
proc /proc proc rw 0 0
/dev/sda2 /var/my\040data xfs rw 0 0
/dev/sda1 /mnt/bind ext4 rw 0 0
server:/x /nfs nfs4 rw 0 0
/dev/sdb1 /backup ext4 rw 0 0
`
	got := parseMounts(strings.NewReader(in), []string{"/backup"})
	if len(got) != 2 || got[0].path != "/" || got[1].path != "/var/my data" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseNetDevAndLoad(t *testing.T) {
	in := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0
  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
`
	rx, tx, err := parseNetDev(strings.NewReader(in))
	if err != nil || rx != 1000 || tx != 2000 {
		t.Fatalf("rx=%d tx=%d err=%v", rx, tx, err)
	}
	l, err := parseLoadAvg(strings.NewReader("0.50 1.25 2.00 1/100 1234\n"))
	if err != nil || l.five != 1.25 {
		t.Fatalf("load %+v %v", l, err)
	}
}

func TestLevel(t *testing.T) {
	th := Threshold{Warn: 80, Crit: 90}
	for v, want := range map[float64]string{10: "OK", 80: "WARNING", 95: "CRITICAL"} {
		if got := level(v, th).String(); got != want {
			t.Errorf("level(%v) = %s, want %s", v, got, want)
		}
	}
	if level(99, Threshold{}).String() != "OK" {
		t.Error("disabled threshold must be OK")
	}
}

func TestConfig(t *testing.T) {
	if _, err := ParseConfig([]byte("token: short\n")); err == nil {
		t.Fatal("short token accepted")
	}
	if _, err := ParseConfig([]byte("token: " + strings.Repeat("a", 64) + "\nbogus: 1\n")); err == nil {
		t.Fatal("unknown key accepted")
	}
	c, err := ParseConfig([]byte("token: " + strings.Repeat("a", 64) + "\nallow: [10.0.0.0/8, 192.0.2.7]\nservices: [nginx]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Interval.Seconds() != 10 || c.Thresholds.Disk.Crit != 95 {
		t.Fatalf("defaults not applied: %+v", c)
	}
	if _, err := ParseConfig([]byte("token: " + strings.Repeat("a", 64) + "\nservices: [\"x; rm -rf /\"]\n")); err == nil {
		t.Fatal("bad unit name accepted")
	}
}

func TestTokenOK(t *testing.T) {
	if !tokenOK("Bearer abc", "abc") || tokenOK("Bearer abd", "abc") || tokenOK("abc", "abc") {
		t.Fatal("tokenOK wrong")
	}
}

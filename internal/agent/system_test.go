package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"argus/internal/proto"
)

func TestParseFailedUnits(t *testing.T) {
	out := "nginx.service loaded failed failed A high performance web server\n" +
		"● backup-db.service loaded failed failed Nightly backup\n" +
		"certbot-renew.timer loaded failed failed Renew\n"
	got := parseFailedUnits(out, []string{"backup-*.service"})
	if strings.Join(got, ",") != "nginx.service,certbot-renew.timer" {
		t.Fatalf("got %v", got)
	}
	if got := parseFailedUnits("", nil); len(got) != 0 {
		t.Fatalf("empty: %v", got)
	}
}

func TestParseAptSimulation(t *testing.T) {
	out := `Reading package lists...
Calculating upgrade...
The following packages will be upgraded:
  libssl3 openssl tzdata
Inst libssl3 [3.0.11-1] (3.0.15-1 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1] (3.0.15-1 Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0] (2024b-0 Debian:12.8/stable [all])
Conf libssl3 (3.0.15-1 Debian-Security:12/stable-security [amd64])
`
	if total, sec := parseAptSimulation(out); total != 3 || sec != 2 {
		t.Fatalf("total %d security %d", total, sec)
	}
}

func writeCert(t *testing.T, file string, notAfter time.Time) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	// A key block first: the certificate must still be found.
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(file, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCertFiles(t *testing.T) {
	old := Root
	Root = t.TempDir()
	defer func() { Root = old }()
	writeCert(t, Root+"/etc/letsencrypt/live/shop.example/cert.pem", time.Now().Add(60*24*time.Hour))
	writeCert(t, Root+"/etc/letsencrypt/live/old.example/cert.pem", time.Now().Add(5*24*time.Hour+time.Hour))
	th := Defaults().Thresholds.CertDays
	got := map[string]proto.Check{}
	for _, c := range checkCertFiles(defaultCertFiles, false, th) {
		got[c.Name] = c
	}
	if c := got["Certificate shop.example"]; c.State != proto.OK || !strings.Contains(c.Summary, "expires in 59 days") && !strings.Contains(c.Summary, "expires in 60 days") {
		t.Errorf("shop: %+v", c)
	}
	if c := got["Certificate old.example"]; c.State != proto.Critical {
		t.Errorf("old: %+v", c)
	}
	// Nothing configured matches and nothing is wrong: no check at all.
	if out := checkCertFiles([]string{"/srv/none/*.pem"}, true, th); len(out) != 0 {
		t.Errorf("missing dir: %+v", out)
	}
}

func TestConfigNewKeys(t *testing.T) {
	tok := strings.Repeat("a", 40)
	cfg, err := ParseConfig([]byte("token: " + tok + "\n"))
	if err != nil || !cfg.FailedUnitsOn() || !cfg.UpdatesOn() || !cfg.certFilesDefault() {
		t.Fatalf("defaults: %v %+v", err, cfg)
	}
	cfg, err = ParseConfig([]byte("token: " + tok + "\nfailed_units: false\nupdates: false\ncert_files: []\nignore_failed_units: [\"x-*.service\"]\n"))
	if err != nil || cfg.FailedUnitsOn() || cfg.UpdatesOn() || len(cfg.CertFiles) != 0 || cfg.certFilesDefault() {
		t.Fatalf("off: %v %+v", err, cfg)
	}
	if _, err := ParseConfig([]byte("token: " + tok + "\ncert_files: [\"relative/*.pem\"]\n")); err == nil {
		t.Error("relative cert path accepted")
	}
}

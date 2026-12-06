package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"argus/internal/proto"
)

// The registration of a domain is looked up at most every domainTTL, in the
// background: a poll never waits for a registry. RDAP first (the registries'
// JSON service), whois when the registry has no RDAP.

const (
	domainTTL      = 12 * time.Hour
	domainRetry    = time.Hour // after a failed lookup
	domainDeadline = 25 * time.Second
)

type domainEntry struct {
	expiry  time.Time
	source  string
	err     error
	checked time.Time
	pending bool
}

var (
	domainMu    sync.Mutex
	domainCache = map[string]*domainEntry{}
	// lookupExpiry is swapped in tests.
	lookupExpiry = registryExpiry
)

// registrable is the domain a registry knows: www.shop.example.co.uk →
// example.co.uk. Empty for an IP address or a name with no public suffix.
func registrable(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return ""
	}
	if _, icann := publicsuffix.PublicSuffix(host); !icann {
		return "" // a private suffix (blogspot.com, a LAN name): no registry
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
}

// domainCheck reports the days left on the domain's registration, from the
// cache. It returns nil until a lookup has given an expiry date, and when
// the registry does not publish one: a missing date is not a problem of the
// monitored service.
func domainCheck(host string, th Thresholds) *proto.Check {
	d := registrable(host)
	if d == "" {
		return nil
	}
	domainMu.Lock()
	e := domainCache[d]
	if e == nil {
		e = &domainEntry{}
		domainCache[d] = e
	}
	ttl := domainTTL
	if e.err != nil {
		ttl = domainRetry
	}
	if !e.pending && time.Since(e.checked) > ttl {
		e.pending = true
		go refreshDomain(d)
	}
	expiry, source := e.expiry, e.source
	domainMu.Unlock()
	if expiry.IsZero() {
		return nil
	}
	return domainState(d, expiry, source, th)
}

func refreshDomain(d string) {
	ctx, cancel := context.WithTimeout(context.Background(), domainDeadline)
	defer cancel()
	exp, src, err := lookupExpiry(ctx, d)
	domainMu.Lock()
	defer domainMu.Unlock()
	e := domainCache[d]
	e.pending, e.checked, e.err = false, time.Now(), err
	if err == nil && !exp.IsZero() {
		e.expiry, e.source = exp, src
	}
}

func domainState(d string, expiry time.Time, source string, th Thresholds) *proto.Check {
	left := time.Until(expiry)
	days := int(left.Hours() / 24)
	c := &proto.Check{ID: "domain", Name: "Domain", Value: float64(days), Unit: "days"}
	until := expiry.Local().Format("2 Jan 2006")
	switch {
	case left <= 0:
		c.State, c.Summary = proto.Critical, d+" expired on "+until
		return c
	case days < th.DomainCritDays:
		c.State = proto.Critical
	case days < th.DomainWarnDays:
		c.State = proto.Warning
	default:
		c.State = proto.OK
	}
	c.Summary = fmt.Sprintf("%s expires in %d days (%s, %s)", d, days, until, source)
	return c
}

// registryExpiry asks the domain's registry for the expiry date.
func registryExpiry(ctx context.Context, d string) (time.Time, string, error) {
	t, rerr := rdapExpiry(ctx, d)
	if rerr == nil && !t.IsZero() {
		return t, "RDAP", nil
	}
	t, werr := whoisExpiry(ctx, d)
	if werr == nil && !t.IsZero() {
		return t, "whois", nil
	}
	return time.Time{}, "", errors.Join(rerr, werr)
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

var (
	rdapMu        sync.Mutex
	rdapBootstrap map[string]string // TLD → RDAP base URL
	rdapLoaded    time.Time
	// rdapBootstrapURL is IANA's list of RDAP services per TLD.
	rdapBootstrapURL = "https://data.iana.org/rdap/dns.json"
)

func getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "argus-monitor")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v)
}

func rdapBase(ctx context.Context, tld string) (string, error) {
	rdapMu.Lock()
	defer rdapMu.Unlock()
	if rdapBootstrap == nil || time.Since(rdapLoaded) > 7*24*time.Hour {
		var doc struct {
			Services [][][]string `json:"services"`
		}
		if err := getJSON(ctx, rdapBootstrapURL, &doc); err != nil {
			return "", err
		}
		m := map[string]string{}
		for _, s := range doc.Services {
			if len(s) < 2 || len(s[1]) == 0 {
				continue
			}
			base := s[1][0]
			for _, u := range s[1] {
				if strings.HasPrefix(u, "https://") {
					base = u
				}
			}
			for _, t := range s[0] {
				m[strings.ToLower(t)] = base
			}
		}
		rdapBootstrap, rdapLoaded = m, time.Now()
	}
	return rdapBootstrap[tld], nil
}

func rdapExpiry(ctx context.Context, d string) (time.Time, error) {
	tld := d[strings.LastIndex(d, ".")+1:]
	base, err := rdapBase(ctx, tld)
	if err != nil {
		return time.Time{}, err
	}
	if base == "" {
		return time.Time{}, fmt.Errorf("no RDAP service for .%s", tld)
	}
	var doc struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := getJSON(ctx, strings.TrimSuffix(base, "/")+"/domain/"+d, &doc); err != nil {
		return time.Time{}, err
	}
	for _, e := range doc.Events {
		if e.Action == "expiration" {
			return time.Parse(time.RFC3339, e.Date)
		}
	}
	return time.Time{}, errors.New("RDAP gives no expiration date")
}

// whoisServer is the registry's whois host, from IANA's referral.
func whoisServer(ctx context.Context, tld string) (string, error) {
	out, err := whois(ctx, "whois.iana.org", tld)
	if err != nil {
		return "", err
	}
	for l := range strings.SplitSeq(out, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(strings.ToLower(k)) == "whois" {
			if v = strings.TrimSpace(v); v != "" {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("no whois server for .%s", tld)
}

func whois(ctx context.Context, server, query string) (string, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return "", err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := io.WriteString(c, query+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(c, 256<<10))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

var whoisExpiryLine = regexp.MustCompile(`(?i)^\s*(registry expiry date|registrar registration expiration date|expiration date|expiry date|expire date|expires on|expires|paid-till|renewal date)\s*:\s*(.+?)\s*$`)

func whoisExpiry(ctx context.Context, d string) (time.Time, error) {
	server, err := whoisServer(ctx, d[strings.LastIndex(d, ".")+1:])
	if err != nil {
		return time.Time{}, err
	}
	out, err := whois(ctx, server, d)
	if err != nil {
		return time.Time{}, err
	}
	return parseWhoisExpiry(out)
}

func parseWhoisExpiry(out string) (time.Time, error) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		m := whoisExpiryLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		v := m[2]
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02 15:04:05", "2006-01-02", "2006.01.02", "02-Jan-2006", "02.01.2006", "2006/01/02", "January 2 2006"} {
			n := min(len(v), len(layout))
			if layout == time.RFC3339 {
				n = len(v)
			}
			if t, err := time.Parse(layout, v[:n]); err == nil {
				return t, nil
			}
		}
	}
	return time.Time{}, errors.New("whois gives no expiry date")
}

# argus

Nagios-style monitoring in Go, in two pieces:

- **argus-agent** runs on each Linux server, samples it every few seconds and
  answers one HTTPS endpoint.
- **argus** is the Windows console: a native Win32 window (GDI/GDI+, no
  WebView, no cgo) that stays on top of every other window unless it is
  minimized, and raises Windows toast notifications when a state changes.
  It also checks websites and services by itself, with no agent: page status,
  response time, expected text, certificate expiry, TCP ports and ping.

## Download

Ready-to-use binaries are on the
[releases page](https://github.com/ostap-mykhaylyak/argus/releases):
`argus_<version>_windows_amd64.exe` for the console (no installer, no runtime)
and `argus-agent_<version>_linux_amd64.tar.gz` (or `arm64`) for the servers,
with `SHA256SUMS` to check them. Every release is built from its tag by
[GitHub Actions](.github/workflows/release.yml) after vet, tests and
govulncheck.

## Build

```powershell
go build -ldflags "-H=windowsgui -s -w" -o argus.exe ./cmd/argus
$env:GOOS="linux"; $env:CGO_ENABLED="0"; go build -ldflags "-s -w" -o argus-agent ./cmd/argus-agent; Remove-Item Env:GOOS, Env:CGO_ENABLED
```

Both binaries are static; the agent needs nothing installed on the server.

## Agent

```sh
sudo install -m 755 argus-agent /usr/local/bin/argus-agent
sudo argus-agent --init --console <key>
```

`<key>` is the console's key: in Argus right-click the list (or the tray
icon) and choose **Copy console key**; the Add host dialog has the same
button. Each PC running Argus has its own key; list several separated by
commas. Only those consoles can connect, **from any address**, which suits a
console with no fixed IP.

`--init` creates the `argus` system user, `/etc/argus/agent.yaml` with a random
token, a self-signed certificate and the `argus-agent` systemd unit, starts it
and prints the address, token and certificate fingerprint to enter in the
console.

To authorise another console later (it restarts the agent):

```sh
sudo argus-agent --add-console <key>
```

If the console does have a fixed IP or a VPN, `--allow 203.0.113.7` (addresses
or networks, comma-separated) also drops every other address before TLS; the
two filters add up. With neither, the agent warns that anyone can reach its
HTTP layer and try the token.

Other commands: `argus-agent --check` prints the checks once,
`argus-agent --fingerprint` prints the certificate fingerprint.

Built-in checks: CPU, load per core, memory, swap, every local filesystem
(space and inodes), network rate, pending reboot (Debian/Ubuntu), systemd
units listed under `services:`, and any Nagios plugin under `commands:`
(exit code 0/1/2/3 is OK/WARNING/CRITICAL/UNKNOWN). Thresholds live in the
agent config, so each server can have its own. Also, with nothing to
configure:

- **Failed units**: any systemd unit in the failed state is CRITICAL, with
  its name (a timer or a backup job that broke, not only the services you
  listed). `ignore_failed_units: ["backup-*.service"]` leaves some out;
  `failed_units: false` turns it off.
- **Updates** (Debian, Ubuntu): pending packages, from a simulated
  `apt-get upgrade` once an hour (nothing is installed, apt's lists are
  only read). Security updates make it a WARNING. `updates: false` turns it
  off.
- **Certificate files**: days left on `/etc/letsencrypt/live/*/cert.pem`,
  one check per domain (WARNING at 21 days, CRITICAL at 7:
  `thresholds: cert_days: {warn: 21, crit: 7}`). Other files with
  `cert_files: ["/etc/ssl/shop/*.pem"]`; `cert_files: []` turns it off.
  Certbot keeps `live/` root-only on some systems: the agent then skips it
  quietly with the default, and reports it when the paths are yours.
- **Agent version**: the console warns when an agent is older than itself.

## Console

Run `argus.exe`. It opens as a wide, low bar at the top of the screen: a
status table with one row per problem, coloured by state (black DOWN, red
CRITICAL, yellow WARNING, orange UNKNOWN), with host, service, status, last
check, duration in that state, attempt (soft/hard, as in Nagios) and the
status information. Rows waiting for confirmation are drawn dimmer.

- The height follows the rows: with no problems only the toolbar is left
  (it says "All N hosts OK"), and the window grows as problems appear, up to
  half the screen, then scrolls. Only the width can be resized.
- **Problems / All checks** switches between the problems only and every
  check of every host (OK rows are plain).
- **Acknowledge**: right-click a problem → Acknowledge this problem (or all
  the host's problems). The row stays, faded and marked "Acknowledged", no
  longer counts in the toolbar and the tray icon, and notifies again only
  if it gets worse; it ends by itself once the check recovers.
- **Maintenance**: right-click → Maintenance for 1 hour, 4 hours or until
  tomorrow 08:00. The host's rows fade and nothing is notified; when the
  window ends, whatever is still wrong is notified once. End maintenance
  closes it early. Like the history, acknowledgements and maintenance
  windows live in memory only and are gone when the console exits.
- **Group**: an optional label per host ("customers", "office"), shown
  dimmed before the name; sorting by Host sorts by group first.
- **Filter**: just type in the window: the rows narrow to those containing
  the text in group, host, service or status information. Backspace edits,
  Esc or a click on the filter pill clears it.
- **Trend**: measured checks (response times, ping, CPU, memory, disks)
  draw their last 60 values as a small line at the end of the row.
- **Notifications…** (tray or right-click menu) also sends every
  notification to a **Telegram** chat through your bot (token from
  @BotFather, kept encrypted with DPAPI) and/or a **webhook** (a JSON POST
  with `title`, `body`, `level` = problem/recovery/info, `host`, `time`).
  **Send a test** checks the settings. Muted means muted everywhere.

- **History** (Ctrl+H, or Incident history in the tray menu) lists the
  incidents since the console started: every confirmed problem with host,
  check, worst state, when it started and ended (or "ongoing"), how long it
  lasted and the last status information. Ongoing incidents keep the row
  colours, finished ones are plain. A red dot on the tab means something is
  still going on. The history is kept in memory only, never written to disk:
  it is empty at every start and gone at exit. It keeps the last 1000
  incidents; right-click → Clear finished incidents empties it.
- Click a column header to sort by it, again to reverse, a third time to go
  back to the default order (worst first).
- Double-click a row to recheck that host; right-click it to recheck, edit,
  pause or remove the host. **+ Add** and **Recheck all** (F5) are in
  the toolbar.

- Always on top: the window is topmost and re-asserts it every 1.5 s while it
  is visible and not minimized.
- Closing the window keeps argus running in the notification area; Exit is in
  the tray menu, with Mute notifications and Start with Windows.
- Alerts follow Nagios soft/hard states: a change is notified after
  `attempts` consecutive polls agree (default 2, rechecking every
  `retry_seconds` while it is being confirmed), so a single blip never pops up.
- Notifications are Windows toasts under the name "Argus". Clicking one (as
  a popup or later in the notification center) brings the window back, even
  from minimized, and opens that host's card. This works through a
  `argus://` link that argus registers for the current user at every start;
  if argus is not running, the click starts it. With Do Not Disturb on,
  Windows keeps the toasts in the notification center without showing them.
- Settings are in `%APPDATA%\argus\config.json` (`ARGUS_HOME` overrides the
  folder); tokens are encrypted with DPAPI for the current Windows user.

## Websites and services (no agent)

**+ Add** → **Website or service** checks something from the console itself,
with nothing installed on the server. What to check decides the checks:

| You write | Checks |
|---|---|
| `https://shop.example.com/` | **HTTP** status (4xx/5xx is CRITICAL, up to 5 redirects followed), **Response time** (time to the first byte, with the connect time), **Certificate** (trusted for the name, days to expiry, issuer, TLS version) and, if given, **Content**: text the page must contain |
| `http://intranet.local:8080/health` | the same, without the certificate |
| `mail.example.com:25` | **Port 25**: open, and how long the connection took |
| `tls://mail.example.com:465` | the port, then the **Certificate** of any TLS service (SMTPS, IMAPS, LDAPS…) |
| `smtp://mail.example.com` (`:587` too), `imap://…`, `pop3://…` | the port, then **STARTTLS** and its **Certificate**: what most mail servers use. A server that does not offer STARTTLS is CRITICAL (mail would travel unencrypted) |
| `example.com` or `192.0.2.7` | **Ping**: 4 echoes, average and worst round trip, loss (IPv4; no administrator rights needed) |

Web pages, TLS and mail targets also get **Domain**: days left on the
domain's registration, asked to the registry (RDAP, or whois for registries
without it, as `.it`) twice a day in the background. WARNING under 30 days,
CRITICAL under 7. The check appears once the registry has answered; a
registry that publishes no date gives no check rather than an error.

For web pages the dialog also takes:

- **Text it must not contain**, such as `Error establishing a database
  connection`: the page answers 200 but is broken.
- **Expected HTTP status**: `301`, `200-299,304`. When set, redirects are
  not followed, so a redirect can be the expected answer.
- **Slow after, ms**: `3000/8000` overrides the response time thresholds
  for this entry (a slow site by nature).

A name that does not resolve, a refused or silent port, a page that does not
answer or a host that does not reply to ping is DOWN, like an agent that
cannot be reached. Every check goes through the same soft/hard confirmation
and notifications as the agent's checks. An untrusted or expired certificate
is reported by the Certificate check while the page itself is still checked.

Thresholds are in `config.json` under `probe_thresholds` (defaults shown):

```json
"probe_thresholds": {
  "slow_warn_ms": 1500, "slow_crit_ms": 5000,
  "cert_warn_days": 21, "cert_crit_days": 7,
  "ping_warn_ms": 150, "ping_crit_ms": 500,
  "domain_warn_days": 30, "domain_crit_days": 7
}
```

The checks run from the PC where the console runs: they see a service as the
internet (or your LAN) sees it from there.

## Security

The agent is meant to face the internet, so it assumes every packet is hostile.
Its only job is to hand out a read-only report: there is no endpoint that
accepts input, runs a command or changes a setting.

**Console keys.** Every console creates its own client certificate (ECDSA
P-256) on first start; its key is the SHA-256 of that certificate. An agent
with `consoles:` set asks every client for a certificate and fails the TLS
handshake unless it is one of the listed ones, so a stranger never reaches the
HTTP code, even from an address you could not predict and even holding the
token. A missing or unknown certificate counts as a failed attempt.

**Before TLS.** Addresses outside `allow:` (when set), and sources blocked
after 10 failed attempts, are reset as soon as they connect, before any
handshake, so they never reach the TLS or HTTP code and learn nothing (not
even the certificate). At most 128 connections are open at once,
8 per address; extra ones are reset. Logs about dropped connections are rate
limited so a flood cannot fill the disk.

**TLS.** TLS 1.3 only, HTTP/1.1 only (HTTP/2 is off: less code exposed).
The certificate is self-signed with the generic name `argus-agent`, so it does
not reveal the server's host name. The console pins its SHA-256 fingerprint:
given in the dialog, or trusted on first contact and then enforced.

**Authentication first.** Every request is checked for the bearer token
before anything else, so without it every path and method gets the same 401
and nothing can be probed. The token (at least 32 characters) is compared in
constant time; 10 failures (unknown certificate or bad token) in 10 minutes
block the source (the whole /64 for
IPv6, so rotating addresses does not help) and each failure waits 300 ms.
Headers are capped at 4 KB, and slow or idle clients are cut off by timeouts
(5 s for headers, 10 s per request, 60 s idle).

**Files.** `/etc/argus` is `root:argus 0750`, the config (token) and the
private key are `root:argus 0640`: the service can read them and cannot change
them. The agent refuses to start if either is readable by other users or
writable by the group. New files are created exclusively, never over an
existing one.

**Sandbox.** The systemd unit runs as the `argus` user with no capabilities,
`NoNewPrivileges`, a read-only system (`ProtectSystem=strict`), private `/tmp`
and devices, protected kernel and cgroups, only IP and Unix sockets, a system
call filter, and caps on tasks (64), memory (256 MB) and open files.
`systemd-analyze security argus-agent` scores it 1.6 (OK).

**Commands.** Plugins run without a shell, with a timeout and an output cap,
as `argus`, and only on the agent's own timer: polling never triggers them.
Keep plugin binaries owned by root. A plugin that needs a privilege (for
example `check_icmp` needs `CAP_NET_RAW`) gets it through a drop-in, on
purpose:

```sh
sudo systemctl edit argus-agent
#   [Service]
#   AmbientCapabilities=CAP_NET_RAW
#   CapabilityBoundingSet=CAP_NET_RAW
```

**Console.** Tokens and the console's private key are stored encrypted with
Windows DPAPI, tied to the Windows user.

Tested in a lab with real systemd: with `consoles:` set and no allow list, a
client without a listed certificate fails the handshake even with the right
token, after 10 tries it is reset before TLS, and listed consoles keep
working; an address outside the allow list gets a reset before TLS; TLS 1.2 is refused; HTTP/2 falls back to HTTP/1.1; `/`,
`/admin`, `/../../etc/passwd` and `POST` all get 401 without the token; the
10th failure gets 429 (and so does the right one while blocked); 20
connections from one address keep 8 open; `govulncheck` finds nothing.

## License

MIT, see [LICENSE](LICENSE).

// Command argus-agent runs on a Linux server and answers the argus console.
//
//	argus-agent                 run (what the systemd unit does)
//	argus-agent --init          create config, certificate and systemd unit
//	argus-agent --add-console K authorise a console by the key it shows
//	argus-agent --check         print one report and exit
//	argus-agent --fingerprint   print the certificate fingerprint
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"argus/internal/agent"
	"argus/internal/proto"
)

func main() {
	var (
		cfgPath     = flag.String("config", agent.DefaultConfigPath, "configuration file")
		doInit      = flag.Bool("init", false, "create config, certificate and systemd unit, then start the service")
		doCheck     = flag.Bool("check", false, "collect once, print the checks and exit")
		fingerprint = flag.Bool("fingerprint", false, "print the certificate fingerprint and exit")
		version     = flag.Bool("version", false, "print the version and exit")
		allow       = flag.String("allow", "", "with --init: comma-separated addresses or networks allowed to connect (the console's public IP)")
		consoles    = flag.String("console", "", "with --init: comma-separated console keys (the console shows its key under Copy console key)")
		addConsole  = flag.String("add-console", "", "authorise a console key in the existing config and restart the service")
	)
	flag.Parse()

	var err error
	switch {
	case *version:
		fmt.Println("argus-agent", agent.Version)
	case *doInit:
		err = runInit(*cfgPath, *allow, *consoles)
	case *addConsole != "":
		err = runAddConsole(*cfgPath, *addConsole)
	case *fingerprint:
		err = printFingerprint(*cfgPath)
	case *doCheck:
		err = runCheck(*cfgPath)
	default:
		err = run(*cfgPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "argus-agent:", err)
		os.Exit(1)
	}
}

func run(cfgPath string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	// The config holds the token and the commands; the key proves identity.
	// Refuse to run if either could be read or changed by other users.
	if err := agent.CheckPrivate(cfgPath); err != nil {
		return err
	}
	if _, err := os.Stat(cfg.Cert); errors.Is(err, fs.ErrNotExist) {
		if err := agent.GenerateCert(cfg.Cert, cfg.Key); err != nil {
			return fmt.Errorf("creating certificate: %w", err)
		}
		log.Info("created a new certificate", "cert", cfg.Cert)
	}
	if err := agent.CheckPrivate(cfg.Key); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	col := agent.NewCollector(cfg, log)
	go col.Run(ctx)
	return agent.NewServer(cfg, col, log).ListenAndServe(ctx)
}

func runCheck(cfgPath string) error {
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	col := agent.NewCollector(cfg, slog.Default())
	ctx := context.Background()
	col.Collect(ctx) // first pass primes the CPU and network counters
	sleepSecond()
	r := col.Collect(ctx)
	fmt.Printf("%s  %s  kernel %s\n\n", r.Hostname, r.OS, r.Kernel)
	for _, c := range r.Checks {
		fmt.Printf("%-9s %-22s %s\n", c.State, c.Name, c.Summary)
	}
	fmt.Printf("\noverall: %s\n", r.Worst())
	return nil
}

func printFingerprint(cfgPath string) error {
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	fp, err := agent.CertFingerprint(cfg.Cert)
	if err != nil {
		return err
	}
	fmt.Println(fp)
	return nil
}

const configTemplate = `# argus-agent configuration. Restart the service after editing:
#   systemctl restart argus-agent

listen: ":%d"

# Consoles send this as a bearer token. Keep it secret.
token: "%s"

# Console keys (SHA-256 of each console's client certificate). When set,
# a client without one of these certificates fails the TLS handshake, from
# any address: the right choice when the console has no fixed IP. Add one
# with: argus-agent --add-console <key>
consoles: %s

# Networks allowed to connect (addresses or CIDR), checked before TLS.
# Empty allows any address. Use it when the console has a fixed IP or a VPN,
# e.g. ["203.0.113.7", "10.8.0.0/24"].
allow: %s

cert: %s
key: %s

# How often the checks run. The console reads the latest result.
interval: 10s

# A value at or above warn is WARNING, at or above crit is CRITICAL.
thresholds:
  cpu:    { warn: 85, crit: 95 }   # percent busy
  load:   { warn: 1.5, crit: 3 }   # 5-minute load per core
  memory: { warn: 85, crit: 95 }   # percent used
  swap:   { warn: 50, crit: 80 }
  disk:   { warn: 85, crit: 95 }   # percent used, every local filesystem
  inodes: { warn: 85, crit: 95 }

# Mount points to leave out of the disk checks.
ignore_mounts: []

# systemd units that must be active.
services: []
#  - nginx
#  - mysql

# Nagios-compatible plugins: exit 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.
# The command runs without a shell, as the argus user.
commands: []
#  - name: HTTP
#    command: ["/usr/lib/nagios/plugins/check_http", "-H", "localhost"]
#    timeout: 10s
`

// unitTemplate runs the agent as an unprivileged user in a tight sandbox:
// no capabilities, read-only system, no new privileges, only the system calls
// and socket families a network service needs, and bounded resources. A
// Nagios plugin that needs more (check_icmp wants CAP_NET_RAW, for one)
// needs a drop-in override, on purpose.
const unitTemplate = `[Unit]
Description=argus monitoring agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s --config %s
User=argus
Group=argus
Restart=on-failure
RestartSec=5
UMask=0077

NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM

TasksMax=64
MemoryMax=256M
LimitNOFILE=1024

[Install]
WantedBy=multi-user.target
`

const unitPath = "/etc/systemd/system/argus-agent.service"

// parseConsoles validates comma-separated console keys and returns them
// quoted for YAML.
func parseConsoles(list string) ([]string, error) {
	var out []string
	for _, k := range strings.Split(list, ",") {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		fp, err := agent.NormalizeFingerprint(k)
		if err != nil {
			return nil, fmt.Errorf("console key %q: %w", k, err)
		}
		out = append(out, fp)
	}
	return out, nil
}

func yamlList(items []string) string {
	q := make([]string, len(items))
	for i, it := range items {
		q[i] = strconv.Quote(it)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// runAddConsole adds a console key to the consoles: line of the config,
// keeping the rest of the file (and its owner and mode) as it is.
func runAddConsole(cfgPath, key string) error {
	keys, err := parseConsoles(key)
	if err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	have := cfg.Consoles
	for _, k := range keys {
		if !cfg.ConsoleAllowed(k) {
			have = append(have, k)
		}
	}
	if len(have) == len(cfg.Consoles) {
		fmt.Println("this console is already authorised")
		return nil
	}
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	line := "consoles: " + yamlList(have)
	lines := strings.Split(string(b), "\n")
	found := false
	for i, l := range lines {
		if strings.HasPrefix(l, "consoles:") {
			if rest := strings.TrimSpace(strings.TrimPrefix(l, "consoles:")); rest == "" {
				return fmt.Errorf("%s lists consoles over several lines: add the key there by hand", cfgPath)
			}
			lines[i], found = line, true
		}
	}
	if !found {
		lines = append(lines, "", "# Console keys; see argus-agent --help.", line, "")
	}
	out := strings.Join(lines, "\n")
	if _, err := agent.ParseConfig([]byte(out)); err != nil {
		return fmt.Errorf("the edited config would not load: %w", err)
	}
	// Truncating in place keeps the file's owner and mode.
	f, err := os.OpenFile(cfgPath, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(out)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	fmt.Printf("authorised the console in %s (%d console(s) now)\n", cfgPath, len(have))
	if os.Geteuid() == 0 {
		if _, err := exec.LookPath("systemctl"); err == nil {
			if out, err := exec.Command("systemctl", "try-restart", "argus-agent").CombinedOutput(); err != nil {
				return fmt.Errorf("systemctl try-restart argus-agent: %v: %s", err, strings.TrimSpace(string(out)))
			}
			fmt.Println("restarted argus-agent: from now on only listed consoles can connect")
			return nil
		}
	}
	fmt.Println("restart the agent to apply it")
	return nil
}

func runInit(cfgPath, allow, consoles string) error {
	if os.Geteuid() != 0 {
		return errors.New("--init needs root")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	var allowList []string
	for _, a := range strings.Split(allow, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if _, err := netip.ParsePrefix(a); err != nil {
			if _, err := netip.ParseAddr(a); err != nil {
				return fmt.Errorf("--allow %q: not an address or network", a)
			}
		}
		allowList = append(allowList, strconv.Quote(a))
	}
	consoleKeys, err := parseConsoles(consoles)
	if err != nil {
		return err
	}
	dir := filepath.Dir(cfgPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}

	if _, err := exec.LookPath("useradd"); err == nil {
		if err := exec.Command("id", "-u", "argus").Run(); err != nil {
			out, err := exec.Command("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
				"--shell", "/usr/sbin/nologin", "argus").CombinedOutput()
			if err != nil {
				return fmt.Errorf("useradd: %v: %s", err, strings.TrimSpace(string(out)))
			}
			fmt.Println("created system user argus")
		}
	}

	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")
	if _, err := os.Stat(cfgPath); errors.Is(err, fs.ErrNotExist) {
		body := fmt.Sprintf(configTemplate, proto.DefaultPort, agent.NewToken(), yamlList(consoleKeys), "["+strings.Join(allowList, ", ")+"]", certPath, keyPath)
		f, err := os.OpenFile(cfgPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err != nil {
			return err
		}
		_, err = f.WriteString(body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		fmt.Println("wrote", cfgPath)
	} else {
		fmt.Println("kept existing", cfgPath)
	}
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.Cert); errors.Is(err, fs.ErrNotExist) {
		if err := agent.GenerateCert(cfg.Cert, cfg.Key); err != nil {
			return err
		}
		fmt.Println("wrote", cfg.Cert, "and", cfg.Key)
	}
	// The service runs as argus: it may read the config and the key, nobody
	// else may read them, and only root may change them.
	grp, err := user.LookupGroup("argus")
	if err != nil {
		return fmt.Errorf("group argus: %w", err)
	}
	gid, _ := strconv.Atoi(grp.Gid)
	for _, p := range []string{dir, cfgPath, cfg.Key} {
		if err := os.Lchown(p, 0, gid); err != nil {
			return err
		}
		mode := os.FileMode(0o640)
		if p == dir {
			mode = 0o750
		}
		if err := os.Chmod(p, mode); err != nil {
			return err
		}
	}

	unit := fmt.Sprintf(unitTemplate, exe, cfgPath)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "argus-agent"}, {"restart", "argus-agent"}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	fp, err := agent.CertFingerprint(cfg.Cert)
	if err != nil {
		return err
	}
	fmt.Printf(`
argus-agent is running. In the argus console add this host with:

  Address      %s:%s
  Token        %s
  Fingerprint  %s

`, hostnameOr("this-server"), portOf(cfg.Listen), cfg.Token, fp)
	if cfg.ConsolesRequired() {
		fmt.Printf("\nOnly the %d listed console(s) can connect, from any address.\n", len(cfg.Consoles))
	}
	if len(cfg.Allow) == 0 && !cfg.ConsolesRequired() {
		fmt.Print(`
WARNING: no console key and no allow list, so anyone on the internet can
reach the agent's HTTP layer and try the token. In the console, right-click
the list and choose "Copy console key", then run here:

  sudo argus-agent --add-console <key>
`)
	}
	return nil
}

func hostnameOr(def string) string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return def
}

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i+1:]
	}
	return listen
}

func sleepSecond() { time.Sleep(time.Second) }

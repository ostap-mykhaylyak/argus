//go:build windows

package probe

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"argus/internal/proto"
)

// ICMP through iphlpapi needs no administrator rights, unlike a raw socket.
var (
	iphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	pIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	pIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	pIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
)

// icmpEchoReply is ICMP_ECHO_REPLY (64-bit layout).
type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       struct {
		TTL, Tos, Flags, OptionsSize uint8
		OptionsData                  uintptr
	}
}

const (
	pingCount   = 4
	pingTimeout = 1000 // ms per echo
)

func runPing(ctx context.Context, t Target, addrs []string, th Thresholds, rep *proto.Report) error {
	var ip4 net.IP
	for _, a := range addrs {
		if ip := net.ParseIP(a).To4(); ip != nil {
			ip4 = ip
			break
		}
	}
	if ip4 == nil {
		rep.Checks = append(rep.Checks, proto.Check{ID: "ping", Name: "Ping", State: proto.Unknown,
			Summary: "ping works over IPv4 only and " + t.Host + " has no IPv4 address; check a port instead"})
		return nil
	}
	h, _, err := pIcmpCreateFile.Call()
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return fmt.Errorf("IcmpCreateFile: %w", err)
	}
	defer pIcmpCloseHandle.Call(h)

	dst := binary.LittleEndian.Uint32(ip4) // IPAddr is in network byte order in memory
	payload := []byte("argus-ping-argus-ping-argus-ping")
	reply := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+len(payload)+64)
	var got int
	var total, worst time.Duration
	for i := range pingCount {
		if ctx.Err() != nil {
			break
		}
		if i > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		n, _, _ := pIcmpSendEcho.Call(h, uintptr(dst), uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), pingTimeout)
		r := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
		if n == 0 || r.Status != 0 {
			continue
		}
		got++
		rtt := time.Duration(r.RoundTripTime) * time.Millisecond
		total += rtt
		worst = max(worst, rtt)
	}
	if got == 0 {
		return &Unreachable{Reason: fmt.Sprintf("no reply to ping from %s (%s)", t.Host, ip4)}
	}
	avg := total / time.Duration(got)
	c := timeCheck("ping", "Ping", avg, th.PingWarnMs, th.PingCritMs)
	loss := (pingCount - got) * 100 / pingCount
	c.Summary = fmt.Sprintf("%d ms average, %d ms worst, %d%% lost (%s)", avg.Milliseconds(), worst.Milliseconds(), loss, ip4)
	switch {
	case loss >= 50:
		c.State = proto.Critical
	case loss > 0 && c.State == proto.OK:
		c.State = proto.Warning
	}
	rep.Checks = append(rep.Checks, c)
	return nil
}

//go:build windows

// Command argus is the Windows console: a native, always-on-top window that
// polls argus-agent on Linux servers and raises Windows notifications.
//
//	argus          open the window
//	argus --tray   start in the notification area (used at logon)
package main

import (
	"flag"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"argus/internal/monitor"
)

// instance names the single-instance lock. Test builds set another one
// (-ldflags "-X main.instance=argus-dev") to run beside an installed console.
var instance = defaultInstance

const defaultInstance = "argus-console"

func init() {
	// Win32 windows belong to the thread that created them.
	runtime.LockOSThread()
}

func main() {
	tray := flag.Bool("tray", false, "start hidden in the notification area")
	open := flag.String("open", "", "argus:// link from a notification: show the window on that host")
	flag.Parse()
	hostID, fromLink := hostFromURL(*open)

	// One console per user: a second start brings the first one forward.
	mutexName := utf16p(`Local\` + instance)
	_, _, err := pCreateMutexW.Call(0, 0, ptr(mutexName))
	if err == windows.Errno(errorAlreadyExists) {
		if h, _, _ := pFindWindowW.Call(ptr(utf16p(mainClass)), 0); h != 0 {
			sendOpen(h, hostID)
		}
		return
	}

	pSetProcessDpiAwarenessContext.Call(^uintptr(3)) // PER_MONITOR_AWARE_V2 (-4)
	enableDarkMenus()
	if err := startGDIPlus(); err != nil {
		fatal("GDI+ failed to start: " + err.Error())
	}

	settings, err := monitor.LoadSettings()
	a := &app{settings: settings}
	theApp = a
	if cerr := a.create(*tray && !fromLink); cerr != nil {
		fatal(cerr.Error())
	}
	if err != nil {
		messageBox(a.hwnd, "The settings file could not be read, so Argus starts empty and will not overwrite it until you change something.\n\n"+err.Error(), "Argus", mbIconWarning|mbTopmost)
	}
	a.mon = monitor.New(a.settings, monitor.Callbacks{
		Changed: a.onChanged,
		Events:  a.onEvents,
		Pinned:  a.onPinned,
	})
	if id, err := monitor.LoadIdentity(); err != nil {
		logf("console certificate: %v", err)
	} else {
		a.identity = id
		a.mon.Identity = id
	}
	a.mon.SetHosts(a.settings.Hosts)
	a.refresh()
	// A side build (tests) leaves the argus:// links to the real console.
	if instance == defaultInstance {
		if err := registerProtocol(); err != nil {
			logf("registering argus:// links: %v", err)
		}
	}
	if fromLink {
		a.focusHost(hostID)
	}

	var m msg
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if d := curDialog; d != nil && d.hwnd != 0 {
			if ok, _, _ := pIsDialogMessageW.Call(d.hwnd, uintptr(unsafe.Pointer(&m))); ok != 0 {
				continue
			}
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

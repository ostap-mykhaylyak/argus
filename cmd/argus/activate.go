//go:build windows

package main

import (
	"os"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Clicking a toast opens argus://show/<host id>. Windows runs
// `argus.exe --open <url>`; that second process hands the URL to the running
// console with WM_COPYDATA and exits. The URL is the only input it accepts,
// and all it can do is bring the window forward on one host.

const (
	protocol    = "argus"
	wmCopyData  = 0x004A
	copyDataTag = 0x41524753 // "ARGS"
)

var hostIDPattern = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

type copyDataStruct struct {
	Data  uintptr
	Size  uint32
	Bytes uintptr
}

// registerProtocol points argus:// at this executable, for the current user.
func registerProtocol() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+protocol, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue("", "URL:Argus"); err != nil {
		return err
	}
	if err := k.SetStringValue("URL Protocol", ""); err != nil {
		return err
	}
	cmd, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+protocol+`\shell\open\command`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer cmd.Close()
	return cmd.SetStringValue("", `"`+exe+`" --open "%1"`)
}

// showURL is the toast's launch target for a host ("" for the window only).
func showURL(hostID string) string {
	if !hostIDPattern.MatchString(hostID) {
		return protocol + "://show"
	}
	return protocol + "://show/" + hostID
}

// hostFromURL returns the host id in a argus:// URL; ok is false for
// anything that is not one of ours.
func hostFromURL(u string) (id string, ok bool) {
	rest, found := strings.CutPrefix(strings.ToLower(strings.TrimSpace(u)), protocol+"://show")
	if !found {
		return "", false
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return "", true
	}
	if !hostIDPattern.MatchString(rest) {
		return "", true // still a show request; ignore the junk
	}
	return rest, true
}

// sendOpen passes a host id to the running console. The empty string just
// shows the window.
func sendOpen(hwnd uintptr, hostID string) {
	b := []byte(hostID)
	cds := copyDataStruct{Data: copyDataTag, Size: uint32(len(b))}
	if len(b) > 0 {
		cds.Bytes = uintptr(unsafe.Pointer(&b[0]))
	}
	// The running console may only take focus if we let it.
	var pid uint32
	windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid)
	pAllowSetForegroundWindow.Call(uintptr(pid))
	sendMessage(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))
}

var pAllowSetForegroundWindow = user32.NewProc("AllowSetForegroundWindow")

// readOpen decodes a WM_COPYDATA from sendOpen.
func readOpen(lp uintptr) (string, bool) {
	cds := fromLParam[copyDataStruct](lp)
	if cds.Data != copyDataTag || cds.Size > 64 {
		return "", false
	}
	if cds.Size == 0 {
		return "", true
	}
	b := unsafe.Slice(*(**byte)(unsafe.Pointer(&cds.Bytes)), cds.Size)
	id := string(b)
	if !hostIDPattern.MatchString(id) {
		return "", true
	}
	return id, true
}

// focusHost shows the window and selects the host's worst row, switching
// to All checks when the host has no problem rows.
func (a *app) focusHost(id string) {
	a.show()
	if id == "" {
		return
	}
	a.history = false // a notification points at a check, not an incident
	a.filter = ""
	a.refresh()
	find := func() int {
		for i, r := range a.buildRows() {
			if r.hostID == id {
				return i
			}
		}
		return -1
	}
	i := find()
	if i < 0 && !a.settings.ShowAll {
		a.settings.ShowAll = true
		i = find()
	}
	if i < 0 {
		return
	}
	rows := a.buildRows()
	a.selected = rows[i].key2()
	rh := a.s(rowH)
	view := clientRect(a.hwnd).h() - a.listTop()
	a.contentH = int32(len(rows)) * rh
	if y := int32(i) * rh; y < a.scroll || y+rh > a.scroll+view {
		a.scroll = y - view/3
	}
	a.clampScroll()
	invalidate(a.hwnd)
}

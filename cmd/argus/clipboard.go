//go:build windows

package main

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	pOpenClipboard    = user32.NewProc("OpenClipboard")
	pCloseClipboard   = user32.NewProc("CloseClipboard")
	pEmptyClipboard   = user32.NewProc("EmptyClipboard")
	pSetClipboardData = user32.NewProc("SetClipboardData")
	pGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	pGlobalLock       = kernel32.NewProc("GlobalLock")
	pGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	pGlobalFree       = kernel32.NewProc("GlobalFree")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// copyText puts s on the clipboard as Unicode text.
func copyText(owner uintptr, s string) error {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return err
	}
	if r, _, err := pOpenClipboard.Call(owner); r == 0 {
		return err
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	size := uintptr(len(u) * 2)
	h, _, err := pGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return err
	}
	p, _, err := pGlobalLock.Call(h)
	if p == 0 {
		pGlobalFree.Call(h)
		return err
	}
	copy(unsafe.Slice(fromLParam[uint16](p), len(u)), u)
	pGlobalUnlock.Call(h)
	if r, _, _ := pSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		pGlobalFree.Call(h) // ownership passes to the system only on success
		return errors.New("SetClipboardData failed")
	}
	return nil
}

// copyConsoleKey copies this console's key and explains where it goes.
func (a *app) copyConsoleKey() {
	// Own the message by the dialog when it is open, or it opens behind it.
	owner := a.hwnd
	if d := curDialog; d != nil && d.hwnd != 0 {
		owner = d.hwnd
	}
	if a.identity == nil {
		messageBox(owner, "This console has no key: its certificate could not be created. See argus.log.", "Argus", mbIconWarning|mbTopmost)
		return
	}
	if err := copyText(owner, a.identity.Key); err != nil {
		messageBox(owner, "Could not copy to the clipboard:\n"+err.Error()+"\n\nThe key is:\n"+a.identity.Key, "Argus", mbIconWarning|mbTopmost)
		return
	}
	messageBox(owner, "This console's key is on the clipboard:\n\n"+a.identity.Key+
		"\n\nAuthorise it on each server, so the agent accepts this console from any address and refuses every other client:\n\n"+
		"  new server:        sudo argus-agent --init --console <key>\n"+
		"  installed server:  sudo argus-agent --add-console <key>\n\n"+
		"Every PC running Argus has its own key: authorise each one.", "Console key", mbIconInfo|mbTopmost)
}

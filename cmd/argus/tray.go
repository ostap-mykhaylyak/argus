//go:build windows

package main

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetVersion = 4

	nifMessage = 0x01
	nifIcon    = 0x02
	nifTip     = 0x04
	nifInfo    = 0x10
	nifShowTip = 0x80

	niifInfo    = 0x01
	niifWarning = 0x02
	niifError   = 0x03
	niifNoSound = 0x10

	ninSelect           = wmUser + 0
	ninKeySelect        = wmUser + 1
	ninBalloonUserClick = wmUser + 5

	trayID = 1
)

type notifyIconData struct {
	Size            uint32
	Hwnd            uintptr
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            uintptr
	Tip             [128]uint16
	State           uint32
	StateMask       uint32
	Info            [256]uint16
	Version         uint32 // union with uTimeout
	InfoTitle       [64]uint16
	InfoFlags       uint32
	GUIDItem        windows.GUID
	BalloonIcon     uintptr
}

// tray is the notification-area icon. Its balloons are what Windows 10 and 11
// show as toast notifications, in the Action Center too.
type tray struct {
	hwnd  uintptr
	icon  uintptr
	tip   string
	added bool
}

func (t *tray) data(flags uint32) *notifyIconData {
	d := &notifyIconData{Hwnd: t.hwnd, ID: trayID, Flags: flags}
	d.Size = uint32(unsafe.Sizeof(*d))
	return d
}

func copyUTF16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

func (t *tray) add() {
	d := t.data(nifMessage | nifIcon | nifTip | nifShowTip)
	d.CallbackMessage = wmAppTray
	d.Icon = t.icon
	copyUTF16(d.Tip[:], t.tip)
	r, _, err := pShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(d)))
	t.added = r != 0
	if !t.added {
		logf("tray icon not added: %v", err)
	}
	v := t.data(0)
	v.Version = 4 // NOTIFYICON_VERSION_4
	pShellNotifyIconW.Call(nimSetVersion, uintptr(unsafe.Pointer(v)))
}

func (t *tray) update(icon uintptr, tip string) {
	t.icon, t.tip = icon, tip
	if !t.added {
		return
	}
	d := t.data(nifIcon | nifTip | nifShowTip)
	d.Icon = icon
	copyUTF16(d.Tip[:], tip)
	pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(d)))
}

func (t *tray) notify(title, body string, level uint32) error {
	if !t.added {
		return errors.New("tray icon not added")
	}
	d := t.data(nifInfo)
	copyUTF16(d.InfoTitle[:], title)
	copyUTF16(d.Info[:], body)
	d.InfoFlags = level
	if r, _, err := pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(d))); r == 0 {
		return fmt.Errorf("Shell_NotifyIcon: %w", err)
	}
	return nil
}

func (t *tray) remove() {
	if t.added {
		pShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(t.data(0))))
		t.added = false
	}
}

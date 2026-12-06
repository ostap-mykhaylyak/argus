//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"argus/internal/monitor"
)

const (
	dialogClass = "ArgusHostDialog"

	idName        = 11
	idAddress     = 12
	idToken       = 13
	idFingerprint = 14
	idCopyKey     = 15
)

type field struct {
	id       int
	label    string
	hint     string
	password bool
	hwnd     uintptr
	box      rect // client coordinates of the drawn field
}

type hostDialog struct {
	app     *app
	hwnd    uintptr
	editing *monitor.Host
	fields  []*field
	focused int
	errText string

	titleFont, labelFont, editFont, hintFont uintptr
	fieldBrush                               uintptr
	buf                                      backBuffer
}

var (
	curDialog         *hostDialog
	dialogClassDone   bool
	dialogProcPointer = windows.NewCallback(dialogProc)
)

func (d *hostDialog) s(v float64) int32 { return d.app.s(v) }

func newHostDialog(a *app, h *monitor.Host) (*hostDialog, error) {
	d := &hostDialog{app: a, editing: h}
	fpHint := "Leave empty to trust the certificate the agent shows on first contact."
	if h != nil && h.Fingerprint != "" {
		fpHint = "Pinned. Clear it only if the agent was reinstalled on purpose."
	}
	d.fields = []*field{
		{id: idName, label: "Name", hint: "Shown in the list and in notifications."},
		{id: idAddress, label: "Address", hint: "Host name or IP; port 7979 if not given."},
		{id: idToken, label: "Token", password: true, hint: "From /etc/argus/agent.yaml on the server."},
		{id: idFingerprint, label: "Certificate fingerprint (optional)", hint: fpHint},
	}

	if !dialogClassDone {
		cursor, _, _ := pLoadCursorW.Call(0, idcArrow)
		wc := wndClassEx{
			WndProc:   dialogProcPointer,
			Instance:  moduleHandle(),
			Icon:      a.appIcon,
			IconSm:    a.appIconSm,
			Cursor:    cursor,
			ClassName: utf16p(dialogClass),
		}
		wc.Size = uint32(unsafe.Sizeof(wc))
		if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			return nil, fmt.Errorf("RegisterClassEx: %w", err)
		}
		dialogClassDone = true
	}

	d.titleFont = newFont(13, 600, a.dpi)
	d.labelFont = newFont(9, 600, a.dpi)
	d.editFont = newFont(10, 400, a.dpi)
	d.hintFont = newFont(8.5, 400, a.dpi)
	b, _, _ := pCreateSolidBrush.Call(uintptr(colField.ref()))
	d.fieldBrush = b

	cw, ch := d.s(440), d.layout()
	style := uintptr(wsCaption | wsSysMenu | wsClipChildren)
	exStyle := uintptr(wsExTopmost | wsExDlgModalFrame | wsExControlParent)
	wr := rect{0, 0, cw, ch}
	pAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&wr)), style, 0, exStyle, uintptr(a.dpi))
	mr := windowRect(a.hwnd)
	x := mr.Left + (mr.w()-wr.w())/2
	y := mr.Top + max((mr.h()-wr.h())/3, 0)
	wa := workArea()
	x = max(wa.Left, min(x, wa.Right-wr.w()))
	y = max(wa.Top, min(y, wa.Bottom-wr.h()))

	title := "Add host"
	if h != nil {
		title = "Edit host"
	}
	curDialog = d
	hwnd, _, err := pCreateWindowExW.Call(exStyle, ptr(utf16p(dialogClass)), ptr(utf16p(title)), style,
		uintptr(x), uintptr(y), uintptr(wr.w()), uintptr(wr.h()), a.hwnd, 0, moduleHandle(), 0)
	if hwnd == 0 {
		curDialog = nil
		return nil, fmt.Errorf("CreateWindowEx: %w", err)
	}
	d.hwnd = hwnd
	darkFrame(hwnd, colBg)

	for _, fl := range d.fields {
		style := uintptr(wsChild | wsVisible | wsTabStop | esAutoHScroll)
		if fl.password {
			style |= esPassword
		}
		lineH := d.s(20)
		e, _, _ := pCreateWindowExW.Call(0, ptr(utf16p("EDIT")), 0, style,
			uintptr(fl.box.Left+d.s(10)), uintptr(fl.box.Top+(fl.box.h()-lineH)/2),
			uintptr(fl.box.w()-d.s(20)), uintptr(lineH), hwnd, uintptr(fl.id), moduleHandle(), 0)
		sendMessage(e, wmSetFont, d.editFont, 1)
		fl.hwnd = e
	}
	btnY := ch - d.s(24) - d.s(36)
	mk := func(id int, label string, right int32) {
		pCreateWindowExW.Call(0, ptr(utf16p("BUTTON")), ptr(utf16p(label)), wsChild|wsVisible|wsTabStop|bsOwnerDraw,
			uintptr(right-d.s(96)), uintptr(btnY), uintptr(d.s(96)), uintptr(d.s(36)), hwnd, uintptr(id), moduleHandle(), 0)
	}
	pCreateWindowExW.Call(0, ptr(utf16p("BUTTON")), ptr(utf16p("Copy console key")), wsChild|wsVisible|wsTabStop|bsOwnerDraw,
		uintptr(d.s(24)), uintptr(btnY), uintptr(d.s(150)), uintptr(d.s(36)), hwnd, idCopyKey, moduleHandle(), 0)
	mk(idOK, "Save", cw-d.s(24))
	mk(idCancel, "Cancel", cw-d.s(24)-d.s(96)-d.s(10))

	if h != nil {
		setWindowText(d.fields[0].hwnd, h.Name)
		setWindowText(d.fields[1].hwnd, h.Address)
		setWindowText(d.fields[2].hwnd, h.Token)
		setWindowText(d.fields[3].hwnd, h.Fingerprint)
	}
	pEnableWindow.Call(a.hwnd, 0)
	pShowWindow.Call(hwnd, swShow)
	pSetFocus.Call(d.fields[0].hwnd)
	return d, nil
}

// layout places the fields and returns the client height.
func (d *hostDialog) layout() int32 {
	pad := d.s(24)
	y := d.s(78)
	for _, fl := range d.fields {
		y += d.s(20) // label
		fl.box = rect{pad, y, d.s(440) - pad, y + d.s(36)}
		y = fl.box.Bottom + d.s(4) + d.s(18) + d.s(12) // hint + gap
	}
	return y + d.s(18) + d.s(16) + d.s(36) + d.s(24) // error line, buttons
}

func (d *hostDialog) close(result *monitor.Host) {
	if curDialog != d {
		return
	}
	curDialog = nil
	pDestroyWindow.Call(d.hwnd)
	d.buf.release()
	for _, h := range []uintptr{d.titleFont, d.labelFont, d.editFont, d.hintFont, d.fieldBrush} {
		deleteObject(h)
	}
	d.app.dialogDone(result)
}

func (d *hostDialog) value(id int) string {
	for _, fl := range d.fields {
		if fl.id == id {
			return strings.TrimSpace(windowText(fl.hwnd))
		}
	}
	return ""
}

func (d *hostDialog) save() {
	h, focus, err := d.validate()
	if err != nil {
		msg := err.Error()
		d.errText = strings.ToUpper(msg[:1]) + msg[1:]
		invalidate(d.hwnd)
		if focus != 0 {
			for _, fl := range d.fields {
				if fl.id == focus {
					pSetFocus.Call(fl.hwnd)
				}
			}
		}
		return
	}
	d.close(h)
}

func (d *hostDialog) validate() (*monitor.Host, int, error) {
	addr, err := monitor.NormalizeAddress(d.value(idAddress))
	if err != nil {
		return nil, idAddress, err
	}
	token := d.value(idToken)
	if token == "" {
		return nil, idToken, errors.New("the token is required")
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return nil, idToken, errors.New("the token cannot contain spaces")
	}
	fp, err := monitor.NormalizeFingerprint(d.value(idFingerprint))
	if err != nil {
		return nil, idFingerprint, err
	}
	name := d.value(idName)
	if name == "" {
		name, _, _ = net.SplitHostPort(addr)
	}
	h := monitor.Host{ID: monitor.NewID(), Name: name, Address: addr, Token: token, Fingerprint: fp}
	if d.editing != nil {
		h.ID = d.editing.ID
		h.Paused = d.editing.Paused
	}
	for _, o := range d.app.settings.Hosts {
		if o.ID != h.ID && strings.EqualFold(o.Address, h.Address) {
			return nil, idAddress, fmt.Errorf("%s is already monitored as %q", addr, o.Name)
		}
	}
	return &h, 0, nil
}

func (d *hostDialog) paint() {
	var ps paintStruct
	hdc, _, _ := pBeginPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer pEndPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))
	cr := clientRect(d.hwnd)
	d.buf.ensure(hdc, cr.w(), cr.h())
	c := newCanvas(d.buf.dc)
	defer c.close()
	c.fillRect(cr, colBg)

	pad := d.s(24)
	title := "Add host"
	sub := "Use the values argus-agent --init printed on the server."
	if d.editing != nil {
		title = "Edit " + d.editing.Name
		sub = "Changing address, token or fingerprint restarts its checks."
	}
	c.text(title, rect{pad, d.s(18), cr.Right - pad, d.s(46)}, d.titleFont, colText, dtSingleLine|dtVCenter|dtEndEllipsis)
	c.text(sub, rect{pad, d.s(46), cr.Right - pad, d.s(66)}, d.hintFont, colTextDim, dtSingleLine|dtVCenter|dtEndEllipsis)

	for _, fl := range d.fields {
		c.text(fl.label, rect{fl.box.Left, fl.box.Top - d.s(20), fl.box.Right, fl.box.Top - d.s(4)}, d.labelFont, colTextDim, dtSingleLine|dtVCenter)
		border := colBorder
		if d.focused == fl.id {
			border = colAccent
		}
		c.fillRound(fl.box, d.s(7), colField)
		c.strokeRound(fl.box, d.s(7), border, float32(max(d.s(1), 1)))
		c.text(fl.hint, rect{fl.box.Left + d.s(2), fl.box.Bottom + d.s(4), fl.box.Right, fl.box.Bottom + d.s(22)}, d.hintFont, colTextFade, dtSingleLine|dtVCenter|dtEndEllipsis)
	}
	if d.errText != "" {
		last := d.fields[len(d.fields)-1].box
		er := rect{pad, last.Bottom + d.s(30), cr.Right - pad, last.Bottom + d.s(52)}
		c.text(d.errText, er, d.hintFont, colCrit.mix(colText, 0.25), dtSingleLine|dtVCenter|dtEndEllipsis)
	}
	pBitBlt.Call(hdc, 0, 0, uintptr(cr.w()), uintptr(cr.h()), d.buf.dc, 0, 0, srcCopy)
}

func (d *hostDialog) drawButton(di *drawItemStruct) {
	c := newCanvas(di.Hdc)
	defer c.close()
	r := di.RcItem
	c.fillRect(r, colBg)
	primary := di.CtlID == idOK
	pressed := di.ItemState&odsSelected != 0
	bg, fg := colCard, colText
	if primary {
		bg, fg = colAccent, rgb(0xFFFFFF)
	}
	if pressed {
		bg = bg.mix(colBg, 0.25)
	}
	c.fillRound(r, d.s(8), bg)
	if !primary {
		c.strokeRound(r, d.s(8), colBorderHi, 1)
	}
	if di.ItemState&odsFocus != 0 {
		c.strokeRound(rect{r.Left + 2, r.Top + 2, r.Right - 2, r.Bottom - 2}, d.s(7), fg.alpha(0x70), 1)
	}
	c.text(windowText(di.HwndItem), r, d.labelFont, fg, dtCenter|dtSingleLine|dtVCenter)
}

func dialogProc(hwnd uintptr, m uint32, wp, lp uintptr) uintptr {
	d := curDialog
	if d == nil || (d.hwnd != 0 && hwnd != d.hwnd) {
		r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(m), wp, lp)
		return r
	}
	switch m {
	case wmPaint:
		d.paint()
		return 0
	case wmEraseBkgnd:
		return 1
	case wmCtlColorEdit, wmCtlColorStatic:
		pSetTextColor.Call(wp, uintptr(colText.ref()))
		pSetBkColor.Call(wp, uintptr(colField.ref()))
		return d.fieldBrush
	case wmDrawItem:
		d.drawButton(fromLParam[drawItemStruct](lp))
		return 1
	case wmCommand:
		id, code := int(loword(wp)), hiword(wp)
		switch {
		case id == idOK && (code == bnClicked || lp == 0):
			d.save()
		case id == idCancel && (code == bnClicked || lp == 0):
			d.close(nil)
		case id == idCopyKey && code == bnClicked:
			d.app.copyConsoleKey()
		case code == enSetFocus:
			d.focused = id
			invalidate(hwnd)
		case code == enKillFocus:
			if d.focused == id {
				d.focused = 0
			}
			invalidate(hwnd)
		}
		return 0
	case wmClose:
		d.close(nil)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(m), wp, lp)
	return r
}

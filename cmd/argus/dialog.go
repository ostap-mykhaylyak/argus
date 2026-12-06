//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"argus/internal/monitor"
	"argus/internal/notify"
	"argus/internal/probe"
)

const (
	dialogClass = "ArgusHostDialog"

	idName        = 11
	idAddress     = 12
	idToken       = 13
	idFingerprint = 14
	idCopyKey     = 15
	idModeAgent   = 16
	idModeProbe   = 17
	idTarget      = 18
	idExpect      = 19
	idGroup       = 20
	idReject      = 21
	idStatus      = 22
	idSlow        = 23
	idTgToken     = 24
	idTgChat      = 25
	idWebhook     = 26
	idTest        = 27

	// modeNotify is the notification settings, which share this dialog.
	modeNotify = "notify"

	wmAppTestDone = wmApp + 20
)

type field struct {
	id       int
	label    string
	hint     string
	password bool
	half     bool // shares its row with the next half field
	hwnd     uintptr
	box      rect // client coordinates of the drawn field
}

type hostDialog struct {
	app     *app
	hwnd    uintptr
	editing *monitor.Host
	// mode is "" for a server with the agent, monitor.KindProbe for a
	// website or service the console checks itself.
	mode    string
	tabs    bool // the mode switch is shown when adding, not when editing
	fields  []*field
	focused int
	errText string
	// okText is a positive status line (the test was sent), shown where
	// errors go.
	okText string
	width  float64

	testMu     sync.Mutex
	testResult error

	titleFont, labelFont, editFont, hintFont uintptr
	fieldBrush                               uintptr
	buf                                      backBuffer
}

var (
	curDialog       *hostDialog
	dialogClassDone bool
	// dialogProcPointer is set on first use: a package-level initializer
	// would form a cycle (the procedure reopens the dialog).
	dialogProcPointer uintptr
)

func (d *hostDialog) s(v float64) int32 { return d.app.s(v) }

// newHostDialog opens the add or edit dialog. mode picks the kind when
// adding; when editing, the host's own kind is used.
func newHostDialog(a *app, h *monitor.Host, mode string) (*hostDialog, error) {
	d := &hostDialog{app: a, editing: h, mode: mode, tabs: h == nil && mode != modeNotify, width: 440}
	if h != nil {
		d.mode = h.Kind
	}
	name := []*field{
		{id: idName, label: "Name", hint: "Shown in the list and notifications.", half: true},
		{id: idGroup, label: "Group (optional)", hint: "Shown before the name; the filter finds it.", half: true},
	}
	switch d.mode {
	case modeNotify:
		d.width = 480
		d.fields = []*field{
			{id: idTgToken, label: "Telegram bot token", password: true, hint: "From @BotFather. Kept encrypted on this PC."},
			{id: idTgChat, label: "Telegram chat ID", hint: "Your user or group ID; write to the bot once first."},
			{id: idWebhook, label: "Webhook URL", hint: "Gets a JSON POST: title, body, level, host, time."},
		}
	case monitor.KindProbe:
		d.width = 540
		d.fields = append(name,
			&field{id: idTarget, label: "What to check", hint: "https://site.com · host:25 · tls://host:465 · smtp://mail.host · imap:// · host (ping)"},
			&field{id: idExpect, label: "Text the page must contain", hint: "Optional, web pages only.", half: true},
			&field{id: idReject, label: "Text it must not contain", hint: "Optional, e.g. an error message.", half: true},
			&field{id: idStatus, label: "Expected HTTP status", hint: "Optional, e.g. 301 or 200-299.", half: true},
			&field{id: idSlow, label: "Slow after, ms", hint: "Optional: warning/critical, e.g. 3000/8000.", half: true},
		)
	default:
		fpHint := "Leave empty to trust the certificate the agent shows on first contact."
		if h != nil && h.Fingerprint != "" {
			fpHint = "Pinned. Clear it only if the agent was reinstalled on purpose."
		}
		d.width = 480
		d.fields = append(name,
			&field{id: idAddress, label: "Address", hint: "Host name or IP; port 7979 if not given."},
			&field{id: idToken, label: "Token", password: true, hint: "From /etc/argus/agent.yaml on the server."},
			&field{id: idFingerprint, label: "Certificate fingerprint (optional)", hint: fpHint},
		)
	}

	if !dialogClassDone {
		dialogProcPointer = windows.NewCallback(dialogProc)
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

	cw, ch := d.s(d.width), d.layout()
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

	title := "Add"
	switch {
	case d.mode == modeNotify:
		title = "Notifications"
	case h != nil:
		title = "Edit"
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
	switch d.mode {
	case "":
		pCreateWindowExW.Call(0, ptr(utf16p("BUTTON")), ptr(utf16p("Copy console key")), wsChild|wsVisible|wsTabStop|bsOwnerDraw,
			uintptr(d.s(24)), uintptr(btnY), uintptr(d.s(150)), uintptr(d.s(36)), hwnd, idCopyKey, moduleHandle(), 0)
	case modeNotify:
		pCreateWindowExW.Call(0, ptr(utf16p("BUTTON")), ptr(utf16p("Send a test")), wsChild|wsVisible|wsTabStop|bsOwnerDraw,
			uintptr(d.s(24)), uintptr(btnY), uintptr(d.s(130)), uintptr(d.s(36)), hwnd, idTest, moduleHandle(), 0)
	}
	if d.tabs {
		half := (cw - 2*d.s(24)) / 2
		for i, t := range []struct {
			id    int
			label string
		}{{idModeAgent, "Server with agent"}, {idModeProbe, "Website or service"}} {
			pCreateWindowExW.Call(0, ptr(utf16p("BUTTON")), ptr(utf16p(t.label)), wsChild|wsVisible|bsOwnerDraw,
				uintptr(d.s(24)+int32(i)*half), uintptr(d.s(76)), uintptr(half), uintptr(d.s(34)), hwnd, uintptr(t.id), moduleHandle(), 0)
		}
	}
	mk(idOK, "Save", cw-d.s(24))
	mk(idCancel, "Cancel", cw-d.s(24)-d.s(96)-d.s(10))

	if h != nil {
		d.set(idName, h.Name)
		d.set(idAddress, h.Address)
		d.set(idToken, h.Token)
		d.set(idFingerprint, h.Fingerprint)
		d.set(idTarget, h.Target)
		d.set(idExpect, h.Expect)
		d.set(idGroup, h.Group)
		d.set(idReject, h.Reject)
		d.set(idStatus, h.Status)
		if h.SlowWarnMs > 0 || h.SlowCritMs > 0 {
			d.set(idSlow, slowText(h.SlowWarnMs, h.SlowCritMs))
		}
	}
	if d.mode == modeNotify {
		n := a.settings.Notify
		d.set(idTgToken, n.TelegramToken)
		d.set(idTgChat, n.TelegramChat)
		d.set(idWebhook, n.Webhook)
	}
	pEnableWindow.Call(a.hwnd, 0)
	pShowWindow.Call(hwnd, swShow)
	pSetFocus.Call(d.fields[0].hwnd)
	return d, nil
}

func (d *hostDialog) set(id int, v string) {
	for _, fl := range d.fields {
		if fl.id == id {
			setWindowText(fl.hwnd, v)
		}
	}
}

// layout places the fields and returns the client height. Two half fields
// in a row share it.
func (d *hostDialog) layout() int32 {
	pad := d.s(24)
	w := d.s(d.width)
	gap := d.s(14)
	halfW := (w - 2*pad - gap) / 2
	y := d.s(78)
	if d.tabs {
		y += d.s(50)
	}
	var rowTop int32
	left := false // a half field waits for its neighbour on this row
	for _, fl := range d.fields {
		if fl.half && left {
			fl.box = rect{pad + halfW + gap, rowTop, w - pad, rowTop + d.s(36)}
			left = false
			continue
		}
		y += d.s(20) // label
		rowTop = y
		fl.box = rect{pad, y, w - pad, y + d.s(36)}
		left = fl.half
		if fl.half {
			fl.box.Right = pad + halfW
		}
		y = fl.box.Bottom + d.s(4) + d.s(18) + d.s(12) // hint + gap
	}
	return y + d.s(18) + d.s(16) + d.s(36) + d.s(24) // error line, buttons
}

func (d *hostDialog) close(result *monitor.Host) {
	if curDialog != d {
		return
	}
	d.destroy()
	d.app.dialogDone(result)
}

func (d *hostDialog) destroy() {
	curDialog = nil
	pDestroyWindow.Call(d.hwnd)
	d.buf.release()
	for _, h := range []uintptr{d.titleFont, d.labelFont, d.editFont, d.hintFont, d.fieldBrush} {
		deleteObject(h)
	}
}

// switchMode reopens the add dialog for the other kind, keeping the name.
func (d *hostDialog) switchMode(mode string) {
	if mode == d.mode || curDialog != d {
		return
	}
	name, group := d.value(idName), d.value(idGroup)
	d.destroy()
	nd, err := newHostDialog(d.app, nil, mode)
	if err != nil {
		d.app.dialogDone(nil)
		messageBox(d.app.hwnd, err.Error(), "Argus", mbIconWarning|mbTopmost)
		return
	}
	nd.set(idName, name)
	nd.set(idGroup, group)
	d.app.dialog = nd
	for _, fl := range nd.fields {
		if fl.id == idTarget || fl.id == idAddress {
			pSetFocus.Call(fl.hwnd)
		}
	}
}

func (d *hostDialog) value(id int) string {
	for _, fl := range d.fields {
		if fl.id == id {
			return strings.TrimSpace(windowText(fl.hwnd))
		}
	}
	return ""
}

func (d *hostDialog) fail(focus int, err error) {
	msg := err.Error()
	d.errText, d.okText = strings.ToUpper(msg[:1])+msg[1:], ""
	invalidate(d.hwnd)
	for _, fl := range d.fields {
		if fl.id == focus {
			pSetFocus.Call(fl.hwnd)
		}
	}
}

// channels reads the notification fields.
func (d *hostDialog) channels() (notify.Channels, int, error) {
	c := notify.Channels{TelegramToken: d.value(idTgToken), TelegramChat: d.value(idTgChat), Webhook: d.value(idWebhook)}
	if err := c.Check(); err != nil {
		focus := idTgToken
		if strings.Contains(err.Error(), "webhook") {
			focus = idWebhook
		} else if c.TelegramToken != "" {
			focus = idTgChat
		}
		return c, focus, err
	}
	return c, 0, nil
}

// sendTest sends a test message in the background; the result comes back
// as wmAppTestDone.
func (d *hostDialog) sendTest() {
	c, focus, err := d.channels()
	if err == nil && c.TelegramToken == "" && c.Webhook == "" {
		focus, err = idTgToken, errors.New("fill in Telegram or a webhook first")
	}
	if err != nil {
		d.fail(focus, err)
		return
	}
	d.errText, d.okText = "", "Sending…"
	invalidate(d.hwnd)
	hwnd := d.hwnd
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err := c.Send(ctx, notify.Message{Title: "Argus test", Body: "Notifications from this console arrive here.", Level: "info", Time: time.Now()})
		d.testMu.Lock()
		d.testResult = err
		d.testMu.Unlock()
		postMessage(hwnd, wmAppTestDone, 0, 0)
	}()
}

func (d *hostDialog) testDone() {
	d.testMu.Lock()
	err := d.testResult
	d.testMu.Unlock()
	if err != nil {
		d.fail(0, err)
		return
	}
	d.errText, d.okText = "", "Test sent: check that it arrived."
	invalidate(d.hwnd)
}

func (d *hostDialog) save() {
	if d.mode == modeNotify {
		c, focus, err := d.channels()
		if err != nil {
			d.fail(focus, err)
			return
		}
		d.app.settings.Notify = monitor.Notify{TelegramToken: c.TelegramToken, TelegramChat: c.TelegramChat, Webhook: c.Webhook}
		d.app.save()
		d.close(nil)
		return
	}
	h, focus, err := d.validate()
	if err != nil {
		d.fail(focus, err)
		return
	}
	d.close(h)
}

func (d *hostDialog) validate() (*monitor.Host, int, error) {
	if d.mode == monitor.KindProbe {
		return d.validateProbe()
	}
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
	h := monitor.Host{ID: monitor.NewID(), Name: name, Group: d.value(idGroup), Address: addr, Token: token, Fingerprint: fp}
	if d.editing != nil {
		h.ID = d.editing.ID
		h.Paused = d.editing.Paused
	}
	for _, o := range d.app.settings.Hosts {
		if o.ID != h.ID && !o.IsProbe() && strings.EqualFold(o.Address, h.Address) {
			return nil, idAddress, fmt.Errorf("%s is already monitored as %q", addr, o.Name)
		}
	}
	return &h, 0, nil
}

func (d *hostDialog) validateProbe() (*monitor.Host, int, error) {
	t, err := probe.Parse(d.value(idTarget))
	if err != nil {
		return nil, idTarget, err
	}
	expect, reject, status := d.value(idExpect), d.value(idReject), d.value(idStatus)
	for _, f := range []struct {
		id  int
		set bool
	}{{idExpect, expect != ""}, {idReject, reject != ""}, {idStatus, status != ""}} {
		if f.set && t.Kind != probe.HTTP {
			return nil, f.id, errors.New("page text and HTTP status work with web pages (http:// or https://) only")
		}
	}
	if err := probe.CheckStatus(status); err != nil {
		return nil, idStatus, err
	}
	warn, crit, err := parseSlow(d.value(idSlow))
	if err != nil {
		return nil, idSlow, err
	}
	name := d.value(idName)
	if name == "" {
		name = t.Host
		if t.Kind == probe.HTTP && t.URL.Path != "/" {
			name += t.URL.Path
		}
	}
	h := monitor.Host{ID: monitor.NewID(), Name: name, Group: d.value(idGroup), Kind: monitor.KindProbe, Target: t.String(),
		Expect: expect, Reject: reject, Status: strings.ReplaceAll(status, " ", ""), SlowWarnMs: warn, SlowCritMs: crit}
	if d.editing != nil {
		h.ID = d.editing.ID
		h.Paused = d.editing.Paused
	}
	for _, o := range d.app.settings.Hosts {
		if o.ID != h.ID && o.IsProbe() && o.Target == h.Target && o.Expect == h.Expect && o.Reject == h.Reject && o.Status == h.Status {
			return nil, idTarget, fmt.Errorf("%s is already checked as %q", h.Target, o.Name)
		}
	}
	return &h, 0, nil
}

// parseSlow reads "warning/critical" milliseconds; either may be left out.
func parseSlow(s string) (warn, crit int, err error) {
	s = strings.ReplaceAll(s, " ", "")
	if s == "" {
		return 0, 0, nil
	}
	w, c, _ := strings.Cut(s, "/")
	num := func(v string) (int, error) {
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(strings.TrimSuffix(v, "ms"))
		if err != nil || n < 1 || n > 600000 {
			return 0, errors.New("slow after: write milliseconds as warning/critical, e.g. 3000/8000")
		}
		return n, nil
	}
	if warn, err = num(w); err != nil {
		return 0, 0, err
	}
	if crit, err = num(c); err != nil {
		return 0, 0, err
	}
	if warn > 0 && crit > 0 && crit <= warn {
		return 0, 0, errors.New("slow after: the critical time must be above the warning one")
	}
	return warn, crit, nil
}

func slowText(warn, crit int) string {
	w, c := "", ""
	if warn > 0 {
		w = strconv.Itoa(warn)
	}
	if crit > 0 {
		c = strconv.Itoa(crit)
	}
	if c == "" {
		return w
	}
	return w + "/" + c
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
	title, sub := "Add a server", "Use the values argus-agent --init printed on the server."
	if d.mode == monitor.KindProbe {
		title, sub = "Add a website or service", "Checked by this console: nothing to install on the server."
	}
	if d.mode == modeNotify {
		title, sub = "Notifications", "Also send every notification to your phone or to another service."
	}
	if d.editing != nil {
		title = "Edit " + d.editing.Name
		sub = "Changing address, token or fingerprint restarts its checks."
		if d.mode == monitor.KindProbe {
			sub = "Checked by this console: nothing to install on the server."
		}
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
	if d.errText != "" || d.okText != "" {
		last := d.fields[len(d.fields)-1].box
		er := rect{pad, last.Bottom + d.s(30), cr.Right - pad, last.Bottom + d.s(52)}
		text, col := d.errText, colCrit.mix(colText, 0.25)
		if text == "" {
			text, col = d.okText, colOK.mix(colText, 0.25)
		}
		c.text(text, er, d.hintFont, col, dtSingleLine|dtVCenter|dtEndEllipsis)
	}
	pBitBlt.Call(hdc, 0, 0, uintptr(cr.w()), uintptr(cr.h()), d.buf.dc, 0, 0, srcCopy)
}

func (d *hostDialog) drawButton(di *drawItemStruct) {
	c := newCanvas(di.Hdc)
	defer c.close()
	r := di.RcItem
	c.fillRect(r, colBg)
	if di.CtlID == idModeAgent || di.CtlID == idModeProbe {
		d.drawTab(c, di)
		return
	}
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

// drawTab draws one half of the mode switch, a segmented control.
func (d *hostDialog) drawTab(c *canvas, di *drawItemStruct) {
	r := di.RcItem
	selected := (di.CtlID == idModeProbe) == (d.mode == monitor.KindProbe)
	// The two buttons form one rounded track; each draws its half.
	track := r
	if di.CtlID == idModeAgent {
		track.Right += r.w()
	} else {
		track.Left -= r.w()
	}
	c.fillRect(r, colBg)
	c.fillRound(track, d.s(9), colCard)
	c.strokeRound(track, d.s(9), colBorder, 1)
	fg := colTextDim
	if selected {
		pill := rect{r.Left + d.s(3), r.Top + d.s(3), r.Right - d.s(3), r.Bottom - d.s(3)}
		c.fillRound(pill, d.s(7), colAccent)
		fg = rgb(0xFFFFFF)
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
		case id == idTest && code == bnClicked:
			d.sendTest()
		case id == idModeAgent && code == bnClicked:
			d.switchMode("")
		case id == idModeProbe && code == bnClicked:
			d.switchMode(monitor.KindProbe)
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
	case wmAppTestDone:
		d.testDone()
		return 0
	case wmClose:
		d.close(nil)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(m), wp, lp)
	return r
}

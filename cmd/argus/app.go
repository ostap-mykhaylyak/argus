//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"

	"argus/internal/monitor"
	"argus/internal/notify"
	"argus/internal/proto"
)

const (
	mainClass = "ArgusConsole"

	wmAppRefresh = wmApp + 1
	wmAppNotify  = wmApp + 2
	wmAppShow    = wmApp + 3
	wmAppTray    = wmApp + 4
	wmAppPinned  = wmApp + 5

	timerTopmost = 1
	timerClock   = 2

	cmdShow = 100 + iota
	cmdCheckAll
	cmdMute
	cmdAutostart
	cmdExit
	cmdAdd
	cmdCheckHost
	cmdEditHost
	cmdPauseHost
	cmdRemoveHost
	cmdCopyKey
	cmdHistory
	cmdClearHistory
	cmdAck
	cmdAckAll
	cmdUnack
	cmdUnackAll
	cmdMaint1h
	cmdMaint4h
	cmdMaintTomorrow
	cmdMaintEnd
	cmdNotifySettings
)

type hitKind int

const (
	hitNone hitKind = iota
	hitAdd
	hitRecheck
	hitView
	hitColumn
	hitRow
	hitFilter // the filter pill: clears it
)

type hit struct {
	r    rect
	kind hitKind
	id   string // host ID for rows, label for buttons and columns
	key  string // row identity (host + check)
	col  int
}

type notification struct {
	title, body string
	hostID      string
	level       uint32
}

type pin struct{ id, fp string }

type fonts struct {
	name, small, smallBold uintptr
}

type app struct {
	hwnd uintptr
	dpi  uint32
	font fonts
	buf  backBuffer

	settings monitor.Settings
	mon      *monitor.Monitor
	identity *monitor.Identity
	statuses []monitor.Status
	// history shows the incident list instead of the checks; incidents
	// live in the monitor's memory only.
	history   bool
	incidents []monitor.Incident
	// filter narrows the rows to those containing it; typed in the window.
	filter string

	rows     []row
	sortCol  int // -1: worst first
	sortDesc bool
	selected string
	// fixedClientH is the client height the rows need; the window is held
	// at it (only the width is the user's).
	fixedClientH int32
	scroll       int32
	contentH     int32
	hits         []hit
	hot          hit
	tracking     bool

	tray      tray
	toaster   *toaster
	icons     map[proto.State]uintptr
	appIcon   uintptr
	appIconSm uintptr
	trayState proto.State

	menuOpen   bool
	dialog     *hostDialog
	toldHidden bool

	taskbarCreated uint32

	qmu     sync.Mutex
	notifyQ []notification
	pinQ    []pin
}

// mainStyle is a normal resizable window without the maximize box: the
// height follows the rows, so maximizing makes no sense.
const mainStyle = (wsOverlappedWindow &^ 0x00010000) | wsClipChildren

var theApp *app

func (a *app) s(v float64) int32 { return int32(v*float64(a.dpi)/96 + 0.5) }

func (a *app) makeFonts() {
	for _, h := range []uintptr{a.font.name, a.font.small, a.font.smallBold} {
		deleteObject(h)
	}
	a.font = fonts{
		name:      newFont(10.5, 600, a.dpi),
		small:     newFont(9, 400, a.dpi),
		smallBold: newFont(9, 600, a.dpi),
	}
}

func (a *app) makeIcons() {
	sm := int32(16 * a.dpi / 96)
	a.icons = map[proto.State]uintptr{}
	for _, st := range []proto.State{proto.OK, proto.Warning, proto.Critical, proto.Unknown} {
		a.icons[st] = makeIcon(sm, stateColor(st))
	}
	a.appIcon = makeIcon(32*int32(a.dpi)/96, colAccent)
	a.appIconSm = makeIcon(sm, colAccent)
}

// create registers the class and opens the main window.
func (a *app) create(startHidden bool) error {
	a.sortCol = -1
	a.dpi = dpiOf(0)
	a.makeFonts()
	a.makeIcons()
	a.taskbarCreated = registerWindowMessage("TaskbarCreated")

	cursor, _, _ := pLoadCursorW.Call(0, idcArrow)
	wc := wndClassEx{
		Style:     csHRedraw | csVRedraw | csDblClks,
		WndProc:   windows.NewCallback(mainProc),
		Instance:  moduleHandle(),
		Icon:      a.appIcon,
		IconSm:    a.appIconSm,
		Cursor:    cursor,
		ClassName: utf16p(mainClass),
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassEx: %w", err)
	}

	x, y, w, h := a.initialRect()
	hwnd, _, err := pCreateWindowExW.Call(
		wsExTopmost,
		ptr(utf16p(mainClass)), ptr(utf16p("Argus")),
		mainStyle,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, 0, moduleHandle(), 0)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowEx: %w", err)
	}
	a.hwnd = hwnd
	if d := dpiOf(hwnd); d != a.dpi {
		a.dpi = d
		a.makeFonts()
	}
	darkFrame(hwnd, colHeader)

	a.tray = tray{hwnd: hwnd, icon: a.icons[proto.OK], tip: "Argus"}
	a.tray.add()
	a.trayState = proto.OK
	a.toaster = newToaster(func(n notification) {
		if err := a.tray.notify(n.title, n.body, n.level); err != nil {
			logf("balloon failed: %v", err)
		}
	})
	a.refresh()

	pSetTimer.Call(hwnd, timerTopmost, 1500, 0)
	pSetTimer.Call(hwnd, timerClock, 5000, 0)
	if !startHidden {
		pShowWindow.Call(hwnd, swShow)
	}
	return nil
}

func registerWindowMessage(name string) uint32 {
	r, _, _ := pRegisterWindowMessageW.Call(ptr(utf16p(name)))
	return uint32(r)
}

// initialRect restores the saved position, else a wide, low bar centred at
// the top of the work area.
func (a *app) initialRect() (x, y, w, h int32) {
	wa := workArea()
	if r := a.settings.Window; r != nil && r.W > r.H && r.H > 100 &&
		r.X+r.W > wa.Left+50 && r.X < wa.Right-50 && r.Y >= wa.Top-20 && r.Y < wa.Bottom-50 {
		return r.X, r.Y, r.W, r.H
	}
	w, h = min(a.s(1240), wa.w()-a.s(40)), min(a.s(330), wa.h()/2)
	return wa.Left + (wa.w()-w)/2, wa.Top + a.s(12), w, h
}

func (a *app) saveWindowRect() {
	if a.hwnd == 0 || isIconic(a.hwnd) || !isVisible(a.hwnd) {
		return
	}
	r := windowRect(a.hwnd)
	a.settings.Window = &monitor.Rect{X: r.Left, Y: r.Top, W: r.w(), H: r.h()}
	a.save()
}

func (a *app) save() {
	if err := monitor.SaveSettings(a.settings); err != nil {
		messageBox(a.hwnd, "Could not save settings:\n"+err.Error(), "Argus", mbIconWarning|mbTopmost)
	}
}

// refresh pulls a fresh snapshot from the monitor and updates tray and view.
func (a *app) refresh() {
	if a.mon != nil {
		a.statuses = a.mon.Snapshot()
		a.incidents = a.mon.History()
	}
	worst := proto.OK
	var down, crit, warn int
	for _, st := range a.statuses {
		if st.Host.Paused || !st.Polled {
			continue
		}
		// Acknowledged problems and hosts in maintenance do not colour the
		// icon: it shows what still needs someone.
		if st.Unhandled.Worse(worst) {
			worst = st.Unhandled
		}
		switch {
		case st.Unhandled == proto.OK:
		case !st.Reachable:
			down++
		case st.Unhandled == proto.Critical:
			crit++
		case st.Unhandled == proto.Warning:
			warn++
		}
	}
	tip := "Argus · all OK"
	if len(a.statuses) == 0 {
		tip = "Argus · no hosts"
	} else if down+crit+warn > 0 {
		tip = fmt.Sprintf("Argus · %d down, %d critical, %d warning", down, crit, warn)
	}
	if a.settings.Muted {
		tip += " · muted"
	}
	a.tray.update(a.icons[worst], tip)
	a.trayState = worst
	a.fitHeight()
	invalidate(a.hwnd)
}

// keepOnTop puts the window back at the top of the topmost band, unless it is
// minimized or hidden, or one of our menus is open (it would cover it).
func (a *app) keepOnTop() {
	if a.menuOpen || isIconic(a.hwnd) || !isVisible(a.hwnd) {
		return
	}
	pSetWindowPos.Call(a.hwnd, hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate)
	if a.dialog != nil {
		pSetWindowPos.Call(a.dialog.hwnd, hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate)
	}
}

func (a *app) show() {
	pShowWindow.Call(a.hwnd, swShow)
	if isIconic(a.hwnd) {
		pShowWindow.Call(a.hwnd, swRestore)
	}
	pSetForegroundWindow.Call(a.hwnd)
	a.keepOnTop()
	a.fitHeight()
}

func (a *app) hideToTray() {
	a.saveWindowRect()
	pShowWindow.Call(a.hwnd, swHide)
	if !a.toldHidden {
		a.toldHidden = true
		a.toaster.show(notification{title: "Argus is still running", body: "Monitoring continues in the notification area. Right-click the icon to exit.", level: niifInfo | niifNoSound})
	}
}

func (a *app) quit() {
	a.saveWindowRect()
	if a.mon != nil {
		a.mon.Stop()
	}
	a.tray.remove()
	pDestroyWindow.Call(a.hwnd)
}

// Callbacks from poller goroutines: queue and hop to the UI thread.

func (a *app) onChanged() { postMessage(a.hwnd, wmAppRefresh, 0, 0) }

func (a *app) onEvents(h monitor.Host, events []monitor.Event) {
	t, b, lvl := describe(h, events)
	a.qmu.Lock()
	a.notifyQ = append(a.notifyQ, notification{title: t, body: b, level: lvl, hostID: h.ID})
	a.qmu.Unlock()
	postMessage(a.hwnd, wmAppNotify, 0, 0)
}

func (a *app) onPinned(id, fp string) {
	a.qmu.Lock()
	a.pinQ = append(a.pinQ, pin{id, fp})
	a.qmu.Unlock()
	postMessage(a.hwnd, wmAppPinned, 0, 0)
}

func (a *app) flushNotifications() {
	a.qmu.Lock()
	q := a.notifyQ
	a.notifyQ = nil
	a.qmu.Unlock()
	for _, n := range q {
		if a.settings.Muted {
			logf("muted: %s", n.title)
			continue
		}
		logf("notify: %s | %s", n.title, strings.ReplaceAll(n.body, "\n", " / "))
		a.toaster.show(n)
		a.sendRemote(n)
	}
}

// sendRemote forwards a notification to Telegram and the webhook, in the
// background; a failure is logged.
func (a *app) sendRemote(n notification) {
	cfg := a.settings.Notify
	if !cfg.Enabled() {
		return
	}
	ch := notify.Channels{TelegramToken: cfg.TelegramToken, TelegramChat: cfg.TelegramChat, Webhook: cfg.Webhook}
	level := "problem"
	if n.level&niifError == 0 && n.level&niifWarning == 0 {
		level = "recovery"
	}
	host := ""
	if _, h := a.hostByID(n.hostID); h != nil {
		host = h.Name
	}
	m := notify.Message{Title: n.title, Body: n.body, Level: level, Host: host, Time: time.Now()}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := ch.Send(ctx, m); err != nil {
			logf("remote notification failed: %v", err)
		}
	}()
}

func (a *app) flushPins() {
	a.qmu.Lock()
	q := a.pinQ
	a.pinQ = nil
	a.qmu.Unlock()
	changed := false
	for _, p := range q {
		for i := range a.settings.Hosts {
			if h := &a.settings.Hosts[i]; h.ID == p.id && h.Fingerprint == "" {
				h.Fingerprint = p.fp
				changed = true
			}
		}
	}
	if changed {
		a.save()
		a.mon.SetHosts(a.settings.Hosts)
	}
}

func (a *app) hostByID(id string) (int, *monitor.Host) {
	for i := range a.settings.Hosts {
		if a.settings.Hosts[i].ID == id {
			return i, &a.settings.Hosts[i]
		}
	}
	return -1, nil
}

func (a *app) applyHosts() {
	a.save()
	a.mon.SetHosts(a.settings.Hosts)
	a.refresh()
}

// menu shows a popup menu at the cursor and returns the chosen command.
type menuItem struct {
	id      uintptr
	label   string
	checked bool
	grayed  bool
}

func (a *app) popup(items []menuItem) uintptr {
	m, _, _ := pCreatePopupMenu.Call()
	defer pDestroyMenu.Call(m)
	for _, it := range items {
		if it.label == "" {
			pAppendMenuW.Call(m, mfSeparator, 0, 0)
			continue
		}
		flags := uintptr(mfString)
		if it.checked {
			flags |= mfChecked
		}
		if it.grayed {
			flags |= mfGrayed
		}
		pAppendMenuW.Call(m, flags, it.id, ptr(utf16p(it.label)))
	}
	p := cursorPos()
	pSetForegroundWindow.Call(a.hwnd) // so the menu closes when clicking away
	a.menuOpen = true
	cmd, _, _ := pTrackPopupMenu.Call(m, tpmReturnCmd|tpmRightButton|tpmNoNotify, uintptr(p.X), uintptr(p.Y), 0, a.hwnd, 0)
	a.menuOpen = false
	return cmd
}

func (a *app) trayMenu() {
	cmd := a.popup([]menuItem{
		{id: cmdShow, label: "Show Argus"},
		{id: cmdCheckAll, label: "Check all now", grayed: len(a.settings.Hosts) == 0},
		{id: cmdHistory, label: "Incident history"},
		{},
		{id: cmdMute, label: "Mute notifications", checked: a.settings.Muted},
		{id: cmdAutostart, label: "Start with Windows", checked: autostartEnabled()},
		{id: cmdNotifySettings, label: "Notifications…"},
		{id: cmdCopyKey, label: "Copy console key"},
		{},
		{id: cmdExit, label: "Exit"},
	})
	a.command(cmd, "")
}

// cardMenu is the menu of one row: key is the check (or HostKey) the row
// shows, "" for a history row.
func (a *app) cardMenu(id, key string) {
	_, h := a.hostByID(id)
	if h == nil {
		return
	}
	pause := "Pause monitoring"
	if h.Paused {
		pause = "Resume monitoring"
	}
	var st monitor.Status
	for _, s := range a.statuses {
		if s.Host.ID == id {
			st = s
		}
	}
	items := []menuItem{{id: cmdCheckHost, label: "Check now", grayed: h.Paused}, {}}
	problems := a.problemKeys(st)
	unacked := 0
	for _, k := range problems {
		if !st.Acked[k] {
			unacked++
		}
	}
	isProblem := false
	for _, k := range problems {
		if k == key {
			isProblem = true
		}
	}
	switch {
	case key != "" && st.Acked[key]:
		items = append(items, menuItem{id: cmdUnack, label: "Remove acknowledgement"})
	case isProblem:
		items = append(items, menuItem{id: cmdAck, label: "Acknowledge this problem"})
	}
	if unacked > 1 || (unacked == 1 && !isProblem) {
		items = append(items, menuItem{id: cmdAckAll, label: fmt.Sprintf("Acknowledge all %d problems of %s", unacked, h.Name)})
	}
	if len(st.Acked) > 1 {
		items = append(items, menuItem{id: cmdUnackAll, label: "Remove all acknowledgements"})
	}
	if !st.Downtime.IsZero() {
		items = append(items, menuItem{id: cmdMaintEnd, label: "End maintenance (until " + st.Downtime.Format("15:04") + ")"})
	} else if !h.Paused {
		items = append(items,
			menuItem{id: cmdMaint1h, label: "Maintenance for 1 hour"},
			menuItem{id: cmdMaint4h, label: "Maintenance for 4 hours"},
			menuItem{id: cmdMaintTomorrow, label: "Maintenance until tomorrow 08:00"})
	}
	items = append(items, menuItem{},
		menuItem{id: cmdEditHost, label: "Edit…"},
		menuItem{id: cmdPauseHost, label: pause},
		menuItem{},
		menuItem{id: cmdRemoveHost, label: "Remove…"})
	cmd := a.popup(items)
	switch cmd {
	case cmdAck:
		a.mon.Acknowledge(id, key)
	case cmdAckAll:
		a.mon.Acknowledge(id, "")
	case cmdUnack:
		a.mon.Unacknowledge(id, key)
	case cmdUnackAll:
		a.mon.Unacknowledge(id, "")
	case cmdMaint1h:
		a.mon.SetDowntime(id, time.Now().Add(time.Hour))
	case cmdMaint4h:
		a.mon.SetDowntime(id, time.Now().Add(4*time.Hour))
	case cmdMaintTomorrow:
		n := time.Now()
		a.mon.SetDowntime(id, time.Date(n.Year(), n.Month(), n.Day()+1, 8, 0, 0, 0, n.Location()))
	case cmdMaintEnd:
		a.mon.SetDowntime(id, time.Time{})
	default:
		a.command(cmd, id)
	}
}

// problemKeys lists the keys of a host's current problems.
func (a *app) problemKeys(st monitor.Status) []string {
	if !st.Polled || st.Host.Paused {
		return nil
	}
	if !st.Reachable {
		return []string{monitor.HostKey}
	}
	var out []string
	if st.Report != nil {
		for _, c := range st.Report.Checks {
			if c.State != proto.OK {
				out = append(out, c.ID)
			}
		}
	}
	return out
}

func (a *app) backgroundMenu() {
	if a.history {
		closed := len(a.incidents) - a.openIncidents()
		a.command(a.popup([]menuItem{
			{id: cmdClearHistory, label: "Clear finished incidents", grayed: closed == 0},
			{},
			{id: cmdCheckAll, label: "Check all now", grayed: len(a.settings.Hosts) == 0},
		}), "")
		return
	}
	cmd := a.popup([]menuItem{
		{id: cmdAdd, label: "Add…"},
		{id: cmdCheckAll, label: "Check all now", grayed: len(a.settings.Hosts) == 0},
		{},
		{id: cmdMute, label: "Mute notifications", checked: a.settings.Muted},
		{id: cmdAutostart, label: "Start with Windows", checked: autostartEnabled()},
		{id: cmdNotifySettings, label: "Notifications…"},
		{},
		{id: cmdCopyKey, label: "Copy console key"},
	})
	a.command(cmd, "")
}

func (a *app) command(cmd uintptr, id string) {
	switch cmd {
	case cmdShow:
		a.show()
	case cmdCheckAll:
		a.mon.CheckNow("")
	case cmdMute:
		a.settings.Muted = !a.settings.Muted
		a.save()
		a.refresh()
	case cmdAutostart:
		if err := setAutostart(!autostartEnabled()); err != nil {
			messageBox(a.hwnd, "Could not change the startup setting:\n"+err.Error(), "Argus", mbIconWarning|mbTopmost)
		}
	case cmdExit:
		a.quit()
	case cmdAdd:
		a.openDialog(nil)
	case cmdCopyKey:
		a.copyConsoleKey()
	case cmdHistory:
		a.show()
		a.setView("History")
	case cmdClearHistory:
		a.mon.ClearHistory()
	case cmdNotifySettings:
		a.openNotifySettings()
	case cmdCheckHost:
		a.mon.CheckNow(id)
	case cmdEditHost:
		if _, h := a.hostByID(id); h != nil {
			c := *h
			a.openDialog(&c)
		}
	case cmdPauseHost:
		if _, h := a.hostByID(id); h != nil {
			h.Paused = !h.Paused
			a.applyHosts()
		}
	case cmdRemoveHost:
		i, h := a.hostByID(id)
		if h == nil {
			return
		}
		if messageBox(a.hwnd, fmt.Sprintf("Remove %s from Argus?\n\nThe agent on the server is not touched.", h.Name), "Remove host", mbYesNo|mbIconWarning|mbTopmost) != idYes {
			return
		}
		a.settings.Hosts = append(a.settings.Hosts[:i], a.settings.Hosts[i+1:]...)
		a.applyHosts()
	}
}

// setView switches between Problems, All checks and History. Only the first
// two are remembered: the history is gone when the console exits.
func (a *app) setView(label string) {
	history := label == "History"
	if history != a.history {
		a.sortCol, a.sortDesc = -1, false // the columns differ
	}
	a.history = history
	if !history {
		if all := label != "Problems"; all != a.settings.ShowAll {
			a.settings.ShowAll = all
			a.save()
		}
	}
	a.scroll = 0
	a.fitHeight()
	invalidate(a.hwnd)
}

func (a *app) openNotifySettings() {
	if a.dialog != nil {
		pSetForegroundWindow.Call(a.dialog.hwnd)
		return
	}
	a.show()
	d, err := newHostDialog(a, nil, modeNotify)
	if err != nil {
		messageBox(a.hwnd, err.Error(), "Argus", mbIconWarning|mbTopmost)
		return
	}
	a.dialog = d
}

// setFilter narrows the rows; "" shows them all again.
func (a *app) setFilter(f string) {
	if f == a.filter {
		return
	}
	a.filter = f
	a.scroll = 0
	a.fitHeight()
	invalidate(a.hwnd)
}

func (a *app) openDialog(h *monitor.Host) {
	if a.dialog != nil {
		pSetForegroundWindow.Call(a.dialog.hwnd)
		return
	}
	if isIconic(a.hwnd) || !isVisible(a.hwnd) {
		a.show()
	}
	d, err := newHostDialog(a, h, "")
	if err != nil {
		messageBox(a.hwnd, err.Error(), "Argus", mbIconWarning|mbTopmost)
		return
	}
	a.dialog = d
}

// dialogDone is called by the dialog with the saved host, or nil on cancel.
func (a *app) dialogDone(h *monitor.Host) {
	a.dialog = nil
	pEnableWindow.Call(a.hwnd, 1)
	pSetForegroundWindow.Call(a.hwnd)
	if h == nil {
		return
	}
	if i, old := a.hostByID(h.ID); old != nil {
		a.settings.Hosts[i] = *h
	} else {
		a.settings.Hosts = append(a.settings.Hosts, *h)
	}
	a.applyHosts()
}

func (a *app) hitTest(x, y int32) hit {
	for i := len(a.hits) - 1; i >= 0; i-- {
		if a.hits[i].r.contains(x, y) {
			return a.hits[i]
		}
	}
	return hit{}
}

func (a *app) setHot(h hit) {
	if h.kind != a.hot.kind || h.id != a.hot.id || h.key != a.hot.key {
		a.hot = h
		invalidate(a.hwnd)
	}
}

func (a *app) clampScroll() {
	view := clientRect(a.hwnd).h() - a.listTop()
	maxScroll := max(a.contentH-view, 0)
	a.scroll = max(0, min(a.scroll, maxScroll))
}

func mainProc(hwnd uintptr, m uint32, wp, lp uintptr) uintptr {
	a := theApp
	if a == nil || (a.hwnd != 0 && hwnd != a.hwnd) {
		r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(m), wp, lp)
		return r
	}
	if a.taskbarCreated != 0 && m == a.taskbarCreated {
		a.tray.added = false
		a.tray.add() // Explorer restarted
		return 0
	}
	switch m {
	case wmPaint:
		a.paint()
		return 0
	case wmEraseBkgnd:
		return 1
	case wmSize:
		a.clampScroll()
		invalidate(hwnd)
		return 0
	case wmGetMinMaxInfo:
		mmi := fromLParam[minMaxInfo](lp)
		mmi.MinTrackSize.X = a.s(760)
		if a.fixedClientH > 0 {
			h := a.windowHeight()
			mmi.MinTrackSize.Y, mmi.MaxTrackSize.Y = h, h
		}
		return 0
	case wmDPIChanged:
		a.dpi = uint32(hiword(wp))
		a.makeFonts()
		r := fromLParam[rect](lp)
		pSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.w()), uintptr(r.h()), swpNoZOrder|swpNoActivate)
		a.fitHeight()
		invalidate(hwnd)
		return 0
	case wmExitSizeMove:
		a.saveWindowRect()
		return 0
	case wmTimer:
		switch wp {
		case timerTopmost:
			a.keepOnTop()
		case timerClock:
			if isVisible(hwnd) && !isIconic(hwnd) {
				invalidate(hwnd)
			}
		}
		return 0
	case wmMouseMove:
		if !a.tracking {
			tme := trackMouseEvent{Flags: 2 /* TME_LEAVE */, Track: hwnd}
			tme.Size = uint32(unsafe.Sizeof(tme))
			pTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			a.tracking = true
		}
		x, y := pointFromLParam(lp)
		a.setHot(a.hitTest(x, y))
		return 0
	case wmMouseLeave:
		a.tracking = false
		a.setHot(hit{})
		return 0
	case wmSetCursor:
		if k := a.hot.kind; loword(lp) == 1 && k != hitNone && k != hitRow { // HTCLIENT
			c, _, _ := pLoadCursorW.Call(0, idcHand)
			pSetCursor.Call(c)
			return 1
		}
	case wmLButtonUp:
		x, y := pointFromLParam(lp)
		switch h := a.hitTest(x, y); h.kind {
		case hitAdd:
			a.openDialog(nil)
		case hitRecheck:
			a.mon.CheckNow("")
		case hitView:
			a.setView(h.id)
		case hitColumn:
			switch {
			case a.sortCol != h.col:
				a.sortCol, a.sortDesc = h.col, h.col == 2 // status: worst first
			case a.sortDesc != (h.col == 2):
				a.sortCol = -1 // third click: back to the default order
			default:
				a.sortDesc = !a.sortDesc
			}
			invalidate(hwnd)
		case hitRow:
			a.selected = h.key
			invalidate(hwnd)
		case hitFilter:
			a.setFilter("")
		}
		return 0
	case wmLButtonDblClk:
		x, y := pointFromLParam(lp)
		if h := a.hitTest(x, y); h.kind == hitRow {
			a.command(cmdCheckHost, h.id)
		}
		return 0
	case wmContextMenu:
		p := point{int32(int16(loword(lp))), int32(int16(hiword(lp)))}
		if p.X == -1 && p.Y == -1 { // keyboard: menu key
			a.backgroundMenu()
			return 0
		}
		pScreenToClient.Call(hwnd, uintptr(unsafe.Pointer(&p)))
		if h := a.hitTest(p.X, p.Y); h.kind == hitRow {
			a.selected = h.key
			invalidate(hwnd)
			key := ""
			if !a.history {
				_, key, _ = strings.Cut(h.key, "\x00")
			}
			a.cardMenu(h.id, key)
		} else {
			a.backgroundMenu()
		}
		return 0
	case wmMouseWheel:
		delta := int32(int16(hiword(wp)))
		a.scroll -= delta * a.s(56) / 120
		a.clampScroll()
		invalidate(hwnd)
		return 0
	case wmChar:
		// Typing filters the rows; Backspace edits, Esc clears. Control
		// shortcuts (Ctrl+H sends a backspace) are handled in WM_KEYDOWN.
		if getKeyState(0x11) < 0 {
			return 0
		}
		switch r := rune(wp); {
		case r == 27:
			a.setFilter("")
		case r == 8:
			if a.filter != "" {
				_, n := utf8.DecodeLastRuneInString(a.filter)
				a.setFilter(a.filter[:len(a.filter)-n])
			}
		case r >= 32 && len(a.filter) < 40:
			a.setFilter(a.filter + string(r))
		}
		return 0
	case wmKeyDown:
		ctrl := getKeyState(0x11) < 0
		switch {
		case wp == 0x74: // F5
			a.mon.CheckNow("")
		case ctrl && wp == 'N':
			a.openDialog(nil)
		case ctrl && wp == 'H':
			if a.history {
				a.setView("Problems")
			} else {
				a.setView("History")
			}
		case wp == 0x21: // PageUp
			a.scroll -= clientRect(hwnd).h() * 3 / 4
		case wp == 0x22: // PageDown
			a.scroll += clientRect(hwnd).h() * 3 / 4
		case wp == 0x24: // Home
			a.scroll = 0
		case wp == 0x23: // End
			a.scroll = a.contentH
		}
		a.clampScroll()
		invalidate(hwnd)
		return 0
	case wmAppRefresh:
		a.refresh()
		return 0
	case wmAppNotify:
		a.flushNotifications()
		return 0
	case wmAppPinned:
		a.flushPins()
		return 0
	case wmCopyData:
		if id, ok := readOpen(lp); ok {
			a.focusHost(id)
			return 1
		}
		return 0
	case wmAppShow:
		a.show()
		return 0
	case wmAppTray:
		switch uint32(loword(lp)) {
		case wmLButtonUp, ninSelect, ninKeySelect, ninBalloonUserClick:
			a.show()
		case wmContextMenu, wmRButtonUp:
			a.trayMenu()
		}
		return 0
	case wmClose:
		a.hideToTray()
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(m), wp, lp)
	return r
}

var pGetKeyState = user32.NewProc("GetKeyState")

func getKeyState(vk int) int16 {
	r, _, _ := pGetKeyState.Call(uintptr(vk))
	return int16(r)
}

func fatal(text string) {
	messageBox(0, text, "Argus", mbIconWarning|mbTopmost)
	os.Exit(1)
}

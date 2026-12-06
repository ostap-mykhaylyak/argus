//go:build windows

package main

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unsafe"

	"argus/internal/monitor"
	"argus/internal/proto"
)

// The window is a wide, low status table: a toolbar, a header row and one
// coloured row per problem (or per check, in the All view).

type rowKind int

const (
	rowCheck rowKind = iota
	rowDown
	rowPaused
	rowPending
)

type row struct {
	hostID, key string
	host        string
	service     string
	info        string
	state       proto.State
	kind        rowKind
	lastCheck   time.Time
	since       time.Time
	attempt     string
	soft        bool // change not confirmed yet
	stale       bool // from the last report of a host now unreachable
	// History rows: an incident from start to end (zero while open).
	incident   bool
	start, end time.Time
	group      string
	// handled: acknowledged, or the host is in maintenance.
	handled bool
	samples []float64 // recent values, for the trend line
}

func (r row) key2() string { return r.hostID + "\x00" + r.key }

// severity orders rows worst first: down, critical, warning, unknown, then
// the same once handled (acknowledged, maintenance), then OK.
func (r row) severity() int {
	sev := r.state.Severity()
	switch r.kind {
	case rowDown:
		sev = 5
	case rowPaused, rowPending:
		return -1
	}
	if sev == 0 {
		return 0
	}
	if r.handled {
		return sev
	}
	return sev + 10
}

func (r row) statusText() string {
	switch r.kind {
	case rowDown:
		return "DOWN"
	case rowPaused:
		return "PAUSED"
	case rowPending:
		return "PENDING"
	}
	return r.state.String()
}

type column struct {
	title string
	width float64 // DIPs; 0 takes the rest
	text  func(r row) string
	cmp   func(a, b row) int
}

// cols are the columns of the current view.
func (a *app) cols() []column {
	if a.history {
		return historyColumns
	}
	return columns
}

var columns = []column{
	{"Host", 150, func(r row) string { return r.host }, func(a, b row) int {
		if c := cmp.Compare(strings.ToLower(a.group), strings.ToLower(b.group)); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.host), strings.ToLower(b.host))
	}},
	{"Service", 170, func(r row) string { return r.service }, func(a, b row) int { return cmp.Compare(strings.ToLower(a.service), strings.ToLower(b.service)) }},
	{"Status", 92, row.statusText, func(a, b row) int { return cmp.Compare(a.severity(), b.severity()) }},
	{"Last check", 92, func(r row) string { return clock(r.lastCheck) }, func(a, b row) int { return a.lastCheck.Compare(b.lastCheck) }},
	{"Duration", 112, func(r row) string { return duration(r.since) }, func(a, b row) int { return b.since.Compare(a.since) }},
	{"Attempt", 72, func(r row) string { return r.attempt }, func(a, b row) int { return cmp.Compare(a.attempt, b.attempt) }},
	{"Status information", 0, func(r row) string { return r.info }, func(a, b row) int { return cmp.Compare(a.info, b.info) }},
}

// historyColumns describe incidents: when they began, when they ended and
// how long they lasted.
var historyColumns = []column{
	columns[0],
	columns[1],
	columns[2],
	{"Started", 104, func(r row) string { return clock(r.start) }, func(a, b row) int { return a.start.Compare(b.start) }},
	{"Ended", 104, func(r row) string {
		if r.end.IsZero() {
			return "ongoing"
		}
		return clock(r.end)
	}, func(a, b row) int { return a.end.Compare(b.end) }},
	{"Duration", 112, func(r row) string { return r.lasted() }, func(a, b row) int { return cmp.Compare(a.span(), b.span()) }},
	{"Status information", 0, func(r row) string { return r.info }, func(a, b row) int { return cmp.Compare(a.info, b.info) }},
}

func (r row) span() time.Duration {
	if r.end.IsZero() {
		return time.Since(r.start)
	}
	return r.end.Sub(r.start)
}

func (r row) lasted() string {
	if r.start.IsZero() {
		return ""
	}
	return span(r.span())
}

func clock(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	if time.Since(t) > 20*time.Hour {
		return t.Format("02/01 15:04")
	}
	return t.Format("15:04:05")
}

func duration(since time.Time) string {
	if since.IsZero() {
		return ""
	}
	return span(time.Since(since))
}

func span(d time.Duration) string {
	d = max(d.Round(time.Second), 0)
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, h, m)
	case h > 0:
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	case m > 0:
		return fmt.Sprintf("%dm %ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func attemptText(m monitor.CheckMeta) string {
	if m.Attempts == 0 {
		return ""
	}
	return fmt.Sprintf("%d/%d", m.Attempt, m.Attempts)
}

// buildRows turns the statuses into table rows for the current view.
func (a *app) buildRows() []row {
	if a.history {
		return a.historyRows()
	}
	all := a.settings.ShowAll
	var rows []row
	for _, st := range a.statuses {
		h := st.Host
		base := row{hostID: h.ID, host: h.Name, group: h.Group, lastCheck: st.LastCheck}
		maint := ""
		if !st.Downtime.IsZero() {
			maint = "Maintenance until " + clock(st.Downtime) + " · "
		}
		handle := func(r *row) {
			if r.state == proto.OK && r.kind != rowDown {
				return
			}
			switch {
			case maint != "":
				r.handled, r.info = true, maint+r.info
			case st.Acked[r.key]:
				r.handled, r.info = true, "Acknowledged · "+r.info
			}
		}
		switch {
		case h.Paused:
			if all {
				r := base
				r.kind, r.key, r.service, r.info, r.lastCheck = rowPaused, monitor.HostKey, "", "Monitoring paused", time.Time{}
				rows = append(rows, r)
			}
			continue
		case !st.Polled:
			if all {
				r := base
				r.kind, r.key, r.info = rowPending, monitor.HostKey, "Connecting to "+h.Where()+"…"
				rows = append(rows, r)
			}
			continue
		case !st.Reachable:
			m := st.Meta[monitor.HostKey]
			r := base
			r.kind, r.key, r.state, r.info = rowDown, monitor.HostKey, proto.Critical, st.Err
			r.since, r.attempt, r.soft = m.Since, attemptText(m), m.Pending
			handle(&r)
			rows = append(rows, r)
			if !all || st.Report == nil {
				continue
			}
		}
		if st.Report == nil {
			continue
		}
		for _, c := range st.Report.Checks {
			if !all && c.State == proto.OK {
				continue
			}
			m := st.Meta[c.ID]
			r := base
			r.key, r.service, r.state, r.info = c.ID, c.Name, c.State, c.Summary
			r.since, r.attempt, r.soft = m.Since, attemptText(m), m.Pending
			r.stale = !st.Reachable
			r.samples = st.Samples[c.ID]
			handle(&r)
			rows = append(rows, r)
		}
	}
	rows = a.filtered(rows)
	col, desc := a.sortCol, a.sortDesc
	slices.SortStableFunc(rows, func(x, y row) int {
		if col >= 0 && col < len(columns) {
			if c := columns[col].cmp(x, y); c != 0 {
				if desc {
					return -c
				}
				return c
			}
		}
		if c := cmp.Compare(y.severity(), x.severity()); c != 0 {
			return c
		}
		if c := columns[0].cmp(x, y); c != 0 {
			return c
		}
		return columns[1].cmp(x, y)
	})
	return rows
}

// historyRows lists the incidents: open ones first, then newest first.
func (a *app) historyRows() []row {
	rows := make([]row, 0, len(a.incidents))
	for _, in := range a.incidents {
		r := row{
			hostID: in.HostID, key: fmt.Sprint(in.ID), host: in.Host, service: in.Name,
			state: in.Worst, info: in.Summary, incident: true, start: in.Start, end: in.End,
		}
		if in.Down() {
			r.kind, r.service = rowDown, "Host"
		}
		if !in.Open() && in.Reason != "recovered" {
			r.info = in.Reason + " · " + r.info
		}
		if _, h := a.hostByID(in.HostID); h != nil {
			r.group = h.Group
		}
		rows = append(rows, r)
	}
	rows = a.filtered(rows)
	cols := historyColumns
	col, desc := a.sortCol, a.sortDesc
	slices.SortStableFunc(rows, func(x, y row) int {
		if col >= 0 && col < len(cols) {
			if c := cols[col].cmp(x, y); c != 0 {
				if desc {
					return -c
				}
				return c
			}
		}
		if xo, yo := x.end.IsZero(), y.end.IsZero(); xo != yo {
			if xo {
				return -1
			}
			return 1
		}
		return y.start.Compare(x.start)
	})
	return rows
}

// filtered keeps the rows that contain the typed filter in the host, group,
// service or status information.
func (a *app) filtered(rows []row) []row {
	f := strings.ToLower(strings.TrimSpace(a.filter))
	if f == "" {
		return rows
	}
	return slices.DeleteFunc(rows, func(r row) bool {
		return !strings.Contains(strings.ToLower(r.group+" "+r.host+" "+r.service+" "+r.info), f)
	})
}

// Row palette: saturated rows for problems, so the state reads at a glance
// from across the room; plain dark rows for OK checks.
var (
	rowCrit    = rgb(0xD5302B)
	rowWarn    = rgb(0xEDC22F)
	rowUnknown = rgb(0xEB8A24)
	rowDownBg  = rgb(0x050506)
	rowDark    = rgb(0x1B1B1B)
)

func (a *app) rowColors(r row, i int) (bg, fg, status color) {
	switch {
	case r.incident && !r.end.IsZero():
		// Over: a plain row, the state only in the status column.
		bg, fg, status = colCard, colTextDim, stateColor(r.state)
		if r.kind == rowDown {
			status = rgb(0xFF6B66)
		}
	case r.kind == rowDown:
		bg, fg, status = rowDownBg, rgb(0xFFFFFF), rgb(0xFF6B66)
	case r.kind == rowPaused || r.kind == rowPending:
		bg, fg, status = colCard, colTextFade, colTextDim
	case r.state == proto.Critical:
		bg, fg, status = rowCrit, rgb(0xFFFFFF), rgb(0xFFFFFF)
	case r.state == proto.Warning:
		bg, fg, status = rowWarn, rowDark, rowDark
	case r.state == proto.Unknown:
		bg, fg, status = rowUnknown, rowDark, rowDark
	default:
		bg, fg, status = colCard, colText, colOK
	}
	if r.stale {
		bg, fg = bg.mix(colBg, 0.6), fg.mix(colBg, 0.35)
		status = status.mix(colBg, 0.35)
	} else if r.handled && (r.end.IsZero() || !r.incident) {
		// Known and taken care of: the colour stays, faded, so the row is
		// still recognisable but no longer shouts.
		bg = bg.mix(colBg, 0.72)
		fg = colTextDim
		status = stateColor(r.state).mix(colTextDim, 0.25)
		if r.kind == rowDown {
			status = rgb(0xFF6B66).mix(colTextDim, 0.25)
		}
	} else if r.soft && r.kind != rowPaused {
		bg = bg.mix(colBg, 0.3) // not confirmed yet
	}
	if i%2 == 1 {
		bg = bg.mix(rgb(0x000000), 0.07)
	}
	if a.hot.kind == hitRow && a.hot.key == r.key2() {
		bg = bg.mix(rgb(0xFFFFFF), 0.08)
	}
	return bg, fg, status
}

const (
	toolbarH = 48
	headerH  = 28
	rowH     = 26
)

// listTop is where rows start; with no rows the window is the toolbar only.
func (a *app) listTop() int32 {
	if len(a.rows) == 0 {
		return a.s(toolbarH)
	}
	return a.s(toolbarH + headerH)
}

// maxVisibleRows caps the automatic height at half the work area.
func (a *app) maxVisibleRows() int {
	wa := workArea()
	return max(3, int((wa.h()/2-a.s(toolbarH+headerH))/a.s(rowH)))
}

// wantClientHeight is the height that shows every row, up to the cap.
func (a *app) wantClientHeight() int32 {
	n := len(a.rows)
	if n == 0 {
		return a.s(toolbarH)
	}
	return a.s(toolbarH+headerH) + int32(min(n, a.maxVisibleRows()))*a.s(rowH)
}

// fitHeight resizes the window to its rows: just the toolbar when there is
// nothing to show, longer as problems appear. The width stays the user's.
func (a *app) fitHeight() {
	if a.hwnd == 0 {
		return
	}
	a.rows = a.buildRows()
	a.fixedClientH = a.wantClientHeight()
	if isIconic(a.hwnd) {
		return
	}
	if clientRect(a.hwnd).h() == a.fixedClientH {
		return
	}
	wr := windowRect(a.hwnd)
	pSetWindowPos.Call(a.hwnd, 0, 0, 0, uintptr(wr.w()), uintptr(a.windowHeight()), swpNoMove|swpNoZOrder|swpNoActivate)
}

// windowHeight converts the wanted client height to a window height.
func (a *app) windowHeight() int32 {
	r := rect{0, 0, 100, a.fixedClientH}
	pAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&r)), mainStyle, 0, wsExTopmost, uintptr(a.dpi))
	return r.h()
}

func (a *app) paint() {
	var ps paintStruct
	hdc, _, _ := pBeginPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer pEndPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))

	cr := clientRect(a.hwnd)
	if cr.w() <= 0 || cr.h() <= 0 {
		return
	}
	a.buf.ensure(hdc, cr.w(), cr.h())
	c := newCanvas(a.buf.dc)
	a.hits = a.hits[:0]
	a.rows = a.buildRows()

	c.fillRect(cr, colBg)
	if len(a.rows) > 0 {
		a.paintRows(c, cr)
		a.paintHeader(c, cr)
	}
	a.paintToolbar(c, cr)
	c.close()

	pBitBlt.Call(hdc, 0, 0, uintptr(cr.w()), uintptr(cr.h()), a.buf.dc, 0, 0, srcCopy)
}

// columnRects lays the columns out across width w.
func (a *app) columnRects(w int32) []rect {
	cols := a.cols()
	out := make([]rect, len(cols))
	x := int32(0)
	fixed := int32(0)
	for _, c := range cols {
		fixed += a.s(c.width)
	}
	rest := max(w-fixed, a.s(160))
	for i, c := range cols {
		cw := a.s(c.width)
		if c.width == 0 {
			cw = rest
		}
		out[i] = rect{x, 0, x + cw, 0}
		x += cw
	}
	return out
}

func (a *app) paintToolbar(c *canvas, cr rect) {
	h := a.s(toolbarH)
	c.fillRect(rect{0, 0, cr.Right, h}, colHeader)
	mid := h / 2
	pad := a.s(14)

	// The title bar already shows the icon and the name: the toolbar starts
	// with the host counters.
	x := pad

	// Host counters.
	var down, crit, warn, unk, ok int
	for _, st := range a.statuses {
		switch {
		case st.Host.Paused || !st.Polled:
		case st.Unhandled == proto.OK: // fine, or handled
			ok++
		case !st.Reachable:
			down++
		case st.Unhandled == proto.Critical:
			crit++
		case st.Unhandled == proto.Warning:
			warn++
		default:
			unk++
		}
	}
	ph := a.s(24)
	for _, p := range []struct {
		n     int
		label string
		col   color
	}{{down, "down", rgb(0xFF6B66)}, {crit, "critical", colCrit}, {warn, "warning", colWarn}, {unk, "unknown", rowUnknown}, {ok, "OK", colOK}} {
		label := fmt.Sprintf("%d %s", p.n, p.label)
		tw, _ := c.measure(label, a.font.smallBold)
		pw := tw + a.s(26)
		bg, fg, dot := p.col.alpha(0x26), p.col.mix(colText, 0.3), p.col
		if p.n == 0 {
			bg, fg, dot = colCard, colTextFade, colTextFade
		}
		r := rect{x, mid - ph/2, x + pw, mid + ph/2}
		c.fillRound(r, ph/2, bg)
		c.fillCircle(x+a.s(11), mid, a.s(6), dot)
		c.text(label, rect{x + a.s(19), r.Top, r.Right, r.Bottom}, a.font.smallBold, fg, dtSingleLine|dtVCenter)
		x += pw + a.s(6)
	}
	x += a.s(10)

	// Problems | All.
	segW := a.s(76)
	views := []string{"Problems", "All checks", "History"}
	seg := rect{x, mid - a.s(14), x + int32(len(views))*segW, mid + a.s(14)}
	c.fillRound(seg, a.s(7), colCard)
	for i, label := range views {
		r := rect{seg.Left + int32(i)*segW, seg.Top, seg.Left + int32(i+1)*segW, seg.Bottom}
		active := !a.history && i < 2 && a.settings.ShowAll == (i == 1) || a.history && i == 2
		if i == 2 && a.openIncidents() > 0 && !active {
			c.fillCircle(r.Right-a.s(9), r.Top+a.s(8), a.s(3), colCrit)
		}
		fg := colTextDim
		if active {
			c.fillRound(rect{r.Left + a.s(3), r.Top + a.s(3), r.Right - a.s(3), r.Bottom - a.s(3)}, a.s(5), colBorderHi)
			fg = colText
		} else if a.hot.kind == hitView && a.hot.id == label {
			fg = colText
		}
		c.text(label, r, a.font.smallBold, fg, dtCenter|dtSingleLine|dtVCenter)
		a.hits = append(a.hits, hit{r: r, kind: hitView, id: label})
	}
	x = seg.Right + a.s(12)

	// The filter, while one is typed: a pill that clears it when clicked.
	if a.filter != "" {
		label := "Filter: " + a.filter + "   ✕"
		tw, _ := c.measure(label, a.font.smallBold)
		r := rect{x, mid - ph/2, x + tw + a.s(24), mid + ph/2}
		bg := colAccent.alpha(0x30)
		if a.hot.kind == hitFilter {
			bg = colAccent.alpha(0x50)
		}
		c.fillRound(r, ph/2, bg)
		c.text(label, r, a.font.smallBold, colText, dtCenter|dtSingleLine|dtVCenter)
		a.hits = append(a.hits, hit{r: r, kind: hitFilter})
		x = r.Right + a.s(12)
	}

	// Right side: buttons, then the last update time.
	right := cr.Right - pad
	btn := func(label string, kind hitKind, primary bool) {
		tw, _ := c.measure(label, a.font.smallBold)
		bw := tw + a.s(24)
		r := rect{right - bw, mid - a.s(14), right, mid + a.s(14)}
		hot := a.hot.kind == kind
		bg, fg := colCard, colText
		if primary {
			bg, fg = colAccent, rgb(0xFFFFFF)
			if hot {
				bg = colAccentHi
			}
		} else if hot {
			bg = colCardHot
		}
		c.fillRound(r, a.s(7), bg)
		if !primary {
			c.strokeRound(r, a.s(7), colBorderHi, 1)
		}
		c.text(label, r, a.font.smallBold, fg, dtCenter|dtSingleLine|dtVCenter)
		a.hits = append(a.hits, hit{r: r, kind: kind})
		right = r.Left - a.s(8)
	}
	btn("+ Add", hitAdd, true)
	btn("Recheck all", hitRecheck, false)
	var last time.Time
	for _, st := range a.statuses {
		if st.LastCheck.After(last) {
			last = st.LastCheck
		}
	}
	info := "No hosts"
	if !last.IsZero() {
		info = "Updated " + clock(last)
	} else if len(a.statuses) > 0 {
		info = "Connecting…"
	}
	if a.settings.Muted {
		info = "Muted · " + info
	}
	// With nothing listed the toolbar is the whole window, so it says why.
	if len(a.rows) == 0 {
		msg, col := a.quietMessage()
		mw, _ := c.measure(msg, a.font.smallBold)
		if mw+a.s(20) < right-x {
			if col == colOK {
				w := float32(a.s(2))
				cy := float32(mid)
				c.line(float32(x), cy, float32(x+a.s(4)), cy+float32(a.s(4)), w, colOK)
				c.line(float32(x+a.s(4)), cy+float32(a.s(4)), float32(x+a.s(11)), cy-float32(a.s(4)), w, colOK)
			} else {
				c.fillCircle(x+a.s(5), mid, a.s(8), col)
			}
			c.text(msg, rect{x + a.s(18), 0, right, h}, a.font.smallBold, colText, dtSingleLine|dtVCenter|dtEndEllipsis)
			x += a.s(18) + mw + a.s(16)
		}
	}
	if right-x > a.s(60) {
		col := colTextDim
		if a.settings.Muted {
			col = colWarn.mix(colTextDim, 0.3)
		}
		c.text(info, rect{x, 0, right - a.s(4), h}, a.font.small, col, dtSingleLine|dtVCenter|dtRight|dtEndEllipsis)
	}
	if len(a.rows) > 0 {
		c.fillRect(rect{0, h - 1, cr.Right, h}, colBorder)
	}
}

func (a *app) paintHeader(c *canvas, cr rect) {
	top := a.s(toolbarH)
	h := a.s(headerH)
	c.fillRect(rect{0, top, cr.Right, top + h}, colHeader)
	columns := a.cols()
	for i, cr2 := range a.columnRects(cr.w()) {
		r := rect{cr2.Left, top, cr2.Right, top + h}
		col := colTextDim
		if a.hot.kind == hitColumn && a.hot.id == columns[i].title {
			col = colText
		}
		label := columns[i].title
		if a.sortCol == i {
			col = colText
			if a.sortDesc {
				label += "  ▼"
			} else {
				label += "  ▲"
			}
		}
		c.text(label, rect{r.Left + a.s(10), r.Top, r.Right - a.s(4), r.Bottom}, a.font.smallBold, col, dtSingleLine|dtVCenter|dtEndEllipsis)
		if i > 0 {
			c.fillRect(rect{r.Left, r.Top + a.s(7), r.Left + 1, r.Bottom - a.s(7)}, colBorder)
		}
		a.hits = append(a.hits, hit{r: r, kind: hitColumn, id: columns[i].title, col: i})
	}
	c.fillRect(rect{0, top + h - 1, cr.Right, top + h}, colBorder)
}

func (a *app) paintRows(c *canvas, cr rect) {
	top := a.listTop()
	rh := a.s(rowH)
	a.contentH = int32(len(a.rows)) * rh
	cols := a.columnRects(cr.w())
	columns := a.cols()
	y := top - a.scroll
	for i, r := range a.rows {
		rr := rect{0, y, cr.Right, y + rh}
		y += rh
		if rr.Bottom <= top || rr.Top >= cr.Bottom {
			continue
		}
		bg, fg, stCol := a.rowColors(r, i)
		c.fillRect(rr, bg)
		for ci, col := range cols {
			cell := rect{col.Left + a.s(10), rr.Top, col.Right - a.s(6), rr.Bottom}
			font, tc := a.font.small, fg
			if ci == 2 {
				font, tc = a.font.smallBold, stCol
			}
			if ci == 0 && r.kind != rowPaused {
				font = a.font.smallBold
			}
			if ci == 0 && r.group != "" {
				// The group, dim, before the name.
				g := r.group + " · "
				gw, _ := c.measure(g, a.font.small)
				gw = min(gw, cell.w()/2)
				c.text(g, rect{cell.Left, cell.Top, cell.Left + gw, cell.Bottom}, a.font.small, tc.mix(bg, 0.4), dtSingleLine|dtVCenter|dtEndEllipsis)
				cell.Left += gw
			}
			if ci == len(cols)-1 && len(r.samples) >= 3 {
				sw := a.s(72)
				if cell.w() > sw+a.s(120) {
					spark := rect{cell.Right - sw - a.s(6), rr.Top + a.s(6), cell.Right - a.s(10), rr.Bottom - a.s(6)}
					a.sparkline(c, spark, r.samples, tc.mix(bg, 0.25))
					cell.Right = spark.Left - a.s(10)
				}
			}
			c.text(columns[ci].text(r), cell, font, tc, dtSingleLine|dtVCenter|dtEndEllipsis)
		}
		if a.selected == r.key2() {
			c.strokeRound(rect{rr.Left + 1, rr.Top, rr.Right - 1, rr.Bottom}, a.s(2), colAccentHi, float32(max(a.s(1.5), 1)))
		}
		vis := rr
		vis.Top = max(vis.Top, top)
		a.hits = append(a.hits, hit{r: vis, kind: hitRow, id: r.hostID, key: r.key2()})
	}

	view := cr.h() - top
	if a.contentH > view {
		trackH := view - a.s(6)
		th := max(trackH*view/a.contentH, a.s(24))
		ty := top + a.s(3) + (trackH-th)*a.scroll/max(a.contentH-view, 1)
		c.fillRound(rect{cr.Right - a.s(7), ty, cr.Right - a.s(3), ty + th}, a.s(2), colBorderHi.alpha(0xC0))
	}
}

// sparkline draws the recent values as a line, scaled to their own range
// (percentages to at least 0–100 is too flat to read; a trend is what
// matters here).
func (a *app) sparkline(c *canvas, r rect, v []float64, col color) {
	lo, hi := v[0], v[0]
	for _, x := range v {
		lo, hi = min(lo, x), max(hi, x)
	}
	if span := hi - lo; span < max(hi*0.05, 1e-6) {
		mid := (hi + lo) / 2
		pad := max(hi*0.05, 0.5)
		lo, hi = mid-pad, mid+pad
	}
	w := float32(max(a.s(1.4), 1))
	step := float32(r.w()) / float32(len(v)-1)
	y := func(x float64) float32 {
		return float32(r.Bottom) - float32((x-lo)/(hi-lo))*float32(r.h())
	}
	for i := 1; i < len(v); i++ {
		x0 := float32(r.Left) + step*float32(i-1)
		c.line(x0, y(v[i-1]), x0+step, y(v[i]), w, col)
	}
	last := v[len(v)-1]
	c.fillCircle(r.Right, int32(y(last)), a.s(4), col)
}

// quietMessage explains an empty table.
func (a *app) quietMessage() (string, color) {
	n := len(a.statuses)
	switch {
	case a.filter != "":
		return "Nothing matches \"" + a.filter + "\" · Esc clears the filter", colTextDim
	case a.history:
		since := a.mon.Started.Format("15:04")
		if time.Since(a.mon.Started) > 20*time.Hour {
			since = a.mon.Started.Format("02/01 15:04")
		}
		return "No incidents since " + since + " · the history is kept in memory only", colOK
	case n == 0:
		return "Nothing monitored yet: click + Add", colAccent
	case a.settings.ShowAll:
		return "Waiting for the first results", colTextDim
	}
	polled := 0
	for _, st := range a.statuses {
		if st.Polled && !st.Host.Paused {
			polled++
		}
	}
	if polled == 0 {
		return "Waiting for the first results", colTextDim
	}
	return fmt.Sprintf("All %d %s OK", polled, plural(polled, "host", "hosts")), colOK
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (a *app) openIncidents() int {
	n := 0
	for _, in := range a.incidents {
		if in.Open() {
			n++
		}
	}
	return n
}

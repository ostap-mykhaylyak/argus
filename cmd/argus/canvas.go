//go:build windows

package main

import (
	"math"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Shapes are drawn with GDI+ (anti-aliased, alpha); text with GDI DrawText,
// which gives crisp ClearType on the opaque back buffer.

var (
	gdiplus = windows.NewLazySystemDLL("gdiplus.dll")

	pGdiplusStartup         = gdiplus.NewProc("GdiplusStartup")
	pGdipCreateFromHDC      = gdiplus.NewProc("GdipCreateFromHDC")
	pGdipDeleteGraphics     = gdiplus.NewProc("GdipDeleteGraphics")
	pGdipSetSmoothingMode   = gdiplus.NewProc("GdipSetSmoothingMode")
	pGdipSetPixelOffsetMode = gdiplus.NewProc("GdipSetPixelOffsetMode")
	pGdipFlush              = gdiplus.NewProc("GdipFlush")
	pGdipCreateSolidFill    = gdiplus.NewProc("GdipCreateSolidFill")
	pGdipDeleteBrush        = gdiplus.NewProc("GdipDeleteBrush")
	pGdipCreatePen1         = gdiplus.NewProc("GdipCreatePen1")
	pGdipDeletePen          = gdiplus.NewProc("GdipDeletePen")
	pGdipCreatePath         = gdiplus.NewProc("GdipCreatePath")
	pGdipDeletePath         = gdiplus.NewProc("GdipDeletePath")
	pGdipAddPathArc         = gdiplus.NewProc("GdipAddPathArc")
	pGdipAddPathLine        = gdiplus.NewProc("GdipAddPathLine")
	pGdipClosePathFigure    = gdiplus.NewProc("GdipClosePathFigure")
	pGdipFillPath           = gdiplus.NewProc("GdipFillPath")
	pGdipDrawPath           = gdiplus.NewProc("GdipDrawPath")
	pGdipFillEllipse        = gdiplus.NewProc("GdipFillEllipse")
	pGdipFillRectangle      = gdiplus.NewProc("GdipFillRectangle")
	pGdipDrawLine           = gdiplus.NewProc("GdipDrawLine")
	pGdipSetPenStartCap     = gdiplus.NewProc("GdipSetPenStartCap")
	pGdipSetPenEndCap       = gdiplus.NewProc("GdipSetPenEndCap")
)

func startGDIPlus() error {
	input := struct {
		Version                  uint32
		DebugEventCallback       uintptr
		SuppressBackgroundThread int32
		SuppressExternalCodecs   int32
	}{Version: 1}
	var token uintptr
	r, _, _ := pGdiplusStartup.Call(uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&input)), 0)
	if r != 0 {
		return windows.Errno(r)
	}
	return nil
}

// f passes a float32 to a Win32 call. On amd64 Go loads the first four
// arguments into both integer and XMM registers, and later ones go on the
// stack as raw bits, so the bit pattern works in every position.
func f(v float32) uintptr { return uintptr(math.Float32bits(v)) }

type color struct{ r, g, b, a uint8 }

func rgb(hex uint32) color {
	return color{uint8(hex >> 16), uint8(hex >> 8), uint8(hex), 255}
}

func (c color) ref() uint32  { return uint32(c.r) | uint32(c.g)<<8 | uint32(c.b)<<16 }
func (c color) argb() uint32 { return uint32(c.a)<<24 | uint32(c.r)<<16 | uint32(c.g)<<8 | uint32(c.b) }

func (c color) alpha(a uint8) color { c.a = a; return c }

// mix blends c toward o by t (0..1), opaque. For text over a known background.
func (c color) mix(o color, t float64) color {
	l := func(a, b uint8) uint8 { return uint8(float64(a) + (float64(b)-float64(a))*t + 0.5) }
	return color{l(c.r, o.r), l(c.g, o.g), l(c.b, o.b), 255}
}

type canvas struct {
	hdc uintptr
	g   uintptr
}

func newCanvas(hdc uintptr) *canvas {
	c := &canvas{hdc: hdc}
	pGdipCreateFromHDC.Call(hdc, uintptr(unsafe.Pointer(&c.g)))
	pGdipSetSmoothingMode.Call(c.g, 4)   // AntiAlias
	pGdipSetPixelOffsetMode.Call(c.g, 4) // Half: shapes line up with pixels
	pSetBkMode.Call(hdc, bkTransparent)
	return c
}

func (c *canvas) close() { pGdipDeleteGraphics.Call(c.g) }

func (c *canvas) brush(col color) uintptr {
	var b uintptr
	pGdipCreateSolidFill.Call(uintptr(col.argb()), uintptr(unsafe.Pointer(&b)))
	return b
}

func (c *canvas) roundPath(r rect, radius float32) uintptr {
	var p uintptr
	pGdipCreatePath.Call(0, uintptr(unsafe.Pointer(&p)))
	x, y := float32(r.Left), float32(r.Top)
	w, h := float32(r.w()), float32(r.h())
	d := min(radius*2, w, h)
	if d <= 0.5 {
		pGdipAddPathLine.Call(p, f(x), f(y), f(x+w), f(y))
		pGdipAddPathLine.Call(p, f(x+w), f(y), f(x+w), f(y+h))
		pGdipAddPathLine.Call(p, f(x+w), f(y+h), f(x), f(y+h))
	} else {
		pGdipAddPathArc.Call(p, f(x), f(y), f(d), f(d), f(180), f(90))
		pGdipAddPathArc.Call(p, f(x+w-d), f(y), f(d), f(d), f(270), f(90))
		pGdipAddPathArc.Call(p, f(x+w-d), f(y+h-d), f(d), f(d), f(0), f(90))
		pGdipAddPathArc.Call(p, f(x), f(y+h-d), f(d), f(d), f(90), f(90))
	}
	pGdipClosePathFigure.Call(p)
	return p
}

func (c *canvas) fillRound(r rect, radius int32, col color) {
	if r.w() <= 0 || r.h() <= 0 {
		return
	}
	p := c.roundPath(r, float32(radius))
	b := c.brush(col)
	pGdipFillPath.Call(c.g, b, p)
	pGdipDeleteBrush.Call(b)
	pGdipDeletePath.Call(p)
}

// strokeRound draws a border inside r.
func (c *canvas) strokeRound(r rect, radius int32, col color, width float32) {
	var p uintptr
	pGdipCreatePath.Call(0, uintptr(unsafe.Pointer(&p)))
	hw := width / 2
	x, y := float32(r.Left)+hw, float32(r.Top)+hw
	w, h := float32(r.w())-width, float32(r.h())-width
	d := min(float32(radius)*2-width, w, h)
	pGdipAddPathArc.Call(p, f(x), f(y), f(d), f(d), f(180), f(90))
	pGdipAddPathArc.Call(p, f(x+w-d), f(y), f(d), f(d), f(270), f(90))
	pGdipAddPathArc.Call(p, f(x+w-d), f(y+h-d), f(d), f(d), f(0), f(90))
	pGdipAddPathArc.Call(p, f(x), f(y+h-d), f(d), f(d), f(90), f(90))
	pGdipClosePathFigure.Call(p)
	var pen uintptr
	pGdipCreatePen1.Call(uintptr(col.argb()), f(width), 2 /* UnitPixel */, uintptr(unsafe.Pointer(&pen)))
	pGdipDrawPath.Call(c.g, pen, p)
	pGdipDeletePen.Call(pen)
	pGdipDeletePath.Call(p)
}

func (c *canvas) fillRect(r rect, col color) {
	b := c.brush(col)
	pGdipFillRectangle.Call(c.g, b, f(float32(r.Left)), f(float32(r.Top)), f(float32(r.w())), f(float32(r.h())))
	pGdipDeleteBrush.Call(b)
}

func (c *canvas) fillCircle(cx, cy int32, d int32, col color) {
	b := c.brush(col)
	x := float32(cx) - float32(d)/2
	y := float32(cy) - float32(d)/2
	pGdipFillEllipse.Call(c.g, b, f(x), f(y), f(float32(d)), f(float32(d)))
	pGdipDeleteBrush.Call(b)
}

// line draws a round-capped stroke (used for the plus and check glyphs).
func (c *canvas) line(x1, y1, x2, y2 float32, width float32, col color) {
	var pen uintptr
	pGdipCreatePen1.Call(uintptr(col.argb()), f(width), 2, uintptr(unsafe.Pointer(&pen)))
	pGdipSetPenStartCap.Call(pen, 2) // LineCapRound
	pGdipSetPenEndCap.Call(pen, 2)
	pGdipDrawLine.Call(c.g, pen, f(x1), f(y1), f(x2), f(y2))
	pGdipDeletePen.Call(pen)
}

// text draws s in r. GDI+ output is flushed first so the order holds.
func (c *canvas) text(s string, r rect, font uintptr, col color, flags uint32) {
	if s == "" {
		return
	}
	pGdipFlush.Call(c.g, 1)
	old, _, _ := pSelectObject.Call(c.hdc, font)
	pSetTextColor.Call(c.hdc, uintptr(col.ref()))
	u, _ := windows.UTF16FromString(s)
	pDrawTextW.Call(c.hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&r)), uintptr(flags|dtNoPrefix))
	pSelectObject.Call(c.hdc, old)
}

// measure returns the single-line size of s.
func (c *canvas) measure(s string, font uintptr) (int32, int32) {
	return measureText(c.hdc, s, font, 0)
}

func measureText(hdc uintptr, s string, font uintptr, wrapWidth int32) (int32, int32) {
	if s == "" {
		s = " "
	}
	old, _, _ := pSelectObject.Call(hdc, font)
	u, _ := windows.UTF16FromString(s)
	r := rect{Right: wrapWidth}
	flags := uint32(dtCalcRect | dtNoPrefix | dtSingleLine)
	if wrapWidth > 0 {
		flags = dtCalcRect | dtNoPrefix | dtWordBreak
	}
	pDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&r)), uintptr(flags))
	pSelectObject.Call(hdc, old)
	return r.w(), r.h()
}

// newFont creates a Segoe UI font of pt points at dpi.
func newFont(pt float64, weight int32, dpi uint32) uintptr {
	h := -int32(pt*float64(dpi)/72 + 0.5)
	face := "Segoe UI"
	if weight >= 600 {
		face = "Segoe UI Semibold"
		weight = 400
		if pt >= 14 {
			face = "Segoe UI"
			weight = 700
		}
	}
	fnt, _, _ := pCreateFontW.Call(uintptr(h), 0, 0, 0, uintptr(weight), 0, 0, 0,
		1 /* DEFAULT_CHARSET */, 0, 0, 5 /* CLEARTYPE_QUALITY */, 0, ptr(utf16p(face)))
	return fnt
}

func deleteObject(h uintptr) {
	if h != 0 {
		pDeleteObject.Call(h)
	}
}

// backBuffer is a memory DC the size of the client area.
type backBuffer struct {
	dc, bmp, old uintptr
	w, h         int32
}

func (b *backBuffer) ensure(hdc uintptr, w, h int32) {
	if b.dc != 0 && b.w == w && b.h == h {
		return
	}
	b.release()
	b.dc, _, _ = pCreateCompatibleDC.Call(hdc)
	b.bmp, _, _ = pCreateCompatibleBitmap.Call(hdc, uintptr(max(w, 1)), uintptr(max(h, 1)))
	b.old, _, _ = pSelectObject.Call(b.dc, b.bmp)
	b.w, b.h = w, h
}

func (b *backBuffer) release() {
	if b.dc == 0 {
		return
	}
	pSelectObject.Call(b.dc, b.old)
	pDeleteObject.Call(b.bmp)
	pDeleteDC.Call(b.dc)
	*b = backBuffer{}
}

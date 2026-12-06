//go:build windows

package main

import "argus/internal/proto"

// One dark palette, close to Windows 11's own dark surfaces.
var (
	colBg       = rgb(0x0E1014)
	colHeader   = rgb(0x0E1014)
	colCard     = rgb(0x171A21)
	colCardHot  = rgb(0x1C2029)
	colBorder   = rgb(0x262B35)
	colBorderHi = rgb(0x363C49)
	colField    = rgb(0x111318)
	colText     = rgb(0xE8EAEE)
	colTextDim  = rgb(0x9AA1AD)
	colTextFade = rgb(0x6B7280)
	colAccent   = rgb(0x4F8CFF)
	colAccentHi = rgb(0x6A9EFF)
	colTrack    = rgb(0x242833)

	colOK      = rgb(0x22C55E)
	colWarn    = rgb(0xF5A524)
	colCrit    = rgb(0xF04444)
	colUnknown = rgb(0x8B93A7)
	colPaused  = rgb(0x5B6270)
)

func stateColor(s proto.State) color {
	switch s {
	case proto.OK:
		return colOK
	case proto.Warning:
		return colWarn
	case proto.Critical:
		return colCrit
	default:
		return colUnknown
	}
}

func stateLabel(s proto.State) string {
	switch s {
	case proto.OK:
		return "OK"
	case proto.Warning:
		return "Warning"
	case proto.Critical:
		return "Critical"
	default:
		return "Unknown"
	}
}

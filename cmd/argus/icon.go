//go:build windows

package main

import (
	"bytes"
	"image"
	"image/png"
	"math"
	"os"
	"unsafe"
)

// makeIcon draws the argus mark at size px: an eye seen head-on, iris ring
// and pupil in col. Drawn in code so the binary needs no files.
func makeIcon(size int32, col color) uintptr {
	bi := bitmapInfoHeader{
		Size: uint32(unsafe.Sizeof(bitmapInfoHeader{})), Width: size, Height: -size,
		Planes: 1, BitCount: 32,
	}
	var bits unsafe.Pointer
	hbmColor, _, _ := pCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hbmColor == 0 {
		return 0
	}
	px := unsafe.Slice((*uint32)(bits), size*size)
	copy(px, markPixels(size, col))
	mask := make([]byte, ((size+15)/16)*2*size)
	hbmMask, _, _ := pCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&mask[0])))
	ii := iconInfo{FIcon: 1, HbmMask: hbmMask, HbmColor: hbmColor}
	h, _, _ := pCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	deleteObject(hbmColor)
	deleteObject(hbmMask)
	return h
}

// markPixels renders the mark as straight-alpha ARGB pixels, top row first.
func markPixels(size int32, col color) []uint32 {
	px := make([]uint32, size*size)
	s := float64(size)
	c := s / 2
	outerR := s/2 - 0.5
	ringW := math.Max(s*0.12, 1.4)
	dotR := s * 0.2
	const ss = 4 // 4x4 supersampling
	for y := range size {
		for x := range size {
			var hits float64
			for sy := range ss {
				for sx := range ss {
					fx := float64(x) + (float64(sx)+0.5)/ss - c
					fy := float64(y) + (float64(sy)+0.5)/ss - c
					d := math.Hypot(fx, fy)
					if (d <= outerR && d >= outerR-ringW) || d <= dotR {
						hits++
					}
				}
			}
			a := uint32(math.Min(hits/(ss*ss), 1)*255 + 0.5)
			px[y*size+x] = a<<24 | uint32(col.r)<<16 | uint32(col.g)<<8 | uint32(col.b)
		}
	}
	return px
}

// writeMarkPNG saves the mark as a PNG, for toast notifications.
func writeMarkPNG(path string, size int32, col color) error {
	img := image.NewNRGBA(image.Rect(0, 0, int(size), int(size)))
	for i, p := range markPixels(size, col) {
		img.Pix[i*4+0] = uint8(p >> 16)
		img.Pix[i*4+1] = uint8(p >> 8)
		img.Pix[i*4+2] = uint8(p)
		img.Pix[i*4+3] = uint8(p >> 24)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func destroyIcon(h uintptr) {
	if h != 0 {
		pDestroyIcon.Call(h)
	}
}

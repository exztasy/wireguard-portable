//go:build windows

package desktop

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"unsafe"
)

// makeStatusIcon generates a crisp 32x32 anti-aliased shield/ring PNG in memory
// and converts it directly into a native Win32 HICON via CreateIconFromResourceEx.
func makeStatusIcon(primary, accent color.RGBA) uintptr {
	const size = 32
	img := image.NewRGBA(image.Rect(0, 0, size, size))

	cx, cy := float64(size-1)/2.0, float64(size-1)/2.0

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			r := math.Hypot(dx, dy)

			// Outer rounded badge (radius ~14)
			outerAlpha := smoothStep(14.8, 13.4, r)
			if outerAlpha <= 0 {
				continue
			}

			// Base dark graphite disc
			col := color.RGBA{R: 15, G: 23, B: 34, A: uint8(outerAlpha * 255)}

			// Outer colored status ring (r between 10.2 and 13.6)
			ringOuter := smoothStep(13.8, 12.6, r)
			ringInner := smoothStep(9.8, 11.0, r)
			ring := ringOuter * ringInner
			if ring > 0 {
				col = blendRGBA(col, primary, ring)
			}

			// Inner stylized WireGuard / tunnel chevron & core dot
			core := smoothStep(5.2, 3.8, r)
			if core > 0 {
				col = blendRGBA(col, accent, core)
			}

			// Small bright highlight dot at center
			dot := smoothStep(2.2, 1.2, r)
			if dot > 0 {
				col = blendRGBA(col, color.RGBA{R: 248, G: 250, B: 252, A: 255}, dot*0.9)
			}

			col.A = uint8(math.Round(outerAlpha * 255))
			img.SetRGBA(x, y, col)
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return 0
	}
	pngData := buf.Bytes()
	if len(pngData) == 0 {
		return 0
	}

	hicon, _, _ := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&pngData[0])),
		uintptr(len(pngData)),
		1,          // fIcon = TRUE
		0x00030000, // dwVer for PNG icons (Windows Vista+)
		size,
		size,
		0,
	)
	return hicon
}

func smoothStep(edge0, edge1, x float64) float64 {
	t := (x - edge0) / (edge1 - edge0)
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return t * t * (3 - 2*t)
}

func blendRGBA(dst, src color.RGBA, t float64) color.RGBA {
	inv := 1.0 - t
	return color.RGBA{
		R: uint8(math.Round(float64(dst.R)*inv + float64(src.R)*t)),
		G: uint8(math.Round(float64(dst.G)*inv + float64(src.G)*t)),
		B: uint8(math.Round(float64(dst.B)*inv + float64(src.B)*t)),
		A: 255,
	}
}

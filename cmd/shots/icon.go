package main

import (
	"image"
	"image/color"
	"image/png"
	"os"
)

type iconPalette struct {
	bg, surface, surfAlt, border   color.RGBA
	cyan, cyanDim, emerald, red    color.RGBA
	amber, magenta                 color.RGBA
}

func defaultIconPalette() iconPalette {
	return iconPalette{
		bg:      color.RGBA{11, 17, 23, 255},
		surface: color.RGBA{18, 26, 35, 255},
		surfAlt: color.RGBA{24, 34, 48, 255},
		border:  color.RGBA{30, 41, 59, 255},
		cyan:    color.RGBA{0, 217, 255, 255},
		cyanDim: color.RGBA{13, 59, 76, 255},
		emerald: color.RGBA{16, 225, 145, 255},
		red:     color.RGBA{239, 68, 68, 255},
		amber:   color.RGBA{245, 158, 11, 255},
		magenta: color.RGBA{232, 121, 249, 255},
	}
}

func writeIcon(path string) error {
	const sz = 256
	img := image.NewRGBA(image.Rect(0, 0, sz, sz))
	pal := defaultIconPalette()

	drawIconBackdrop(img, sz, pal)
	drawUSBTrident(img, pal)
	drawXRayScanline(img, sz, pal)
	drawShieldBadge(img, 184, 182, pal)

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func drawIconBackdrop(img *image.RGBA, sz int, pal iconPalette) {
	fillBox(img, 0, 0, sz, sz, pal.bg)
	fillRoundedBox(img, 12, 12, sz-24, sz-24, 28, pal.surface)
	strokeRoundedBox(img, 12, 12, sz-24, sz-24, 28, 4, pal.cyanDim)
	strokeRoundedBox(img, 16, 16, sz-32, sz-32, 24, 2, pal.border)

	// Subtle X-Ray diagnostic grid
	for g := 44; g < sz-36; g += 28 {
		fillBox(img, 24, g, sz-48, 1, pal.surfAlt)
		fillBox(img, g, 24, 1, sz-48, pal.surfAlt)
	}
}

func drawUSBTrident(img *image.RGBA, pal iconPalette) {
	const cx = 124
	// Outer glow halo on shaft
	fillBox(img, cx-10, 62, 20, 132, pal.cyanDim)
	// Central shaft
	fillBox(img, cx-6, 62, 12, 132, pal.cyan)

	// Top arrowhead triangle
	for row := range 28 {
		half := (row * 22) / 28
		fillBox(img, cx-half, 36+row, half*2+1, 2, pal.cyan)
	}

	// Bottom USB hub circle
	drawDisc(img, cx, 198, 22, pal.cyanDim)
	drawDisc(img, cx, 198, 16, pal.cyan)
	drawDisc(img, cx, 198, 7, pal.bg)

	// Left branch to circle node
	drawThickLine(img, cx, 152, cx-44, 118, 10, pal.cyan)
	fillBox(img, cx-49, 86, 10, 34, pal.cyan)
	drawDisc(img, cx-44, 82, 17, pal.cyanDim)
	drawDisc(img, cx-44, 82, 12, pal.emerald)

	// Right branch to square node
	drawThickLine(img, cx, 136, cx+44, 102, 10, pal.cyan)
	fillBox(img, cx+39, 76, 10, 28, pal.cyan)
	fillBox(img, cx+31, 62, 26, 26, pal.cyanDim)
	fillBox(img, cx+34, 65, 20, 20, pal.amber)
}

func drawXRayScanline(img *image.RGBA, sz int, pal iconPalette) {
	const y = 132
	// Red-to-emerald split X-Ray laser bar
	fillBox(img, 24, y-4, sz-48, 9, color.RGBA{18, 42, 54, 255})
	fillBox(img, 26, y-1, 102, 3, pal.emerald)
	fillBox(img, 128, y-1, 102, 3, pal.red)
	// Reticle ticks
	for _, tx := range []int{44, 84, 164, 204} {
		fillBox(img, tx, y-9, 3, 19, pal.cyan)
	}
}

func drawShieldBadge(img *image.RGBA, cx, cy int, pal iconPalette) {
	// Outer shield silhouette
	for dy := -34; dy <= 34; dy++ {
		half := shieldHalfWidth(dy, 32)
		if half > 0 {
			fillBox(img, cx-half, cy+dy, half*2, 1, pal.emerald)
		}
	}
	for dy := -29; dy <= 28; dy++ {
		half := shieldHalfWidth(dy, 27)
		if half > 0 {
			fillBox(img, cx-half, cy+dy, half*2, 1, pal.bg)
		}
	}
	// Crisp emerald checkmark inside shield
	drawThickLine(img, cx-12, cy+1, cx-3, cy+11, 5, pal.emerald)
	drawThickLine(img, cx-3, cy+11, cx+14, cy-10, 5, pal.emerald)
}

func shieldHalfWidth(dy, maxW int) int {
	if dy < -maxW || dy > maxW {
		return 0
	}
	if dy < 2 {
		return maxW
	}
	t := float64(dy-2) / float64(maxW-2)
	return int(float64(maxW) * (1.0 - t*t))
}

func fillBox(img *image.RGBA, x, y, w, h int, col color.RGBA) {
	b := img.Bounds()
	x0, y0 := max(b.Min.X, x), max(b.Min.Y, y)
	x1, y1 := min(b.Max.X, x+w), min(b.Max.Y, y+h)
	for py := y0; py < y1; py++ {
		for px := x0; px < x1; px++ {
			img.SetRGBA(px, py, col)
		}
	}
}

func fillRoundedBox(img *image.RGBA, x, y, w, h, r int, col color.RGBA) {
	fillBox(img, x+r, y, w-2*r, h, col)
	fillBox(img, x, y+r, w, h-2*r, col)
	drawDisc(img, x+r, y+r, r, col)
	drawDisc(img, x+w-r-1, y+r, r, col)
	drawDisc(img, x+r, y+h-r-1, r, col)
	drawDisc(img, x+w-r-1, y+h-r-1, r, col)
}

func strokeRoundedBox(img *image.RGBA, x, y, w, h, r, thick int, col color.RGBA) {
	fillRoundedBox(img, x, y, w, h, r, col)
	fillRoundedBox(img, x+thick, y+thick, w-2*thick, h-2*thick, max(2, r-thick), color.RGBA{18, 26, 35, 255})
}

func drawDisc(img *image.RGBA, cx, cy, r int, col color.RGBA) {
	b := img.Bounds()
	for dy := -r; dy <= r; dy++ {
		for dx := -r; dx <= r; dx++ {
			if dx*dx+dy*dy <= r*r {
				px, py := cx+dx, cy+dy
				if px >= b.Min.X && px < b.Max.X && py >= b.Min.Y && py < b.Max.Y {
					img.SetRGBA(px, py, col)
				}
			}
		}
	}
}

func drawThickLine(img *image.RGBA, x0, y0, x1, y1, thick int, col color.RGBA) {
	steps := max(absInt(x1-x0), absInt(y1-y0))
	if steps == 0 {
		drawDisc(img, x0, y0, thick/2, col)
		return
	}
	r := max(1, thick/2)
	for i := 0; i <= steps; i++ {
		px := x0 + (x1-x0)*i/steps
		py := y0 + (y1-y0)*i/steps
		drawDisc(img, px, py, r, col)
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// mkicon draws the AgentV Shield app icon (a shield with a check mark) as a
// 1024x1024 PNG; `npx tauri icon` derives the platform icon set from it.
package main

import (
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

func main() {
	const n = 1024
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	fill := color.NRGBA{0x1f, 0x4e, 0x8c, 0xff}
	edge := color.NRGBA{0x12, 0x30, 0x5a, 0xff}
	mark := color.NRGBA{0xff, 0xff, 0xff, 0xff}
	inShield := func(x, y, inset float64) bool {
		// top band from y=96 to 560 is a rounded rectangle; below it the
		// sides curve to a point at y=960.
		cx := n / 2.0
		top, mid, tip := 96+inset, 560.0, 960-inset*1.4
		half := 384 - inset
		if y < top || y > tip {
			return false
		}
		if y <= mid {
			return math.Abs(x-cx) <= half
		}
		t := (y - mid) / (tip - mid)
		return math.Abs(x-cx) <= half*math.Sqrt(1-t*t)
	}
	segDist := func(px, py, ax, ay, bx, by float64) float64 {
		dx, dy := bx-ax, by-ay
		t := math.Max(0, math.Min(1, ((px-ax)*dx+(py-ay)*dy)/(dx*dx+dy*dy)))
		return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
	}
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			fx, fy := float64(x)+.5, float64(y)+.5
			switch {
			case !inShield(fx, fy, 0):
				continue
			case !inShield(fx, fy, 36):
				img.SetNRGBA(x, y, edge)
			default:
				img.SetNRGBA(x, y, fill)
			}
			if segDist(fx, fy, 330, 520, 460, 650) < 46 || segDist(fx, fy, 460, 650, 710, 370) < 46 {
				img.SetNRGBA(x, y, mark)
			}
		}
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
}

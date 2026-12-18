package artifact

import (
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// GenerateQRPNG encodes content as a PNG QR code image.
func GenerateQRPNG(content string, size int) ([]byte, error) {
	if size <= 0 || size > 1024 {
		size = 320
	}
	return qrcode.Encode(content, qrcode.Medium, size)
}

// GenerateQRSVG renders a clean, scalable SVG QR code with quiet zone.
func GenerateQRSVG(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	bm := qr.Bitmap()
	n := len(bm)
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, n, n)
	b.WriteString(`<rect width="100%" height="100%" fill="#ffffff"/>`)
	b.WriteString(`<path fill="#0f172a" d="`)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if bm[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x, y)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

// GenerateQRTerminal renders a compact, scannable UTF-8 half-block QR code for terminals.
func GenerateQRTerminal(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	bm := qr.Bitmap()
	n := len(bm)
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			top := bm[y][x]
			bot := false
			if y+1 < n {
				bot = bm[y+1][x]
			}
			// Invert visually for standard dark terminals (light background = white blocks).
			switch {
			case !top && !bot:
				b.WriteString("█")
			case !top && bot:
				b.WriteString("▀")
			case top && !bot:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

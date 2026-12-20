package artifact

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"io"
)

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

// IsCgBIPNG reports whether data is an Apple iPhone-optimized (CgBI) PNG.
func IsCgBIPNG(data []byte) bool {
	if len(data) < 24 || !bytes.Equal(data[:8], pngSignature) {
		return false
	}
	return string(data[12:16]) == "CgBI"
}

// NormalizePNG converts Apple CgBI-crushed PNGs (found inside Xcode-built IPAs)
// into standard web-renderable PNGs. Standard PNGs are returned unchanged.
func NormalizePNG(data []byte) ([]byte, error) {
	if len(data) < 24 || !bytes.Equal(data[:8], pngSignature) {
		return nil, fmt.Errorf("not a png")
	}
	if !IsCgBIPNG(data) {
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxIconDimension || cfg.Height > maxIconDimension || int64(cfg.Width)*int64(cfg.Height) > maxIconPixels {
			return nil, fmt.Errorf("png dimensions %dx%d exceed limit", cfg.Width, cfg.Height)
		}
		return data, nil
	}
	return decodeCgBIPNG(data)
}

func decodeCgBIPNG(data []byte) ([]byte, error) {
	var (
		width, height int
		bitDepth      byte
		colorType     byte
		idat          bytes.Buffer
	)

	off := 8
	for off+8 <= len(data) {
		chunkLen := int(binary.BigEndian.Uint32(data[off : off+4]))
		chunkType := string(data[off+4 : off+8])
		off += 8
		if chunkLen < 0 || off+chunkLen+4 > len(data) {
			return nil, fmt.Errorf("truncated png chunk %q", chunkType)
		}
		payload := data[off : off+chunkLen]
		off += chunkLen + 4 // skip data + CRC

		switch chunkType {
		case "IHDR":
			if len(payload) < 13 {
				return nil, fmt.Errorf("invalid IHDR length")
			}
			width = int(binary.BigEndian.Uint32(payload[0:4]))
			height = int(binary.BigEndian.Uint32(payload[4:8]))
			bitDepth = payload[8]
			colorType = payload[9]
			interlace := payload[12]
			if width <= 0 || height <= 0 || width > maxIconDimension || height > maxIconDimension || int64(width)*int64(height) > maxIconPixels {
				return nil, fmt.Errorf("unsupported CgBI dimensions %dx%d", width, height)
			}
			if bitDepth != 8 || (colorType != 6 && colorType != 2) || interlace != 0 {
				return nil, fmt.Errorf("unsupported CgBI format depth=%d color=%d interlace=%d", bitDepth, colorType, interlace)
			}
		case "IDAT":
			if idat.Len()+len(payload) > 4<<20 {
				return nil, fmt.Errorf("CgBI IDAT exceeds size limit")
			}
			idat.Write(payload)
		case "IEND":
			off = len(data)
		}
	}
	if width == 0 || height == 0 || idat.Len() == 0 {
		return nil, fmt.Errorf("incomplete CgBI png")
	}

	bpp := 4
	if colorType == 2 {
		bpp = 3
	}
	stride := width * bpp
	expectedLen := height * (1 + stride)

	fr := flate.NewReader(bytes.NewReader(idat.Bytes()))
	raw, err := io.ReadAll(io.LimitReader(fr, int64(expectedLen)+1))
	_ = fr.Close()
	if err != nil {
		return nil, fmt.Errorf("inflate CgBI IDAT: %w", err)
	}
	if len(raw) < expectedLen {
		return nil, fmt.Errorf("short CgBI scanlines: got %d want %d", len(raw), expectedLen)
	}

	prev := make([]byte, stride)
	cur := make([]byte, stride)
	img := image.NewNRGBA(image.Rect(0, 0, width, height))

	for y := 0; y < height; y++ {
		rowStart := y * (1 + stride)
		filterType := raw[rowStart]
		src := raw[rowStart+1 : rowStart+1+stride]
		copy(cur, src)

		switch filterType {
		case 0: // None
		case 1: // Sub
			for i := bpp; i < stride; i++ {
				cur[i] += cur[i-bpp]
			}
		case 2: // Up
			for i := 0; i < stride; i++ {
				cur[i] += prev[i]
			}
		case 3: // Average
			for i := 0; i < stride; i++ {
				var a int
				if i >= bpp {
					a = int(cur[i-bpp])
				}
				cur[i] += byte((a + int(prev[i])) / 2)
			}
		case 4: // Paeth
			for i := 0; i < stride; i++ {
				var a, c byte
				if i >= bpp {
					a = cur[i-bpp]
					c = prev[i-bpp]
				}
				b := prev[i]
				cur[i] += paethPredictor(a, b, c)
			}
		default:
			return nil, fmt.Errorf("unknown png filter %d", filterType)
		}

		dstOff := y * img.Stride
		for x := 0; x < width; x++ {
			si := x * bpp
			di := dstOff + x*4
			// CgBI stores channels in BGRA (premultiplied alpha) or BGR order.
			bVal, gVal, rVal := cur[si], cur[si+1], cur[si+2]
			aVal := byte(255)
			if bpp == 4 {
				aVal = cur[si+3]
				if aVal == 0 {
					rVal, gVal, bVal = 0, 0, 0
				} else if aVal < 255 {
					rVal = unpremultiply(rVal, aVal)
					gVal = unpremultiply(gVal, aVal)
					bVal = unpremultiply(bVal, aVal)
				}
			}
			img.Pix[di] = rVal
			img.Pix[di+1] = gVal
			img.Pix[di+2] = bVal
			img.Pix[di+3] = aVal
		}
		copy(prev, cur)
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, fmt.Errorf("encode standard png: %w", err)
	}
	return out.Bytes(), nil
}

func unpremultiply(c, a byte) byte {
	v := (int(c)*255 + int(a)/2) / int(a)
	if v > 255 {
		return 255
	}
	return byte(v)
}

func paethPredictor(a, b, c byte) byte {
	ia, ib, ic := int(a), int(b), int(c)
	p := ia + ib - ic
	pa := absInt(p - ia)
	pb := absInt(p - ib)
	pc := absInt(p - ic)
	if pa <= pb && pa <= pc {
		return a
	}
	if pb <= pc {
		return b
	}
	return c
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

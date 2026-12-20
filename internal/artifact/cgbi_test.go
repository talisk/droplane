package artifact

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"image/png"
	"testing"
)

func makeChunk(typ string, payload []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(payload)))
	buf.WriteString(typ)
	buf.Write(payload)
	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(typ))
	_, _ = crc.Write(payload)
	_ = binary.Write(&buf, binary.BigEndian, crc.Sum32())
	return buf.Bytes()
}

func TestNormalizePNG_DecrushesAppleCgBI(t *testing.T) {
	// Build a 2x1 CgBI RGBA PNG with pixel0=(R=200,G=100,B=50,A=255) and pixel1=(R=100,G=50,B=25,A=128 premultiplied as 50,25,13)
	var cgbi bytes.Buffer
	cgbi.Write(pngSignature)
	cgbi.Write(makeChunk("CgBI", []byte{0x50, 0x00, 0x20, 0x06}))

	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], 2) // width
	binary.BigEndian.PutUint32(ihdr[4:8], 1) // height
	ihdr[8] = 8                              // bit depth
	ihdr[9] = 6                              // RGBA
	cgbi.Write(makeChunk("IHDR", ihdr))

	// Raw scanline (filter=0, BGRA premultiplied)
	scanline := []byte{
		0,                 // filter None
		50, 100, 200, 255, // B, G, R, A -> (200, 100, 50, 255)
		13, 25, 50, 128, // B, G, R, A -> unpremultiplied (~100, ~50, ~26, 128)
	}
	var idatRaw bytes.Buffer
	fw, _ := flate.NewWriter(&idatRaw, flate.DefaultCompression)
	_, _ = fw.Write(scanline)
	_ = fw.Close()
	cgbi.Write(makeChunk("IDAT", idatRaw.Bytes()))
	cgbi.Write(makeChunk("IEND", nil))

	if !IsCgBIPNG(cgbi.Bytes()) {
		t.Fatal("expected IsCgBIPNG to be true")
	}

	std, err := NormalizePNG(cgbi.Bytes())
	if err != nil {
		t.Fatalf("NormalizePNG failed: %v", err)
	}
	if IsCgBIPNG(std) {
		t.Fatal("normalized PNG must not contain CgBI chunk")
	}

	img, err := png.Decode(bytes.NewReader(std))
	if err != nil {
		t.Fatalf("standard png.Decode failed on normalized output: %v", err)
	}
	r0, g0, b0, a0 := img.At(0, 0).RGBA()
	if r0>>8 != 200 || g0>>8 != 100 || b0>>8 != 50 || a0>>8 != 255 {
		t.Fatalf("unexpected pixel 0: (%d,%d,%d,%d)", r0>>8, g0>>8, b0>>8, a0>>8)
	}
}

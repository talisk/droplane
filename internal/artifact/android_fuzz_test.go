package artifact

import (
	"encoding/hex"
	"testing"
)

// Generated Android manifests with a range of string-pool lengths and
// attribute counts should pass validation only with their full XML chunk.
func FuzzAndroidManifestFraming(f *testing.F) {
	f.Add([]byte("Droplane"), uint8(1))
	f.Add(make([]byte, 70), uint8(6))
	f.Fuzz(func(t *testing.T, data []byte, count uint8) {
		if len(data) > 2048 {
			return
		}
		doc := buildAXMLWithRepeatedAttr("pkg"+hex.EncodeToString(data), 1+int(count)%32)
		if err := validateAndroidBinaryBuffer(doc, 0x0003); err != nil {
			t.Fatalf("complete document: %v", err)
		}
		if validateAndroidBinaryBuffer(doc[:len(doc)-1], 0x0003) == nil || validateAndroidBinaryBuffer(doc, 0x0002) == nil {
			t.Fatal("unexpected framing or type accepted")
		}
	})
}

package util

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTweakUint16(t *testing.T) {
	for _, nonce := range []uint16{0, 1, 255, 256, 257, 32768, 65535} {
		for _, spare := range []int{0, 2} {
			prefix := make([]byte, 3, 3+spare)
			copy(prefix, []byte{1, 2, 3})
			want := binary.LittleEndian.AppendUint16(bytes.Clone(prefix), nonce)
			if got := tweakUint16(prefix, nonce); !bytes.Equal(got, want) {
				t.Fatalf("nonce %d encoded as %x, want %x", nonce, got, want)
			}
		}
	}
}

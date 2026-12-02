package util_test

import (
	"bytes"
	"testing"

	"github.com/trailofbits/ml-dsa/internal/ring"
	"github.com/trailofbits/ml-dsa/internal/util"
)

var packingCases = []struct {
	mode string
	bits uint8
}{
	{"simple", 4}, {"simple", 6}, {"simple", 10},
	{"closed", 1}, {"closed", 2},
	{"open", 12}, {"open", 17}, {"open", 19},
}

func TestBitPackingOracle(t *testing.T) {
	for i := range packingCases {
		for _, input := range [][]byte{{0}, {255}, {0x55, 0xaa}, {0, 1, 2, 3, 255}} {
			checkBitPacking(t, uint8(i), input)
		}
	}
}

func FuzzBitPacking(f *testing.F) {
	for i := range packingCases {
		for _, input := range [][]byte{{0}, {255}, {0x55, 0xaa}, {0, 1, 2, 3, 255}} {
			f.Add(uint8(i), input)
		}
	}
	f.Fuzz(checkBitPacking)
}

func checkBitPacking(t *testing.T, selector uint8, data []byte) {
	t.Helper()
	if len(data) == 0 {
		return
	}
	cfg := packingCases[int(selector)%len(packingCases)]
	width := cfg.bits
	limit := uint32(1) << width
	switch cfg.mode {
	case "closed":
		limit = 2*limit + 1
		width += 2
	case "open":
		limit *= 2
		width++
	}
	var poly ring.Rz
	// The oracle writes one bit at a time; the implementation packs chunks.
	want := make([]byte, len(poly)*int(width)/8)
	for i := range poly {
		value := uint32(0)
		for j := range 4 {
			value |= uint32(data[(4*i+j)%len(data)]) << (8 * j)
		}
		value %= limit
		poly[i] = int32(value)
		if cfg.mode != "simple" {
			poly[i] = (1 << cfg.bits) - int32(value)
		}
		for bit := range int(width) {
			if value&(1<<bit) != 0 {
				index := i*int(width) + bit
				want[index/8] |= 1 << (index % 8)
			}
		}
	}
	var packed []byte
	var decoded ring.Rz
	switch cfg.mode {
	case "simple":
		packed = util.SimpleBitPack(poly, cfg.bits)
		decoded = util.SimpleBitUnpack(want, cfg.bits)
	case "closed":
		packed = util.BitPackClosed(poly, cfg.bits)
		var err error
		decoded, err = util.BitUnpackClosed(want, cfg.bits)
		if err != nil {
			t.Fatal(err)
		}
	case "open":
		packed = util.BitPack(poly, cfg.bits)
		decoded = util.BitUnpack(want, cfg.bits)
	}
	if !bytes.Equal(packed, want) || decoded != poly {
		t.Fatalf("%s packing with %d bits disagrees with the bit oracle", cfg.mode, cfg.bits)
	}
}

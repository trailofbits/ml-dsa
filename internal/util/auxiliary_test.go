package util

import (
	"bytes"
	"testing"

	"github.com/trailofbits/ml-dsa/internal/params"
	"github.com/trailofbits/ml-dsa/internal/ring"
)

func TestSampleInBall(t *testing.T) {
	for _, cfg := range []*params.Cfg{params.MLDSA44Cfg, params.MLDSA65Cfg, params.MLDSA87Cfg} {
		t.Run(cfg.Name, func(t *testing.T) {
			for _, fill := range []byte{0, 1, 255} {
				buf := make([]byte, cfg.Lambda/4)
				for i := range buf {
					buf[i] = fill
				}
				sample := SampleInBall(cfg, buf)
				count := 0
				for _, v := range sample {
					if v < -1 || v > 1 {
						t.Fatalf("invalid challenge coefficient: %d", v)
					}
					if v != 0 {
						count++
					}
				}
				if count != int(cfg.Tau) {
					t.Fatalf("challenge weight = %d, want %d", count, cfg.Tau)
				}
			}
		})
	}
}

func TestSampleInBallKnownAnswers(t *testing.T) {
	// Generated independently with Python's hashlib.shake_256 and a streaming
	// Fisher-Yates reference. Each seed reaches the accepted j == i boundary.
	for _, tc := range []struct {
		cfg                *params.Cfg
		fill               byte
		positive, negative []int
	}{
		{params.MLDSA44Cfg, 6,
			[]int{8, 13, 56, 69, 83, 89, 91, 93, 94, 164, 165, 175, 234, 237, 244, 250},
			[]int{0, 10, 12, 23, 41, 87, 105, 110, 115, 120, 147, 159, 162, 169, 196, 199, 218, 221, 229, 230, 241, 245, 247}},
		{params.MLDSA65Cfg, 2,
			[]int{32, 47, 52, 55, 63, 66, 71, 81, 94, 171, 177, 178, 183, 190, 207, 214},
			[]int{10, 17, 25, 35, 53, 61, 72, 76, 77, 88, 89, 110, 116, 134, 136, 147, 148, 151, 155, 162, 166, 167, 179, 180, 182, 185, 188, 206, 218, 222, 225, 235, 242}},
		{params.MLDSA87Cfg, 4,
			[]int{7, 13, 15, 20, 29, 31, 38, 81, 85, 95, 98, 100, 106, 107, 112, 139, 143, 149, 155, 187, 198, 209, 211, 220},
			[]int{30, 36, 39, 42, 47, 48, 62, 71, 74, 84, 87, 91, 101, 111, 120, 130, 133, 159, 162, 165, 169, 185, 186, 190, 192, 219, 221, 225, 230, 234, 235, 240, 242, 244, 246, 253}},
	} {
		t.Run(tc.cfg.Name, func(t *testing.T) {
			var want ring.Rz
			for _, i := range tc.positive {
				want[i] = 1
			}
			for _, i := range tc.negative {
				want[i] = -1
			}
			seed := bytes.Repeat([]byte{tc.fill}, int(tc.cfg.Lambda/4))
			if got := SampleInBall(tc.cfg, seed); got != want {
				t.Fatal("challenge differs from the independent known answer")
			}
		})
	}
}

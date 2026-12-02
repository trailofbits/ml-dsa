package util

import (
	"testing"

	"github.com/trailofbits/ml-dsa/internal/params"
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

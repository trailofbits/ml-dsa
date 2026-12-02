package util_test

import (
	"bytes"
	"testing"

	"github.com/trailofbits/ml-dsa/internal/params"
	"github.com/trailofbits/ml-dsa/internal/util"
)

func TestHintBitUnpackRejectsNonCanonical(t *testing.T) {
	for _, cfg := range []*params.Cfg{params.MLDSA44Cfg, params.MLDSA65Cfg, params.MLDSA87Cfg} {
		t.Run(cfg.Name, func(t *testing.T) {
			for _, kind := range []string{"too many", "decreasing count", "duplicate", "unsorted", "padding"} {
				t.Run(kind, func(t *testing.T) {
					data := make([]byte, int(cfg.K)+int(cfg.Omega))
					switch kind {
					case "too many":
						data[cfg.Omega] = cfg.Omega + 1
					case "decreasing count":
						data[cfg.Omega] = 1
					case "duplicate", "unsorted":
						data[0], data[1] = 2, 2
						if kind == "unsorted" {
							data[1] = 1
						}
						for i := range cfg.K {
							data[int(cfg.Omega)+int(i)] = 2
						}
					case "padding":
						data[0] = 1
					}
					if _, err := util.HintBitUnpack(cfg.K, cfg.Omega, data); err == nil {
						t.Fatal("accepted a noncanonical hint encoding")
					}
				})
			}
		})
	}
}

func FuzzHintBitUnpack(f *testing.F) {
	configs := []*params.Cfg{params.MLDSA44Cfg, params.MLDSA65Cfg, params.MLDSA87Cfg}
	for i, cfg := range configs {
		empty := make([]byte, int(cfg.K)+int(cfg.Omega))
		f.Add(uint8(i), empty)
		full := bytes.Clone(empty)
		for j := range cfg.Omega {
			full[j] = j
		}
		for j := range cfg.K {
			full[int(cfg.Omega)+int(j)] = cfg.Omega
		}
		f.Add(uint8(i), full)
		last := bytes.Clone(empty)
		last[0] = 255
		last[len(last)-1] = 1
		f.Add(uint8(i), last)
		bad := bytes.Clone(full)
		bad[1] = bad[0]
		f.Add(uint8(i), bad)
	}
	f.Fuzz(func(t *testing.T, parameter uint8, data []byte) {
		cfg := configs[parameter%3]
		if len(data) != int(cfg.K)+int(cfg.Omega) {
			return
		}
		hints, err := util.HintBitUnpack(cfg.K, cfg.Omega, data)
		if err != nil {
			return
		}
		if !bytes.Equal(util.HintBitPack(cfg.K, cfg.Omega, hints), data) {
			t.Fatal("accepted a noncanonical hint encoding")
		}
		weight := 0
		for _, poly := range hints {
			for _, bit := range poly {
				if bit != 0 && bit != 1 {
					t.Fatal("decoded a nonbinary hint")
				}
				weight += int(bit)
			}
		}
		if weight > int(cfg.Omega) {
			t.Fatal("decoded too many hints")
		}
	})
}

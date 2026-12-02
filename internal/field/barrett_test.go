package field_test

import (
	"testing"

	"github.com/trailofbits/ml-dsa/internal/field"
)

func TestMulBarrettCorrection(t *testing.T) {
	// These products leave a provisional Barrett remainder above q. Random
	// multiplication tests rarely reach this correction branch.
	for _, a := range []uint32{q - 2, q - 3, q - 4, q - 5} {
		b := uint32(q - 1)
		got := field.NewFromReduced(a).Mul(field.NewFromReduced(b)).Reduced()
		want := uint32(uint64(a) * uint64(b) % q)
		if got != want {
			t.Fatalf("%d * %d mod q = %d, want %d", a, b, got, want)
		}
	}
}

package options_test

import (
	"crypto"
	"testing"

	"github.com/trailofbits/ml-dsa/options"
)

func TestHashFunc(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts *options.Options
		want crypto.Hash
	}{
		{"nil", nil, 0},
		{"pure", &options.Options{}, 0},
		{"hash", &options.Options{Hash: crypto.SHA256}, crypto.SHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.opts.HashFunc(); got != tc.want {
				t.Fatalf("HashFunc() = %v, want %v", got, tc.want)
			}
		})
	}
}

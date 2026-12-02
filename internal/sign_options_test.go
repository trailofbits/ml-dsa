package internal

import (
	"bytes"
	"testing"

	"github.com/trailofbits/ml-dsa/options"
)

func TestVerifyRejectsOverlongContext(t *testing.T) {
	for _, cfg := range ps {
		t.Run(cfg.Name, func(t *testing.T) {
			sk, err := FromSeed(cfg, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("overlong context")
			ctx := bytes.Repeat([]byte{1}, 256)
			// Construct a mathematically valid signature with a wrapped context
			// length. The public verifier must enforce the 255-byte limit.
			mprime := append([]byte{0, 0}, ctx...)
			mprime = append(mprime, msg...)
			sig := sk.SignInternal(mprime, make([]byte, 32))
			pk := sk.Public()
			if !pk.VerifyInternal(mprime, sig) {
				t.Fatal("invalid test signature")
			}
			if pk.Verify(msg, sig, &options.Options{Context: string(ctx)}) {
				t.Fatal("verified a signature with an overlong context")
			}
		})
	}
}

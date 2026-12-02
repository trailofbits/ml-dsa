// Copyright 2025 Trail of Bits. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package mldsa44_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"testing"

	mldsa44 "github.com/trailofbits/ml-dsa/mldsa44"
	options "github.com/trailofbits/ml-dsa/options"
)

func Example() {
	pub, priv, err := mldsa44.GenerateKeyPair(nil)
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte("Hello, world!")

	sig, err := priv.Sign(nil, msg, nil)
	if err != nil {
		log.Fatal(err)
	}

	ok := pub.Verify(msg, sig)
	fmt.Println(ok)
	// Output: true
}

func ExamplePublicKey_VerifyWithOptions() {
	pub, priv, err := mldsa44.GenerateKeyPair(nil)
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte("Hello, world!")

	sig, err := priv.Sign(nil, msg, &options.Options{Context: "test"})
	if err != nil {
		log.Fatal(err)
	}

	ok := pub.VerifyWithOptions(msg, sig, &options.Options{Context: "test"})
	fmt.Println(ok)
	// Output: true
}

func FuzzSignAndVerify(f *testing.F) {
	f.Add([]byte{0}, []byte{}, []byte{})
	f.Add([]byte{1}, []byte("Hello, world!"), []byte("context"))
	f.Add(bytes.Repeat([]byte{255}, 32), []byte{0, 255}, bytes.Repeat([]byte{255}, 255))
	f.Add([]byte{3}, []byte{0}, bytes.Repeat([]byte{0}, 256))

	f.Fuzz(func(t *testing.T, keySeed, msg, ctx []byte) {
		seed := sha256.Sum256(keySeed)
		pub, priv, err := mldsa44.GenerateKeyPair(bytes.NewReader(seed[:]))
		if err != nil {
			t.Fatalf("generate key pair: %v", err)
		}

		opts := &options.Options{Context: string(ctx)}
		randomness := sha256.Sum256(append(bytes.Clone(keySeed), 0))
		sig, err := priv.Sign(bytes.NewReader(randomness[:]), msg, opts)
		if len(ctx) > 255 {
			if err == nil {
				t.Fatal("signed with an overlong context")
			}
			return
		}
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if !pub.VerifyWithOptions(msg, sig, opts) {
			t.Fatal("signature failed to verify")
		}
		if len(ctx) == 0 && !pub.Verify(msg, sig) {
			t.Fatal("signature failed to verify with default options")
		}

		if pub.VerifyWithOptions(append(bytes.Clone(msg), 0), sig, opts) {
			t.Fatal("signature verified for a different message")
		}
		wrongContext := bytes.Clone(ctx)
		if len(wrongContext) == 0 {
			wrongContext = []byte{1}
		} else {
			wrongContext[0] ^= 1
		}
		if pub.VerifyWithOptions(msg, sig, &options.Options{Context: string(wrongContext)}) {
			t.Fatal("signature verified for a different context")
		}
		otherSeed := seed
		otherSeed[0] ^= 1
		otherPub, _, err := mldsa44.GenerateKeyPair(bytes.NewReader(otherSeed[:]))
		if err != nil {
			t.Fatal(err)
		}
		if otherPub.VerifyWithOptions(msg, sig, opts) {
			t.Fatal("signature verified with a different public key")
		}
		for _, malformed := range [][]byte{nil, sig[:len(sig)-1], append(bytes.Clone(sig), 0)} {
			if pub.VerifyWithOptions(msg, malformed, opts) {
				t.Fatal("signature with an invalid length verified")
			}
		}
		index := int(binary.LittleEndian.Uint16(seed[:2])) % len(sig)
		sig[index] ^= 1
		if pub.VerifyWithOptions(msg, sig, opts) {
			t.Fatal("modified signature verified")
		}
	})
}

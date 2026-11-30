// Copyright 2025 Trail of Bits. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package mldsa65_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"testing"

	mldsa65 "github.com/trailofbits/ml-dsa/mldsa65"
	options "github.com/trailofbits/ml-dsa/options"
)

func Example() {
	pub, priv, err := mldsa65.GenerateKeyPair(nil)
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
	pub, priv, err := mldsa65.GenerateKeyPair(nil)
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
	f.Add(uint64(0), []byte{}, []byte{})
	f.Add(uint64(1), []byte("Hello, world!"), []byte("context"))
	f.Add(uint64(2), []byte{0, 255}, bytes.Repeat([]byte{255}, 255))
	f.Add(uint64(3), []byte{0}, bytes.Repeat([]byte{0}, 256))

	f.Fuzz(func(t *testing.T, keySeed uint64, msg, ctx []byte) {
		seed := make([]byte, 32)
		binary.LittleEndian.PutUint64(seed, keySeed)
		pub, priv, err := mldsa65.GenerateKeyPair(bytes.NewReader(seed))
		if err != nil {
			t.Fatalf("generate key pair: %v", err)
		}

		opts := &options.Options{Context: string(ctx)}
		sig, err := priv.Sign(bytes.NewReader(make([]byte, 32)), msg, opts)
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

		sig[0] ^= 1
		if pub.VerifyWithOptions(msg, sig, opts) {
			t.Fatal("modified signature verified")
		}
	})
}

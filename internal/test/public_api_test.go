package mldsa_test

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/trailofbits/ml-dsa/internal/params"
	"github.com/trailofbits/ml-dsa/mldsa44"
	"github.com/trailofbits/ml-dsa/mldsa65"
	"github.com/trailofbits/ml-dsa/mldsa87"
	"github.com/trailofbits/ml-dsa/options"
)

type publicKey interface {
	Bytes() []byte
	Verify([]byte, []byte) bool
	VerifyWithOptions([]byte, []byte, *options.Options) bool
}

type privateKey interface {
	crypto.Signer
	Seed() ([]byte, error)
	EncodeExpanded() []byte
}

func TestPublicAPI(t *testing.T) {
	t.Run("ML-DSA-44", func(t *testing.T) {
		checkPublicAPI(t, params.MLDSA44Cfg, mldsa44.GenerateKeyPair, mldsa44.PublicKeyFromBytes, mldsa44.PrivateKeyFromSeed, mldsa44.PrivateKeyFromExpanded)
	})
	t.Run("ML-DSA-65", func(t *testing.T) {
		checkPublicAPI(t, params.MLDSA65Cfg, mldsa65.GenerateKeyPair, mldsa65.PublicKeyFromBytes, mldsa65.PrivateKeyFromSeed, mldsa65.PrivateKeyFromExpanded)
	})
	t.Run("ML-DSA-87", func(t *testing.T) {
		checkPublicAPI(t, params.MLDSA87Cfg, mldsa87.GenerateKeyPair, mldsa87.PublicKeyFromBytes, mldsa87.PrivateKeyFromSeed, mldsa87.PrivateKeyFromExpanded)
	})
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

// A short read without an error exercises Sign's separate byte-count check.
type shortReader struct{}

func (shortReader) Read(p []byte) (int, error) { return len(p) - 1, nil }

func checkPublicAPI[PK publicKey, SK privateKey](t *testing.T, cfg *params.Cfg,
	generate func(io.Reader) (PK, SK, error), decodePublic func([]byte) (PK, error),
	fromSeed, fromExpanded func([]byte) (SK, error),
) {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub, priv, err := generate(bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	encodedPublic, expanded := pub.Bytes(), priv.EncodeExpanded()
	if len(encodedPublic) != int(cfg.PkSize) || len(expanded) != int(cfg.SkSize) {
		t.Fatal("incorrect serialized key size")
	}
	decodedPublic, err := decodePublic(bytes.Clone(encodedPublic))
	if err != nil {
		t.Fatal(err)
	}
	seedKey, err := fromSeed(bytes.Clone(seed))
	if err != nil {
		t.Fatal(err)
	}
	expandedKey, err := fromExpanded(bytes.Clone(expanded))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("round trips", func(t *testing.T) {
		if !bytes.Equal(decodedPublic.Bytes(), encodedPublic) || !bytes.Equal(seedKey.EncodeExpanded(), expanded) || !bytes.Equal(expandedKey.EncodeExpanded(), expanded) {
			t.Fatal("key serialization did not round trip")
		}
		gotSeed, err := priv.Seed()
		if err != nil || !bytes.Equal(gotSeed, seed) {
			t.Fatalf("incorrect seed: %x, %v", gotSeed, err)
		}
		if _, err := expandedKey.Seed(); err == nil {
			t.Fatal("exported a seed from an expanded key")
		}
		for _, sk := range []SK{priv, seedKey, expandedKey} {
			pk, ok := sk.Public().(interface{ Bytes() []byte })
			if !ok || !bytes.Equal(pk.Bytes(), encodedPublic) {
				t.Fatal("private key returned an incorrect public key")
			}
		}
		msg := []byte("public API round trip")
		var expected []byte
		for _, sk := range []SK{priv, seedKey, expandedKey} {
			sig, err := sk.Sign(bytes.NewReader(make([]byte, 32)), msg, nil)
			if err != nil || !decodedPublic.Verify(msg, sig) {
				t.Fatalf("round-tripped key failed to sign: %v", err)
			}
			if expected != nil && !bytes.Equal(sig, expected) {
				t.Fatal("deterministic signatures differ after key import")
			}
			expected = sig
		}
	})

	t.Run("key buffers are independent", func(t *testing.T) {
		input := bytes.Clone(seed)
		sk, err := fromSeed(input)
		if err != nil {
			t.Fatal(err)
		}
		input[0] ^= 1
		exported, err := sk.Seed()
		if err != nil || !bytes.Equal(exported, seed) {
			t.Fatal("seed import retained the caller's buffer")
		}
		exported[0] ^= 1
		exported, err = sk.Seed()
		if err != nil || !bytes.Equal(exported, seed) {
			t.Fatal("seed export exposed the key's buffer")
		}
		input = bytes.Clone(encodedPublic)
		pk, err := decodePublic(input)
		if err != nil {
			t.Fatal(err)
		}
		input[0] ^= 1
		exported = pk.Bytes()
		if !bytes.Equal(exported, encodedPublic) {
			t.Fatal("public key import retained the caller's buffer")
		}
		exported[0] ^= 1
		if !bytes.Equal(pk.Bytes(), encodedPublic) {
			t.Fatal("public key export exposed the key's buffer")
		}
		input = bytes.Clone(expanded)
		sk, err = fromExpanded(input)
		if err != nil {
			t.Fatal(err)
		}
		input[0] ^= 1
		exported = sk.EncodeExpanded()
		if !bytes.Equal(exported, expanded) {
			t.Fatal("expanded key import retained the caller's buffer")
		}
		exported[0] ^= 1
		if !bytes.Equal(sk.EncodeExpanded(), expanded) {
			t.Fatal("expanded key export exposed the key's buffer")
		}
	})

	t.Run("invalid key lengths", func(t *testing.T) {
		for _, n := range []int{0, 31, 33} {
			if _, err := fromSeed(make([]byte, n)); err == nil {
				t.Fatalf("accepted a %d-byte seed", n)
			}
		}
		for _, n := range []int{0, int(cfg.PkSize) - 1, int(cfg.PkSize) + 1} {
			if _, err := decodePublic(make([]byte, n)); err == nil {
				t.Fatalf("accepted a %d-byte public key", n)
			}
		}
		for _, n := range []int{0, int(cfg.SkSize) - 1, int(cfg.SkSize) + 1} {
			if _, err := fromExpanded(make([]byte, n)); err == nil {
				t.Fatalf("accepted a %d-byte expanded key", n)
			}
		}
	})

	t.Run("malformed expanded keys", func(t *testing.T) {
		for _, offset := range []int{0, 64, len(expanded) - 1} {
			bad := bytes.Clone(expanded)
			bad[offset] ^= 1
			if _, err := fromExpanded(bad); err == nil {
				t.Fatalf("accepted inconsistent expanded key at byte %d", offset)
			}
		}
		// Encode an out-of-range coefficient in s1, then in s2.
		for _, offset := range []int{128, 128 + int(cfg.L)*32*int(cfg.LogEta+2)} {
			bad := bytes.Clone(expanded)
			bad[offset] = 0xff
			if _, err := fromExpanded(bad); err == nil {
				t.Fatalf("accepted an invalid secret coefficient at byte %d", offset)
			}
		}
	})

	t.Run("entropy errors", func(t *testing.T) {
		sentinel := errors.New("entropy source failed")
		if _, _, err := generate(errorReader{sentinel}); !errors.Is(err, sentinel) {
			t.Fatalf("lost key generation error: %v", err)
		}
		if _, _, err := generate(bytes.NewReader(seed[:31])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("accepted short key generation entropy: %v", err)
		}
		if _, err := priv.Sign(errorReader{sentinel}, nil, nil); !errors.Is(err, sentinel) {
			t.Fatalf("lost signing error: %v", err)
		}
		if _, err := priv.Sign(shortReader{}, nil, nil); err == nil {
			t.Fatal("accepted short signing entropy")
		}
		pk, sk, err := generate(nil)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sk.Sign(nil, seed, nil)
		if err != nil || !pk.Verify(seed, sig) {
			t.Fatalf("default entropy failed: %v", err)
		}
	})

	t.Run("signing options", func(t *testing.T) {
		msg := []byte("context boundary")
		for _, n := range []int{0, 1, 255, 256, 257} {
			t.Run(fmt.Sprint(n), func(t *testing.T) {
				opts := &options.Options{Context: string(bytes.Repeat([]byte{0xff}, n))}
				sig, err := priv.Sign(bytes.NewReader(make([]byte, 32)), msg, opts)
				if n > 255 {
					if err == nil || pub.VerifyWithOptions(msg, make([]byte, cfg.SigSize), opts) {
						t.Fatal("accepted an overlong context")
					}
					return
				}
				if err != nil || !pub.VerifyWithOptions(msg, sig, opts) {
					t.Fatalf("rejected a valid context: %v", err)
				}
			})
		}
		for _, opts := range []crypto.SignerOpts{crypto.SHA256, &options.Options{Hash: crypto.SHA256}} {
			if _, err := priv.Sign(bytes.NewReader(make([]byte, 32)), msg, opts); err == nil {
				t.Fatal("accepted prehashed signing")
			}
		}
		sig, err := priv.Sign(bytes.NewReader(make([]byte, 32)), msg, crypto.Hash(0))
		if err != nil || !pub.Verify(msg, sig) {
			t.Fatalf("rejected pure crypto.SignerOpts: %v", err)
		}
		if pub.VerifyWithOptions(msg, sig, &options.Options{Hash: crypto.SHA256}) {
			t.Fatal("accepted prehashed verification")
		}
	})
}

func FuzzKeyDecoding(f *testing.F) {
	for i, cfg := range []*params.Cfg{params.MLDSA44Cfg, params.MLDSA65Cfg, params.MLDSA87Cfg} {
		seed := bytes.Repeat([]byte{byte(i)}, 32)
		var pub, expanded []byte
		switch i {
		case 0:
			sk, err := mldsa44.PrivateKeyFromSeed(seed)
			if err != nil {
				f.Fatal(err)
			}
			pub = sk.Public().(interface{ Bytes() []byte }).Bytes()
			expanded = sk.EncodeExpanded()
		case 1:
			sk, err := mldsa65.PrivateKeyFromSeed(seed)
			if err != nil {
				f.Fatal(err)
			}
			pub = sk.Public().(interface{ Bytes() []byte }).Bytes()
			expanded = sk.EncodeExpanded()
		case 2:
			sk, err := mldsa87.PrivateKeyFromSeed(seed)
			if err != nil {
				f.Fatal(err)
			}
			pub = sk.Public().(interface{ Bytes() []byte }).Bytes()
			expanded = sk.EncodeExpanded()
		}
		for kind, data := range [][]byte{pub, seed, expanded} {
			for _, input := range [][]byte{nil, data, data[:len(data)-1], append(bytes.Clone(data), 0)} {
				f.Add(uint8(i), uint8(kind), input)
			}
		}
		bad := bytes.Clone(expanded)
		bad[128] = 0xff
		f.Add(uint8(i), uint8(2), bad)
		f.Add(uint8(i), uint8(0), make([]byte, cfg.PkSize))
	}
	f.Fuzz(func(t *testing.T, parameter, kind uint8, data []byte) {
		switch parameter % 3 {
		case 0:
			checkKeyDecoding(t, kind, data, params.MLDSA44Cfg, mldsa44.PublicKeyFromBytes, mldsa44.PrivateKeyFromSeed, mldsa44.PrivateKeyFromExpanded)
		case 1:
			checkKeyDecoding(t, kind, data, params.MLDSA65Cfg, mldsa65.PublicKeyFromBytes, mldsa65.PrivateKeyFromSeed, mldsa65.PrivateKeyFromExpanded)
		case 2:
			checkKeyDecoding(t, kind, data, params.MLDSA87Cfg, mldsa87.PublicKeyFromBytes, mldsa87.PrivateKeyFromSeed, mldsa87.PrivateKeyFromExpanded)
		}
	})
}

func checkKeyDecoding[PK publicKey, SK privateKey](t *testing.T, kind uint8, data []byte, cfg *params.Cfg,
	decodePublic func([]byte) (PK, error), fromSeed, fromExpanded func([]byte) (SK, error),
) {
	t.Helper()
	if kind%3 == 0 {
		pk, err := decodePublic(data)
		if len(data) != int(cfg.PkSize) {
			if err == nil {
				t.Fatal("accepted an invalid public key length")
			}
			return
		}
		if err != nil || !bytes.Equal(pk.Bytes(), data) {
			t.Fatalf("public key did not round trip: %v", err)
		}
		return
	}
	var sk SK
	var err error
	if kind%3 == 1 {
		sk, err = fromSeed(data)
		if len(data) != 32 {
			if err == nil {
				t.Fatal("accepted an invalid seed length")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		seed, err := sk.Seed()
		if err != nil || !bytes.Equal(seed, data) {
			t.Fatalf("seed did not round trip: %v", err)
		}
	} else {
		sk, err = fromExpanded(data)
		if err != nil {
			return
		}
		if len(data) != int(cfg.SkSize) || !bytes.Equal(sk.EncodeExpanded(), data) {
			t.Fatal("accepted a noncanonical expanded key")
		}
	}
	pk, err := decodePublic(sk.Public().(interface{ Bytes() []byte }).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("decoded key signing check")
	sig, err := sk.Sign(bytes.NewReader(make([]byte, 32)), msg, nil)
	if err != nil || !pk.Verify(msg, sig) {
		t.Fatalf("decoded key failed to sign: %v", err)
	}
}

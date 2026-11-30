package mldsa_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trailofbits/ml-dsa/internal"
	"github.com/trailofbits/ml-dsa/internal/params"
	"github.com/trailofbits/ml-dsa/options"
)

type wycheproofHex []byte

func (h *wycheproofHex) UnmarshalJSON(data []byte) error {
	var encoded string
	if err := json.Unmarshal(data, &encoded); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return err
	}
	*h = decoded
	return nil
}

type wycheproofCase struct {
	ID        int            `json:"tcId"`
	Comment   string         `json:"comment"`
	Message   *wycheproofHex `json:"msg"`
	Context   wycheproofHex  `json:"ctx"`
	Random    *wycheproofHex `json:"rnd"`
	Signature wycheproofHex  `json:"sig"`
	Result    string         `json:"result"`
	Flags     []string       `json:"flags"`
}

type wycheproofGroup struct {
	Type        string           `json:"type"`
	PrivateSeed wycheproofHex    `json:"privateSeed"`
	PrivateKey  wycheproofHex    `json:"privateKey"`
	PublicKey   *wycheproofHex   `json:"publicKey"`
	Tests       []wycheproofCase `json:"tests"`
}

func TestWycheproof(t *testing.T) {
	dir := os.Getenv("WYCHEPROOF_TESTVECTORS")
	if dir == "" {
		t.Skip("set WYCHEPROOF_TESTVECTORS to a Wycheproof testvectors_v1 directory")
	}

	for _, size := range []string{"44", "65", "87"} {
		algorithm := "ML-DSA-" + size
		cfg := parseCfg(algorithm)
		for _, mode := range []string{"verify", "sign_seed", "sign_noseed"} {
			t.Run(algorithm+"/"+mode, func(t *testing.T) {
				path := filepath.Join(dir, "mldsa_"+size+"_"+mode+"_test.json")
				groups := loadWycheproof(t, path, algorithm)
				for i, group := range groups {
					t.Run(fmt.Sprintf("group%d", i+1), func(t *testing.T) {
						if mode == "verify" {
							verifyWycheproof(t, cfg, group)
						} else {
							signWycheproof(t, cfg, group, mode == "sign_seed")
						}
					})
				}
			})
		}
	}
}

func loadWycheproof(t *testing.T, path, algorithm string) []wycheproofGroup {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Algorithm     string            `json:"algorithm"`
		NumberOfTests int               `json:"numberOfTests"`
		TestGroups    []wycheproofGroup `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Algorithm != algorithm {
		t.Fatalf("algorithm = %q, want %q", vectors.Algorithm, algorithm)
	}
	ids := make(map[int]bool)
	for _, group := range vectors.TestGroups {
		if len(group.Tests) == 0 {
			t.Fatal("empty test group")
		}
		for _, tc := range group.Tests {
			if tc.ID <= 0 || ids[tc.ID] {
				t.Fatalf("invalid or duplicate tcId %d", tc.ID)
			}
			ids[tc.ID] = true
		}
	}
	if len(ids) == 0 || len(ids) != vectors.NumberOfTests {
		t.Fatalf("loaded %d cases, want %d", len(ids), vectors.NumberOfTests)
	}
	t.Logf("loaded %d Wycheproof cases", len(ids))
	return vectors.TestGroups
}

func checkWycheproofResult(t *testing.T, result string, accepted bool) {
	t.Helper()
	switch result {
	case "valid":
		if !accepted {
			t.Error("rejected a valid test case")
		}
	case "invalid":
		if accepted {
			t.Error("accepted an invalid test case")
		}
	case "acceptable":
		// Either acceptance or rejection is allowed.
	default:
		t.Fatalf("unknown Wycheproof result %q", result)
	}
}

func verifyWycheproof(t *testing.T, cfg *params.Cfg, group wycheproofGroup) {
	t.Helper()
	if group.Type != "MlDsaVerify" || group.PublicKey == nil {
		t.Fatal("invalid verification group")
	}
	pk, keyErr := internal.PkDecode(cfg, *group.PublicKey)
	for _, tc := range group.Tests {
		t.Run(fmt.Sprintf("tc%d", tc.ID), func(t *testing.T) {
			t.Log(tc.Comment)
			if tc.Message == nil {
				t.Fatal("verification case has no message")
			}
			accepted := keyErr == nil && pk.Verify(*tc.Message, tc.Signature,
				&options.Options{Context: string(tc.Context)})
			checkWycheproofResult(t, tc.Result, accepted)
			if keyErr == nil && len(tc.Context) == 0 {
				checkWycheproofResult(t, tc.Result, pk.Verify(*tc.Message, tc.Signature, nil))
			}
		})
	}
}

func signWycheproof(t *testing.T, cfg *params.Cfg, group wycheproofGroup, fromSeed bool) {
	t.Helper()
	if group.Type != "MlDsaSign" {
		t.Fatalf("unexpected signing group type %q", group.Type)
	}
	var sk *internal.SigningKey
	var keyErr error
	if fromSeed {
		sk, keyErr = internal.FromSeed(cfg, group.PrivateSeed)
	} else {
		sk, keyErr = internal.SkDecode(cfg, group.PrivateKey)
	}
	var pk *internal.VerifyingKey
	if keyErr == nil {
		if group.PublicKey == nil {
			t.Fatal("accepted a private key marked invalid")
		}
		if !bytes.Equal(sk.Public().Bytes(), *group.PublicKey) {
			t.Fatal("derived public key does not match the vector")
		}
		var err error
		pk, err = internal.PkDecode(cfg, *group.PublicKey)
		if err != nil {
			t.Fatalf("cannot decode the expected public key: %v", err)
		}
	}
	for _, tc := range group.Tests {
		t.Run(fmt.Sprintf("tc%d", tc.ID), func(t *testing.T) {
			t.Log(tc.Comment)
			if keyErr != nil {
				checkWycheproofResult(t, tc.Result, false)
				t.Logf("private key rejected: %v", keyErr)
				return
			}
			if slices.Contains(tc.Flags, "InvalidPrivateKey") || slices.Contains(tc.Flags, "IncorrectPrivateKeyLength") {
				t.Fatal("accepted an invalid private key")
			}
			if tc.Message == nil {
				if slices.Contains(tc.Flags, "Internal") {
					t.Skip("external mu signing is not supported")
				}
				t.Fatal("signing case has neither a message nor the Internal flag")
			}
			rnd := make([]byte, 32)
			if tc.Random != nil {
				rnd = *tc.Random
				if len(rnd) != 32 {
					t.Fatalf("randomness has length %d, want 32", len(rnd))
				}
			}
			opts := &options.Options{Context: string(tc.Context)}
			sig, err := sk.Sign(bytes.NewReader(rnd), *tc.Message, opts)
			checkWycheproofResult(t, tc.Result, err == nil)
			if err != nil || tc.Result == "invalid" {
				return
			}
			if !bytes.Equal(sig, tc.Signature) {
				t.Error("signature does not match the vector")
			}
			if !pk.Verify(*tc.Message, sig, opts) {
				t.Error("generated signature does not verify")
			}
		})
	}
}

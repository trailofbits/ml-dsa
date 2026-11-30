# Module-Lattice Digital Signature Algorithm

This repository implements [FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf) in Go.

[![Build Status](https://github.com/trailofbits/ml-dsa/actions/workflows/ci.yml/badge.svg)](https://github.com/trailofbits/ml-dsa/actions/workflows/ci.yml)

## Installation

```terminal
go get https://github.com/trailofbits/ml-dsa
```

## Usage

```go
import(
	"log"
    mldsa65 "github.com/trailofbits/ml-dsa/mldsa65"
)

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
```

## Testing

Run `go test ./...` for the unit and NIST known-answer tests. CI also runs
Wycheproof's ML-DSA signing, key generation, and verification vectors from a
pinned checkout. See [the test instructions](internal/test/README.md#wycheproof)
to run Wycheproof locally.

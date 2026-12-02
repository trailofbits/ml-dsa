# Module-Lattice Digital Signature Algorithm

This repository implements [FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf) in Go.

[![Build Status](https://github.com/trailofbits/ml-dsa/actions/workflows/ci.yml/badge.svg)](https://github.com/trailofbits/ml-dsa/actions/workflows/ci.yml)
[![Fuzzing](https://github.com/trailofbits/ml-dsa/actions/workflows/fuzzing.yml/badge.svg)](https://github.com/trailofbits/ml-dsa/actions/workflows/fuzzing.yml)
[![Mutation Testing](https://github.com/trailofbits/ml-dsa/actions/workflows/mutation.yml/badge.svg)](https://github.com/trailofbits/ml-dsa/actions/workflows/mutation.yml)

## Installation

Requires Go 1.26 or later.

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

### Fuzzing

The signing fuzz targets exercise all three parameter sets with full-width
key seeds, empty and non-empty contexts, and altered messages, contexts,
public keys, and signatures. To fuzz a parameter set for one minute, run:

```sh
go test -fuzz='^FuzzSignAndVerify$' -fuzztime=1m ./mldsa44
go test -fuzz='^FuzzSignAndVerify$' -fuzztime=1m ./mldsa65
go test -fuzz='^FuzzSignAndVerify$' -fuzztime=1m ./mldsa87
```

Seed cases also run as part of `go test ./...`.

Additional targets check key import and export, canonical hint encodings,
bit packing against an independent bit-by-bit oracle, and division against
Go's quotient and remainder operators:

```sh
go test -run='^$' -fuzz='^FuzzKeyDecoding$' -fuzztime=1m ./internal/test
go test -run='^$' -fuzz='^FuzzHintBitUnpack$' -fuzztime=1m ./internal/util
go test -run='^$' -fuzz='^FuzzDivision$' -fuzztime=1m ./internal/field
go test -run='^$' -fuzz='^FuzzBitPacking$' -fuzztime=1m ./internal/util
```

CI runs each fuzz target for one minute on every pull request and push to main.

### Mutation Testing

Install the pinned Gremlins release with Go 1.26:

```sh
go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0
```

Point `WYCHEPROOF_TESTVECTORS` at a Wycheproof checkout, as described above,
and run all tests for each mutation:

```sh
go clean -testcache
gremlins unleash --integration --coverpkg=./... --workers=2 --timeout-coefficient=5
```

Gremlins reports surviving, uncovered, and timed-out mutations to help identify
gaps in the test suite. Clearing the test cache gives Gremlins a real baseline
duration for calculating timeouts. CI uploads its JSON mutation report as an
artifact; mutation scores are reported without enforcing a threshold. Pull
requests scan lines changed since their base commit, and pushes to main scan
lines changed since the previous main revision. Run the Mutation Testing workflow
manually to scan the full module.

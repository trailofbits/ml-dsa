# Cryptographic Tests

## NIST ACVP

The code in this folder implements known-answer tests for ML-DSA key generation
and signing. The test vectors are taken from release 1.1.0.38 (commit `85f8742`)
of the [NIST ACVP server repository](https://github.com/usnistgov/ACVP-Server).

## Wycheproof

`TestWycheproof` runs the nine ML-DSA-44/65/87 verification and signing vector
files from a [Wycheproof](https://github.com/C2SP/wycheproof) checkout. The seed
signing tests also check key generation by comparing derived public keys. The
expanded-key signing tests cover private key decoding. Signing tests compare
signatures byte for byte and verify every generated signature.

Point `WYCHEPROOF_TESTVECTORS` at the checkout's `testvectors_v1` directory:

```sh
WYCHEPROOF_TESTVECTORS=/path/to/wycheproof/testvectors_v1 \
  go test -v ./internal/test -run '^TestWycheproof$'
```

The runner skips when this variable is unset. When it is set, missing files,
malformed vectors, and unexpected results fail the tests. Cases flagged
`Internal` provide only an external mu value; these cases are reported as
skipped because the library does not support external mu signing. Omitted
signing randomness means 32 zero bytes, as required by Wycheproof.

CI sets this variable and checks out a pinned Wycheproof commit, including
the vectors in [PR #291](https://github.com/C2SP/wycheproof/pull/291). Update
the `ref` in `.github/actions/checkout-wycheproof/action.yml` to advance the
vector revision. The vectors stay in Wycheproof, and the runner uses the
library's minimum Go version.

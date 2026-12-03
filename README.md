# CertTrace

CertTrace is an open format for checking a certificate file. A proof file lets anyone check three things about the
file, without asking the issuer:

1. **It is exactly what the issuer issued.** The proof holds the file's SHA-256 fingerprint.
2. **When it existed.** The fingerprint is timestamped with [OpenTimestamps](https://opentimestamps.org/) on Bitcoin.
3. **Who issued the proof.** From version 0.2 the proof is signed with the issuer's Ed25519 key, published at an address
   on the issuer's own host.

The format does not say what a certificate must contain. It only describes the file from outside.

- Spec: [version 0.2](spec/v0.2.md) (adds signatures), [version 0.1](spec/v0.1.md)
- Checker: [`checker/check-proof.php`](checker/check-proof.php), one PHP file, no dependencies besides ext-sodium

## Quick start

Needs PHP 8.1 or later with the sodium extension. The commands below run offline.

```
cd examples
shasum -a 256 example-certificate.txt
# 0da310d024c252ad51dedd25c1cf6d443087ccea2dda8f3c3c0901731eb039c1  example-certificate.txt

php ../checker/check-proof.php example-certificate.txt 0da310d024c2.v0.2.certtrace.json --key-file=test-keys.json
```

Expected output:

```
OK: the file matches the proof's fingerprint (25 bytes).
signature OK: key published at https://check.example.org/.well-known/certtrace-key (checked against the saved copy test-keys.json)
signed by Example Recycling Co. (key 21fe31dfa154a261, active, valid 2026-01-01 to now)
Timestamp: pending; no .ots in the proof yet, ...
```

Without `--key-file`, the checker downloads the key document from the address named in the proof (https only, no
redirects, same host as the issuer). The exit code is 0 when everything checked matches, 1 on a mismatch or invalid
proof, 2 on bad usage. Options: `--signed-only` (fail on an unsigned proof), `--check-chain` (also compare the Bitcoin
block against a public block explorer).

Run the tests: `sh tests/run.sh`. They check the samples, then check that an edited proof and an edited certificate
file both fail.

## What a check does

Summary of [spec section 6](spec/v0.2.md); the spec is the reference.

1. Read the proof file: `format` is `certtrace-proof` and the version is one you support.
2. Signature (0.2): get the issuer's key document, find the key named by `signature.kid`, check the key is not revoked
   and was valid on the proof's `generated_at` date, then verify the Ed25519 signature over the canonical (RFC 8785)
   form of the proof. Any edit to the proof breaks it.
3. Hash the certificate file with SHA-256. It must equal `certificate.fingerprint`.
4. If the timestamp is `confirmed`, verify the embedded OpenTimestamps proof. It names a Bitcoin block and time T: the
   file existed, unchanged, no later than T.
5. T should not be before the certificate's issue date.

A proof shows the state as of `generated_at`. It does not show whether the issuer has since replaced the certificate;
only the issuer's register knows that.

## Worked example

`examples/` holds a 25-byte stand-in certificate (`EXAMPLE CERTIFICATE 0001` and a newline), an unsigned v0.1 proof
and a signed v0.2 proof for it. The numbers, issuer and key address are made up. The signature uses the public
RFC 8032 section 7.1 TEST 1 key, which is not secret: never use it for real proofs. `examples/test-keys.json` is the
matching key document. The samples have a pending timestamp and no `.ots` file, so they check offline.

## Issuers

arcITAD ([portal.arcitad.com/verify](https://portal.arcitad.com/verify)) issues CertTrace proofs. Other issuers are
welcome to adopt the format.

## Licences

- Code (`checker/`, `tests/`): Apache License 2.0, see [LICENSE](LICENSE).
- Specification text (`spec/`): Creative Commons Attribution 4.0 International, see [spec/LICENSE](spec/LICENSE).
- Examples (`examples/`): made-up data, released under CC BY 4.0 with the spec.

Copyright 2026 Go Roostr LLC (arcITAD).

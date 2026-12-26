# DSA is backed by pycryptodome, not cryptography

`cryptography` 51.0.0 (2026-12-01) deprecated the `dsa` module and the loading
of DSA keys ("DSA is deprecated and support will be removed in a future
release"). Five modules dispatched on `dsa.DSAPrivateKey` /
`dsa.DSAPublicKey`, so the removal would have broken the package at import
time, not merely disabled DSA signing.

We keep DSA by wrapping pycryptodome (already a dependency for RSASSA-PSS-SHAKE)
in `keyutils_py/keys/trad_keys.py`. The wrapper classes carry the same names and
the same positional call shapes as the `cryptography` classes (`sign(data,
hash)`, `verify(signature, data, hash)`, `private_bytes` / `public_bytes` with
`cryptography`'s enums, `InvalidSignature` on failure), so the dispatch sites
can keep their code shape; only the import changes, to the `keyutils_py.types`
facade. Signatures are DER `Dss-Sig-Value` (pycryptodome `encoding="der"`), which
is byte-compatible with `cryptography`, OpenSSL and X.509. Hashes are named by
string as everywhere else in the package; a `cryptography` `HashAlgorithm`
instance is tolerated so old call sites keep working.

Keys are parsed with pyasn1 (`SubjectPublicKeyInfo`, and PKCS#8 plain or
PBES2-encrypted, PEM or DER). A PEM input must be one block whose BEGIN and END
lines carry the expected label (`PUBLIC KEY`, `PRIVATE KEY` or `ENCRYPTED
PRIVATE KEY`) and whose body is strict base64. Every component is limited to 4096 bits before any
primality test, because pycryptodome checks `p` and `q` with Miller-Rabin and a
crafted 20000-bit prime would otherwise keep the loader busy for many seconds.
pycryptodome then does the arithmetic (`DSA.construct` with the consistency
check), the signing and the export. Every parse or consistency error is raised
as `InvalidKeyData`.

## Policy

- Generate 2048 and 3072 bits only.
- Sign with SHA-256 only, and only with a key of at least 2048 bits whose (L, N)
  pair FIPS 186-3 lists; pycryptodome refuses the others.
- Verify SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 signatures for keys with
  a 1024- to 4096-bit `p` and a 160-, 224- or 256-bit `q`, so material from
  other implementations can be checked. The exact (L, N) pairs of FIPS 186 are
  not required, so a legacy key such as 2048/160 verifies. Verification uses
  pycryptodome's deterministic scheme object, whose verification is the same
  computation as in the FIPS mode but has no (L, N) gate; the FIPS mode would
  refuse, for example, a 4096-bit key. Verification refuses a `p` below 1024
  bits and a `q` of another size (FIPS 186-4 section 4.2, and OpenSSL's "bad q
  value"), because a weak `p` or a toy `q` lets signatures be forged without
  the private key.
- Refuse, when a key is loaded or a pycryptodome key is wrapped, a public value
  `y` that is not in the subgroup of order `q` (`y = 1`, `y = p - 1`) and any
  component above 4096 bits: pycryptodome only checks `0 < y < p`.
- Refuse a signature or data that is not bytes-like with a `TypeError`:
  pycryptodome hashes `None` as an empty message, so a signature over an empty
  message would verify.
- Refuse, when a pycryptodome private key is wrapped, a private value outside
  `1..q-1` or one that does not belong to the public value.
- Hash a private key as its public key, because the hash of an `int` reveals it
  modulo 2**61 - 1.

## Differences to cryptography

- Signing is SHA-256 only.
- Only 2048 and 3072 bit keys are generated; a 2048-bit key gets N = 224 where
  `cryptography` used N = 256 (both valid; q travels in the domain parameters, so
  verification is unaffected).
- `TraditionalOpenSSL` output is write-only: keys are read from PKCS#8 and
  `SubjectPublicKeyInfo`. No SSH key formats.
- Malformed input raises `InvalidKeyData`, not the library's own errors.
- `sign_with_alg_id` accepts `id-dsa-with-sha256` with absent parameters and
  a DSA private key. `verify_signature_with_alg_id` still rejects DSA; use
  the wrapper's `verify` or the key-driven `verify_signature` for legacy signatures.

Alternatives rejected: dropping DSA (`id-dsa` keys and `dsa-with-sha256`
signatures still have to be loaded and checked), and hand-rolling DSA with
`pow()` (more code and no constant-time arithmetic). DSA is therefore the only
traditional key the package loads and generates itself rather than delegating
to `cryptography`; RSA/EC/Ed keys stay with `cryptography`.

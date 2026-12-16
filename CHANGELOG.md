<!-- SPDX-FileCopyrightText: Copyright 2026
SPDX-License-Identifier: Apache-2.0 -->

# Changelog

# Unreleased

## Added

- `load_public_key_from_spki` and `load_private_key_from_one_asym_key`, exported from `keyutils_py`: load a key from
  a `SubjectPublicKeyInfo` or a `OneAsymmetricKey`, given as DER bytes or a decoded structure. They support the
  post-quantum, stateful-hash and hybrid keys that the file loaders support; other keys raise `NotImplementedError`.
  `load_public_key_from_file` now uses `load_public_key_from_spki`.

## Changed

- `pycryptodome` 4.7.0 or newer (below 5) is now required. Older releases accept
  DSA public values that allow forged signatures, such as `y = 1`, and ECC keys
  whose public point is the point at infinity.
- The `pq` extra uses upstream `liboqs-python` releases from `0.16.0` up to,
  but not including, `0.18.0`. The Docker base image builds the matching
  native release with stateful signatures and Classic McEliece enabled.
- Multilevel HSS signatures use the HSS verifier in `pyhsslms` instead of
  a single-level liboqs LMS mechanism, which rejects them in liboqs 0.17.

- FrodoKEM algorithm identifiers now follow
  [draft-ietf-lamps-frodokem-certificates-00](https://www.ietf.org/archive/id/draft-ietf-lamps-frodokem-certificates-00.txt)
  (ISO/IEC 18033-2 KEM arc `1.0.18033.2.2.7`) instead of the former ad-hoc
  test-suite arc. The old FrodoKEM OIDs are no longer recognised.

  | Name                  | OID                   |
  |-----------------------|-----------------------|
  | `frodokem-976-shake`  | `1.0.18033.2.2.7.1`   |
  | `frodokem-1344-shake` | `1.0.18033.2.2.7.2`   |
  | `frodokem-976-aes`    | `1.0.18033.2.2.7.5`   |
  | `frodokem-1344-aes`   | `1.0.18033.2.2.7.6`   |

- The Chempat FrodoKEM composite OIDs were renumbered without gaps after the
  removals below (`chempat-frodokem-976-aes-x25519` and
  `chempat-frodokem-976-shake-x25519` keep their OIDs).
- `pyhsslms` 2.0.1: HSS signatures with more than 8 levels no longer verify
  (RFC 8554, Section 6 allows 1 to 8), an HSS public key must have the exact
  length, and an LMS signature whose LM-OTS type differs from the key's is
  rejected. Keys with 9 levels can still be generated for negative tests.

## Removed

These FrodoKEM versions are no longer supported because the draft assigns them
no OID, so they cannot be used in X.509 / PKIX structures:

- `frodokem-640-aes` and `frodokem-640-shake`: key generation, loading and all
  hybrid combinations.
- `chempat-frodokem-640-aes-ecdh-brainpoolP256r1` and
  `chempat-frodokem-640-shake-ecdh-brainpoolP256r1`.

## Fixed

- `load_public_key_from_spki` refuses a hybrid SPKI (composite signature, composite KEM, Chempat, X-Wing) with
  parameters, as it already did for a post-quantum key: a composite PUBLIC-KEY has "PARAMS ARE absent" (RFC 10073
  Section 5.3, draft-ietf-lamps-pq-composite-kem-14 Section 5.3). `InvalidKeyData`. Such an SPKI was loaded before.
- The composite signature (ECDSA) and composite KEM (ECDH) public-key loaders refuse a compressed EC point, in an SPKI
  and in the `publicKey` of a `OneAsymmetricKey`: RFC 10073 Section 4 and draft-ietf-lamps-pq-composite-kem-14
  Section 4 ask for the uncompressed point with the leading octet 0x04. `InvalidKeyData`.
- Loading a hybrid private key refuses parameters in the algorithm identifier (`InvalidKeyData`), as the SPKI
  loader does.
- Malformed data in a composite public or private key raises `InvalidKeyData` instead of the bare `ValueError` of
  `cryptography`.
- A composite key whose RSA key does not have the size named by the OID is refused: `InvalidKeyCombination` for an
  SPKI, `InvalidKeyData` for a private key. It was loaded before.
- Generating a composite key by name raises `InvalidKeyCombination` for a combination without a registered OID. It
  returned a key that could not be encoded. `HybridKeyFactory.generate_hybrid_key` still builds any combination.
- `sign_with_alg_id` and `verify_signature_with_alg_id` take the padding of a composite signature from the OID: a
  `-pss` OID signs and verifies with RSASSA-PSS. It used PKCS#1 v1.5, so signatures made under a `-pss` OID by an
  older version no longer verify under it.
- The same two functions raise `BadSigAlgID` for an OID that does not belong to the composite key. They signed and
  verified under the OID of any other composite combination and of ML-DSA.
- The pure-Python FrodoKEM implementation works with `bitstring` 4 and 5: the
  `BitArray(length=...)` / `BitArray(n)` calls and the `ConstBitStream` read of
  the secret key, which `bitstring` 5 removed, are replaced.
- `HSSPublicKey.from_public_bytes` and `HSSPrivateKey.from_private_bytes`
  raise `InvalidKeyData` for bytes that `pyhsslms` cannot parse (for example a
  truncated public key) instead of the `ValueError` of `pyhsslms`, as the HSS
  key constructors already did. A truncated HSS private key, which `pyhsslms`
  parses into a different key without an error, is now rejected as well.
- Decrypting an encrypted PKCS#8 key (`load_private_key_from_file`) refuses a
  PBKDF2 iteration count outside 1 to 10,000,000 and a `keyLength` other than
  32 with a `ValueError` before any key derivation, so a crafted file cannot
  make loading run for a time the attacker chooses.

## Not supported

- The eFrodoKEM-976/1344 variants: the draft assigns them OIDs (`.3`, `.4`,
  `.7`, `.8`), but they are not relevant for certificates and neither `liboqs`
  nor the bundled implementation provides them.

# 0.0.1

- Created

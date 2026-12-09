<!-- SPDX-FileCopyrightText: Copyright 2026
SPDX-License-Identifier: Apache-2.0 -->

# Changelog

# Unreleased

## Changed

- **Breaking:** Chempat puts the traditional key first, as
  draft-josefsson-chempat-05 does (Section 8:
  `hybrid_pk = concat(receiver_pk_TKEM, receiver_pk_PQKEM)`; Section 10: the
  public key is `concat(pk_T, pk_PQ)`). The combiner hashes `pk_T || pk_PQ`,
  `public_bytes_raw()` returns `pk_T || pk_PQ`, and
  `ChempatPublicKey.from_public_bytes` reads that order and raises
  `InvalidKeyData` for input shorter than the traditional half or with
  trailing bytes. Chempat public keys and shared secrets of earlier versions
  do not match. The FrodoKEM context strings stay the draft's instance names
  (for example `Chempat-X25519-FrodoKEM-976`).
- **Breaking:** the Chempat private key is `sk_T || sk_PQ` with
  DHKEM.Nsk + PQKEM.Nsk octets (draft-josefsson-chempat-05, Section 10 and
  the Nsk values of Sections 11 to 19; for example 32 + 2400 = 2432 for
  Chempat-P256-ML-KEM-768). `private_bytes_raw()`, the OneAsymmetricKey
  `privateKey` of `private_bytes()`, `HybridKeyFactory.save_private_key_one_asym_key`
  and `save_key` all write it; the PQ part is the expanded private key and
  `save_type` does not apply to Chempat. Keys in the old encodings
  (`len32LE(sk_PQ) || sk_PQ || sk_T`, in saved files with the ML-KEM part as
  the seed/expandedKey CHOICE) no longer load, and a private key of the wrong
  length raises `InvalidKeyData`.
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

## Removed

These FrodoKEM versions are no longer supported because the draft assigns them
no OID, so they cannot be used in X.509 / PKIX structures:

- `frodokem-640-aes` and `frodokem-640-shake`: key generation, loading and all
  hybrid combinations.
- `chempat-frodokem-640-aes-ecdh-brainpoolP256r1` and
  `chempat-frodokem-640-shake-ecdh-brainpoolP256r1`.

## Fixed

- `ChempatPrivateKey.from_private_bytes(key.private_bytes_raw(), name)` works
  for every Chempat algorithm; it read a length prefix that only the PKCS#8
  export wrote. The PKCS#8 export of a Chempat key with ML-KEM loads with
  `HybridKeyFactory.from_one_asym_key` (it raised `BadAsn1Data`), and a
  Chempat key loaded without its ML-KEM seed can be saved with the default
  save type.
- `DHKEMPrivateKey.encode()` returns an EC private key as ceil(log2(n)/8)
  octets (RFC 5915, Section 3), for example 32 for P-256. It used the bit
  length as the byte count (256 octets for P-256), which also inflated the
  raw export of Chempat keys with an EC part.
- `DHKEMPublicKey.key_size` and `ct_length` return the uncompressed point
  length of RFC 9180 (Npk = Nenc, for example 65 for P-256) instead of
  `curve.key_size // 8 + 1` (33 for P-256). `DHKEMPrivateKey.key_size` and
  `ct_length` follow, and so does `CompositeKEMPublicKey.key_size` for ECDH
  (for example 1249 instead of 1217 for ML-KEM-768 with P-256, now equal to
  the length of `public_bytes_raw()`). Chempat requires the exact ciphertext
  length (draft-josefsson-chempat-05 splits at `DHKEM.Nenc`); its `decaps`
  used to accept a ciphertext with a compressed EC point and return a
  different shared secret. `ChempatPrivateKey.key_size` is the length of
  `private_bytes_raw()`; it used to add the public size of the traditional
  key.
- `DHKEMPrivateKey.decaps` rejects a ciphertext that is not an uncompressed
  EC point (RFC 9180, Section 7.1.1, and draft-ietf-lamps-pq-composite-kem-14,
  Section 4). A compressed point was accepted and gave a different shared
  secret in RFC 9180 mode and in Composite KEM.
- `DHKEMPublicKey.name` of an RFC 9180 key is `dhkem-` followed by the
  traditional key name (for example `dhkem-ecdh-secp256r1`); it was only
  `dhkem-` because of operator precedence.
- The pure-Python FrodoKEM implementation works with `bitstring` 4 and 5: the
  `BitArray(length=...)` / `BitArray(n)` calls and the `ConstBitStream` read of
  the secret key, which `bitstring` 5 removed, are replaced.

## Not supported

- The eFrodoKEM-976/1344 variants: the draft assigns them OIDs (`.3`, `.4`,
  `.7`, `.8`), but they are not relevant for certificates and neither `liboqs`
  nor the bundled implementation provides them.

# 0.0.1

- Created

<!-- SPDX-FileCopyrightText: Copyright 2026
SPDX-License-Identifier: Apache-2.0 -->

# Changelog

# Unreleased

## Added

- `prepare_rsa_oaep_alg_id` builds the `AlgorithmIdentifier` `id-RSAES-OAEP` for RSA key transport (RFC 4055 Section 4.1),
  with the hash, the hash of MGF1 and the label. Before, the package could only read it. SHA-1, MGF1 with SHA-1 and the
  empty label are left out, as the RFC requires for DEFAULT values.
- `list_algorithms("hash")` lists the hashes that `compute_hash` knows, with name and OID, and `oids_for_names` takes the
  kind `hash`.
- `generate_key` creates RSA, EC, Ed25519, Ed448, X25519 and X448 keys: `rsa` (`length`, `public_exponent`), `ecdsa`,
  `ecdh`, `ec` and `ecc` (`curve`), `ed25519`, `ed448`, `x25519` and `x448`. Before, it raised `NotImplementedError` for
  these names, as it still does for `dsa` and `dh`. An option that the algorithm does not have raises `TypeError`.
- `load_public_key_from_spki`, `load_public_key_from_file`, `load_private_key_from_one_asym_key` and
  `load_private_key_from_file` load RSA, EC, Ed25519, Ed448, X25519 and X448 keys. Before, they raised
  `NotImplementedError`. An RSA key may have the identifier `rsaEncryption` or `id-RSASSA-PSS`, whose parameters are not
  kept. A malformed key raises `InvalidKeyData`, an unsupported curve `BadAlg`, and a `publicKey` field that does not match
  the private key `MismatchingKey`. `save_key` still does not write these keys, and PKCS #1 and SEC 1 files
  (`RSA PRIVATE KEY`, `EC PRIVATE KEY`) are not read.
- The same functions load RSA-KEM keys, which have the identifier `id-rsa-kem-spki` (RFC 9690), as `RSAEncapKey` and
  `RSADecapKey`. The parameters may be absent or `GenericHybridParameters`; they are not kept.
- `check_consistency_sig_alg_id_and_spki` checks a signature `AlgorithmIdentifier` against a `SubjectPublicKeyInfo`. An
  `id-RSASSA-PSS` key is only for RSASSA-PSS, and its parameters limit the hash and the salt of the signature (RFC 4055
  Sections 1.2 and 3.3). A composite signature must have the OID of its key. `check_consistency_sig_alg_id_and_key` cannot
  see any of this, because a loaded key has neither the OID nor the parameters.
- `AlgorithmUnavailableError`, a `BadAlg`: liboqs is installed, but the loaded build does not have the McEliece,
  SNTRUP761 or Falcon algorithm. Classic McEliece is switched off in a default build of liboqs 0.17.0, and 0.18.0 will
  no longer contain it. Generating, loading and using such a key raises the error, also for a Chempat key. Before, the
  errors of liboqs-python came through. Loading an encrypted private key still raises `InvalidKeyData` for every failure;
  its message now names the algorithms that liboqs lacks. `MissingOQSDependencyError` still means that liboqs is not
  installed ([#69](https://github.com/Guiliano99/keyutils-py/issues/69)).
- `keyutils_py` exports `BadSigAlgIDParams`, the error for wrong parameters of a signature `AlgorithmIdentifier`, and
  `MAX_PBKDF2_ITERATIONS`, the highest iteration count with which an encrypted private key is decrypted.
  `keyutils_py.compute.__all__` lists `check_consistency_sig_alg_id_and_key`, `verify_composite_signature_with_keys`,
  `kem_alg_id`, `encaps_with_alg_id` and `decaps_with_alg_id`, which were missing.

## Changed

- **Breaking:** `sign_data`, `verify_signature`, `sign_data_rsa_pss`, `prepare_sig_alg_id` and `prepare_rsa_pss_alg_id`
  check the hash name against the hash table. A name such as `md5` or `md5-sha256` raises `ValueError`, or `BadAlg` in
  `prepare_sig_alg_id`. Before, `md5-sha256` signed with SHA-256, the empty string stood for SHA-256, and ML-DSA,
  SLH-DSA, Falcon and EdDSA keys ignored an unknown name. `hash_name_to_instance` no longer takes `rsa-sha256`; pass
  `sha256`.
- `compute_ecdh` with a certificate raises `InvalidKeyData` for a malformed EC, X25519 or X448 key, and `BadAlg` for an
  unsupported curve. Before, it raised the `ValueError` and the `UnsupportedAlgorithm` of `cryptography`, which are now the
  cause of the error.
- `compute_ecdh` logs the shared secret in hex at the level INFO, as the KEMs do, so that a key agreement with an
  implementation under test can be debugged.
- `get_supported_pq_algorithms` lists an algorithm that needs liboqs only if the loaded liboqs has it. It listed all of
  them if liboqs was installed ([#69](https://github.com/Guiliano99/keyutils-py/issues/69)).

## Fixed

- A hash name in capitals, such as `SHA512`, selects the same signature as in small letters. With an ML-DSA or SLH-DSA
  key it gave a pure signature instead of the pre-hash one, without an error; the other keys refused it. In
  `prepare_rsa_pss_alg_id`, `SHAKE128` gives `id-RSASSA-PSS-SHAKE128`.
- `RSAEncapKey.from_spki` no longer writes `rsaEncryption` into the structure of the caller. It and
  `RSADecapKey.from_pkcs8` accept `GenericHybridParameters` with `id-rsa-kem-spki`, and refuse NULL and other parameters
  with `InvalidKeyData` (RFC 9690 Section 2.3).
- `load_private_key_from_one_asym_key` and `load_private_key_from_file` refuse a private key whose public key is a
  BIT STRING with unused bits with `InvalidKeyData`. Leading zero bits could be missing in the public key, and the key
  was still loaded as a matching one. For a DSA or DH key with an empty public key they raise `InvalidKeyData` too, not
  the `PyAsn1Error` of pyasn1.
- `load_public_key_from_spki` loads a DSA or DH key from the `publicKey` field of a decoded `CertTemplate` (RFC 4211). It
  refused the key as malformed because of the tag of the field.
- `verify_signature_with_alg_id` accepts absent parameters for RSA PKCS #1 v1.5 with SHA-2, as RFC 4055 Section 5 and
  RFC 5754 Section 3.2 require. It raised `BadSigAlgIDParams` for a received `sha256WithRSAEncryption` without NULL. With
  SHA-1 and SHA-3 it still needs NULL, and so do `sign_with_alg_id` and `validate_sig_alg_id` for every hash.
- `verify_signature_with_alg_id`, `verify_signature` and `verify_rsassa_pss_from_alg_id` raise `InvalidSignature` for an
  RSASSA-PSS signature with an RSA key that is too small for the digest (RFC 8017 Section 9.1.2 step 3). They raised the
  `ValueError` of `cryptography`. With SHAKE, they and `verify_rsassa_pss_shake` also raise it for an RSA key that
  PyCryptodome refuses, for example one with more than 16384 bits; that was a `ValueError` too.
- `prepare_spki(for_kga=True, key_name="ecc")` writes `id-ecPublicKey` as the algorithm. Until now it wrote the OID of
  the curve P-256, which is no key algorithm.
- `prepare_spki(key, for_kga=True)` names the curve of an EC key in the parameters, which RFC 5480 Section 2.1.1
  requires. Until now they were absent, or named P-256 with `key_name="ecc"`.
- `prepare_spki(key, for_kga=True)` leaves the public key out for a composite private key too. Until now it ignored
  `for_kga` for these keys, but RFC 9810 allows only a zero-length BIT STRING there.

# 0.2.0

There is no 0.1.0 release: the unmerged branch `pkix-crypto-api` uses that number for a different API.

## Added

- `keyutils_py` exports `compute_hash`, `sha_alg_name_to_oid`, `get_hash_from_oid`, `ML_DSA_PRE_HASH_OID_2_NAME`,
  `encode_to_der`, `try_decode_pyasn1` and `BadAlg`. Until now they had to be imported from the submodules `oids`,
  `asn1utils` and `exceptions`, which still works.
- `KeyUtilsError` and its subclasses carry the `PKIFailureInfo` name and bit of RFC 9810 (`failinfo`, `bit_num`,
  `get_failinfo()`), and take a `failinfo=` argument that sets both
  ([#53](https://github.com/Guiliano99/keyutils-py/issues/53)).
- `load_private_key_from_file` reads the encrypted PEM format of the cmp-test-suite, a `<NAME> PRIVATE KEY` block with
  `Proc-Type` and `DEK-Info` headers. Only the label `AES-256-CBC` is accepted, the one that the cmp-test-suite writes;
  `AES-128-CBC`, `AES-192-CBC` and every other label raise a `ValueError`
  ([#54](https://github.com/Guiliano99/keyutils-py/issues/54)). Before, such a file failed with a base64 error.
- Composite FrodoKEM keys, the 8 algorithms of
  [draft-song-lamps-pq-composite-frodokem-02](https://www.ietf.org/archive/id/draft-song-lamps-pq-composite-frodokem-02.txt):
  `composite-kem-frodokem-976-<shake|aes>-<rsa3072|x25519>` and
  `composite-kem-frodokem-1344-<shake|aes>-<rsa4096|x448>`. Unlike composite ML-KEM, the private key holds the
  expanded FrodoKEM key and not a seed, so `save_key` ignores `save_type`. **The OIDs are the prototype OIDs of the
  draft** (`1.3.6.1.4.1.22554.5.12.1` to `.8`): they will change when IANA assigns the final ones, and a key file saved now
  will then no longer load.
- `list_algorithms(kind)` and `oids_for_names(kind, names)` (`keyutils_py.algorithms`): the algorithms of the kinds
  `sig`, `kem`, `public_key` and `key_transport` as `AlgInfo(kind, name, oid)`, sorted by OID, and the OIDs of given
  names; unknown names raise `ValueError`. The names of keys are those of `generate_key` where it takes one.
  `id-kem-rsa` is listed as the KEM `rsa-kem`.
- `is_public_key_oid` tells whether an OID is the algorithm of a public key that a certificate may carry, the OIDs
  of the `public_key` list. HashML-DSA is not (RFC 9881 Section 8.3), HashSLH-DSA is (RFC 9909 Section 5).
  A string that cannot be read as a dotted OID raises `ValueError`.
  It also answers `True` for the RSA, EC, EdDSA, X25519 and X448 keys, which the loaders do not read.
- `get_sig_alg_info`, `SigAlgInfo` and `SIG_ALG_OID_2_INFO`: one table with a row per signature
  algorithm (family, key name, hash, pre-hash mode, RSASSA-PSS padding, parameter shape, name of
  the CMS digest). `get_sig_alg_info` takes an OID or an `AlgorithmIdentifier`, reads
  `RSASSA-PSS-params` with the defaults of RFC 4055, refuses a `saltLength` outside 0 to 65535
  and, with `strict=True`, absent parameters where NULL is required. The table also has a row for
  rsaEncryption; `SIG_ALG_OID_2_PARAMETERS_SPEC`, now a view of the table, keeps its content.
  `sign_with_alg_id`, `verify_signature_with_alg_id` and `validate_sig_alg_id` use it.
  As hash and MGF1 hash, `RSASSA-PSS-params` may name SHA-1, SHA-2 and SHAKE only, with absent or
  NULL parameters.
- `sha_alg_name_to_oid`, `get_hash_from_oid`, `compute_hash` and `prepare_hash_alg_id` know `sha3_224`, `sha3_256`,
  `sha3_384` and `sha3_512` (OIDs and absent parameters of RFC 9688), and `compute_hash` also knows `sha1`.
  The `AlgorithmIdentifier` functions for RSASSA-PSS, MGF1 and RSAES-OAEP do not take SHA-3, see "Not supported".
- `check_consistency_sig_alg_id_and_key(alg_id, key)` checks that a signature `AlgorithmIdentifier` fits a private or
  public key, without signing or verifying. It raises `BadSigAlgID` for a mismatch in every key family, for a key that is
  no signature key and for an OID that is no signature OID. `sign_with_alg_id` and `verify_signature_with_alg_id` match
  the key by the same rule; the text of their `BadSigAlgID` errors changed. The parameters are not looked at, that is
  the task of `validate_sig_alg_id`. An RSA key fits `rsaEncryption` too, which signing refuses because it names no hash.
- `keyutils_py` exports `generate_key_based_on_alg_id`, `get_supported_pq_algorithms`, `prepare_rsa_pss_alg_id` and
  `subject_public_key_info_from_pubkey` ([#38](https://github.com/Guiliano99/keyutils-py/issues/38)). The import from
  `keyutils_py.keyutils` still works.
- `cms_digest_algs(key_name, signed_attrs=True)` returns the names of the digests that a signer may put in the
  `digestAlgorithm` of a CMS SignerInfo, the default first: for EdDSA (RFC 8419), ML-DSA (RFC 9882 Section 3.3 and
  Table 1), SLH-DSA (RFC 9814 Section 4) and composite ML-DSA (RFC 10082 Section 3.4). It returns `None` for a key
  without such a rule, e.g. RSA and ECDSA.
  `PURE_PQ_SIG_NAME_2_OID` maps the names of the ML-DSA and SLH-DSA keys to the identifiers of the pure mode, the only
  ones that a SignerInfo carries. Both are in the new module `keyutils_py.cms_algs`
  ([#46](https://github.com/Guiliano99/keyutils-py/issues/46)).
- `prepare_hash_alg_id` has the keyword `with_null` and is exported from `keyutils_py`. `with_null=False` leaves the
  parameters of SHA-1 and SHA-2 out, the form for a CMS digest algorithm (RFC 5754 Section 2 requires it for SHA-2,
  RFC 3370 Section 2.1 recommends it for SHA-1). The default still writes NULL, the form that RSASSA-PSS and MGF1 need.
- `prepare_sig_alg_id` builds the identifier for a key of every signature family and is exported from `keyutils_py`.
  Before, it raised `BadAlg` for ML-DSA, SLH-DSA, Falcon, HSS, XMSS, XMSSMT and composite keys. `hash_alg` is now
  `None` by default, which is still `sha256` for RSA, ECDSA and DSA. With an ML-DSA or SLH-DSA key, the hash of its
  pre-hash OID (`sha512` for ML-DSA) selects HashML-DSA or HashSLH-DSA; every other hash gives the pure OID.
  `use_rsa_pss=True` selects the `-pss` OID of a composite key with RSA. An object that is no key raises `BadAlg`
  instead of `ValueError`.
- KEM by `AlgorithmIdentifier`: `kem_alg_id`, `encaps_with_alg_id` and `decaps_with_alg_id`, exported from
  `keyutils_py`. `id-kem-rsa` is the identifier of RSA keys and takes `RsaKemParameters` with KDF3 (RFC 9690);
  `RSAKem`, `RSAEncapKey` and `RSADecapKey` now honour `hash_alg` as the hash of KDF3 (default SHA-256, as before).
  SHA-1 needs `allow_sha1=True` on decapsulation, and every failed decapsulation is the same `ValueError`.
  `encaps_with_alg_id` raises `InvalidKeyData` if the KEM cannot encapsulate to the public key.
- Public private-key and KEM predicates, plus typed signing, verification, and KEM checks, in
  `keyutils_py.types` and re-exported by `keyutils_py`. The `ensure_is_*` checks return the original
  key or raise `TypeError` for a type mismatch ([#34](https://github.com/Guiliano99/keyutils-py/issues/34)).
- Every post-quantum, stateful-hash and hybrid key class has the classmethod `supported_algorithms`, which returns
  the algorithm names of its family (a Chempat subclass: those with its KEM).
- DH keys load through `load_private_key_from_file`, `load_public_key_from_file`,
  `load_public_key_from_spki` and `load_private_key_from_one_asym_key`, and `save_key` writes a
  `DHPrivateKey` as PKCS #8 PEM. DH keys are not generated from an `AlgorithmIdentifier`.
- Public in-memory key helpers: `prepare_one_asymmetric_key`, `generate_different_public_key`,
  `private_key_to_private_numbers`, `check_public_key_is_not_unique`, `check_if_private_key_in_list`, and
  `verify_composite_signature_with_keys` ([#35](https://github.com/Guiliano99/keyutils-py/issues/35)).
- `get_pq_stateful_sig_index_from_sig` extracts the index from XMSS, XMSSMT and HSS/LMS
  signatures without verifying them. For HSS with uniform LMS tree heights it defaults to a
  hierarchy-wide index; `return_lms_index=True` extracts only the bottom LMS leaf.
- `is_nist_approved_xmss` and `is_nist_approved_xmssmt` check the exact parameter-set names
  from NIST SP 800-208, independent of liboqs availability.
- Documented and regression-tested HSS private-key round trips through the existing plain
  and encrypted PKCS#8 PEM APIs and the DER `OneAsymmetricKey` loader.
- Post-quantum signature private keys expose `nist_level` through their corresponding public keys.
- `load_public_key_from_spki` and `load_private_key_from_one_asym_key`, exported from `keyutils_py`: load a key from
  a `SubjectPublicKeyInfo` or a `OneAsymmetricKey`, given as DER bytes or a decoded structure. They support the
  post-quantum, stateful-hash, hybrid, DSA and DH keys that the file loaders support; other keys raise `NotImplementedError`.
  `load_public_key_from_file` now uses `load_public_key_from_spki`.
- DSA wrapper classes `DSAPrivateKey` and `DSAPublicKey` in
  `keyutils_py/keys/trad_keys.py`, backed by `pycryptodome`. They replace the
  `cryptography` DSA classes throughout the package, which `cryptography`
  51.0.0 deprecated; a Ruff `TID251` rule now bans importing
  `cryptography.hazmat.primitives.asymmetric.dsa` and using the `dsa` module of
  the Rust bindings (`cryptography.hazmat.bindings._rust.openssl.dsa`). See
  `docs/adr/0004-dsa-backed-by-pycryptodome.md`.

  - The wrappers keep the call shapes of the `cryptography` classes:
    `sign(data, hash_alg)`, `verify(signature, data, hash_alg)`,
    `private_bytes`, `public_bytes` and `public_key()`. `hash_alg` is a string
    such as `"sha256"`; a `cryptography` hash instance is also accepted. A
    failed verification raises `cryptography.exceptions.InvalidSignature`.
  - Keys load from `SubjectPublicKeyInfo` and PKCS#8 (PEM or DER; with a
    password, encrypted PEM or DER) and every malformed input raises
    `InvalidKeyData`. A PEM input must be one block with the right label
    (`PUBLIC KEY`, `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY`) and a strict
    base64 body. Key components larger than 4096 bits are refused before any
    primality test.
    `TraditionalOpenSSL` output is write-only; SSH formats are not read.
  - Policy: only 2048 and 3072 bit keys are generated (a 2048-bit key uses a
    224-bit `q`, where `cryptography` used 256). Signing needs SHA-256 and a
    key of at least 2048 bits. Verification accepts SHA-1, SHA-224, SHA-256,
    SHA-384 and SHA-512 for keys with a 1024- to 4096-bit `p` and a 160-,
    224- or 256-bit `q`, and raises `InvalidSignature` for any other size.
    Loading a key, or wrapping a pycryptodome key, refuses a public value
    outside the order-`q` subgroup and, for a private key, a private value
    that is out of range or does not match. `verify` raises `TypeError` for a
    signature or data that is not bytes-like, and so does `sign` for data.
  - `sign_with_alg_id` accepts DSA with `id-dsa-with-sha256` and absent
    parameters. `verify_signature_with_alg_id` still rejects DSA.

- `generate_key_based_on_alg_id` generates a DSA key (2048 bit) for `id-dsa`
  and `id-dsa-with-sha256`. An `AlgorithmIdentifier` that carries domain
  parameters is refused with `BadAlg`, because the generated key gets its own
  parameters; other DSA signature OIDs stay unsupported.
- `save_key` writes a `DSAPrivateKey` as PKCS#8 PEM, encrypted with the same
  PBES2 scheme and default password as the other key types; `save_type` is
  ignored. The file loads back with `load_private_key_from_file`.
- `sign_data` signs with an RSA key without `use_rsa_pss=True`, too: PKCS#1 v1.5 with `hash_alg` (default `sha256`).
  Before, it raised `NotImplementedError`. `verify_signature` takes RSA keys: PKCS#1 v1.5, and RSASSA-PSS with
  `use_rsa_pss`, `hash_alg` (SHAKE128 and SHAKE256 too) and `salt_length`, with the defaults of `sign_data`. It refuses an
  RSASSA-PSS signature whose message hash differs from the MGF1 hash (`second_hash_alg`, for negative tests).
  `keyutils_py.types` exports `RSAPrivateKey`.

## Changed

- `supported_algorithms` is abstract in the post-quantum and hybrid base classes of `keyutils_py.types`: a subclass
  outside this package must define it before it can be instantiated.
- **Breaking:** `verify_signature_with_alg_id` raises `BadAlg` for `sha1WithRSAEncryption` and for RSASSA-PSS with
  SHA-1, unless the caller passes the new keyword `allow_sha1=True`. RSASSA-PSS with SHA-1, also through omitted
  fields (RFC 4055 Section 3.1), verified before without the keyword. `sha1WithRSAEncryption` was always refused and
  now verifies with it. An MGF1 hash that differs from the hash still raises `BadSigAlgIDParams`. Signing, `verify_signature` and `verify_rsassa_pss_from_alg_id` do not refuse SHA-1.
- `get_supported_pq_stfl_algorithms` lists the XMSS names in the order of their IANA numbers, no longer in that of liboqs.
- Composite and Chempat public keys with FrodoKEM or McEliece load without generating a key first. For FrodoKEM this
  took 0.8 to 2.2 seconds for each key.
- FrodoKEM keys work without liboqs in all functions, with the bundled Python code: `generate_key`, `save_key`, the
  loaders, `compute_encaps` and `compute_decaps` raised `MissingOQSDependencyError`, although the key classes and the
  composite and Chempat keys with FrodoKEM did not need it. `get_supported_pq_algorithms` lists them without liboqs
  too. The Python code is slow, about one to three seconds to generate a key.
- The abstract hybrid key classes take the types of their two halves as type parameters, for example
  `HybridPublicKey[MLKEMPublicKey, X25519PublicKey]`, so `pq_key` and `trad_key` of composite, Chempat and X-Wing keys
  keep their exact types without overrides. The parameters have defaults: code that uses the classes without them, also in
  `isinstance`, does not change. `keyutils_py.types` exports `HybridSigTradPub` and `HybridSigTradPriv`.
- The abstract `HybridSigPrivateKey.sign` and `HybridSigPublicKey.verify` declare the options that composite signature keys
  accept, `ctx` and `use_pss`. They declared `**kwargs` and `hash_alg`, but the keys raise a `TypeError` for `hash_alg`.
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
- uv installs `liboqs-python` 0.17.0 from the
  [fork](https://github.com/Guiliano99/liboqs-python-stateful-sig/tree/build/enable-classic-mceliece),
  so that the automatic liboqs build includes Classic McEliece. pip still installs the PyPI wrapper.
- `cryptography` 51 is allowed (`>=49.0.0,<52.0.0`), and the lock file uses 51.0.1.
- `pycryptodome` 4.7.0 or newer (below 5) is now required. Older releases accept
  DSA public values that allow forged signatures, such as `y = 1`, and ECC keys
  whose public point is the point at infinity.
- The `pq` extra uses upstream `liboqs-python` releases from `0.16.0` up to,
  but not including, `0.18.0`. The Docker base image builds the matching
  native release with stateful signatures and Classic McEliece enabled.
- Multilevel HSS signatures use the HSS verifier in `pyhsslms` instead of
  a single-level liboqs LMS mechanism, which rejects them in liboqs 0.17.

- DH keys no longer use `cryptography`'s FFDH API, deprecated in `cryptography` 50.0.0.
  `DHPrivateKey` and `DHPublicKey` (`keyutils_py.keys.trad_keys`, exported by
  `keyutils_py.types`) hold `p`, `g`, `q`, `x` and `y` and read and write
  SubjectPublicKeyInfo and PKCS #8 (PEM or DER, plain or encrypted) with
  `dhpublicnumber` when `q` is known and PKCS #3 `dhKeyAgreement` otherwise;
  loaded values are checked (ADR 0007); `get_key_name` returns `dh` for them.
  Breaking: the new classes have none of `cryptography`'s `exchange()`,
  `private_numbers()`, `public_numbers()` and `parameters()` (nothing in the package
  uses them), and `cryptography` DH objects no longer match the
  `DHPrivateKey` / `DHPublicKey` aliases of `keyutils_py.types`.
- `generate_dh_key` / `generate_trad_key("dh", length=...)` without `p` uses the
  RFC 7919 group of that size (2048, 3072, 4096, 6144 or 8192 bits) instead of
  generating a safe prime; other sizes, and `g` other than 2 without `p`, raise
  `ValueError`. With an explicit `p`, at least 512 bits are required as before, but the
  primality of `p` is no longer checked (`cryptography` rejected a composite `p`).
- Ruff rule TID251 bans imports of `cryptography.hazmat.primitives.asymmetric.dh` and of
  its Rust binding `cryptography.hazmat.bindings._rust.openssl.dh`.

- FrodoKEM algorithm identifiers now follow
  [draft-ietf-lamps-frodokem-certificates-01](https://www.ietf.org/archive/id/draft-ietf-lamps-frodokem-certificates-01.txt)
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
- **Breaking:** `sign_data` and `verify_signature` have keyword-only options instead of `**kwargs`. An unknown option,
  such as `hash_algo="sha512"`, raises a `TypeError`. Before, most key types ignored it and signed with the default
  hash. This includes `use_pre_hash` for `sign_data` and `second_hash_alg` for `verify_signature`, which never had an
  effect. The names and defaults of the options do not change.

## Removed

`PQKeyFactory.validate_pq_key_export` and `PQKeyFactory.validate_ml_key_export_single`. Nothing else in the package
used them. To compare an exported key with the original, load it with `load_private_key_from_one_asym_key` and compare
`private_bytes_raw()` of both.

The ASN.1 classes `MLDSA<44|65|87>PrivateKeyASN1`, `MLKEM<512|768|1024>PrivateKeyASN1`, `BothMLDSA<44|65|87>` and
`BothMLKEM<512|768|1024>` of `keyutils_py.data_objects`. Use `rfc9881.ML_DSA_<44|65|87>_PrivateKey` and
`rfc9935.ML_KEM_<512|768|1024>_PrivateKey` of `pyasn1-alt-modules`, as the package now does. The DER of saved keys does
not change ([#47](https://github.com/Guiliano99/keyutils-py/issues/47)).

These FrodoKEM versions are no longer supported because the draft assigns them
no OID, so they cannot be used in X.509 / PKIX structures:

- `frodokem-640-aes` and `frodokem-640-shake`: key generation, loading and all
  hybrid combinations.
- `chempat-frodokem-640-aes-ecdh-brainpoolP256r1` and
  `chempat-frodokem-640-shake-ecdh-brainpoolP256r1`.

## Fixed

- `try_decode_pyasn1` raises `BadAsn1Data` for an `Any` or `OctetString` without a value, such as absent parameters. It
  raised an error of `pyasn1`, which `load_private_key_from_file` passed on for an encrypted key without its encryption
  parameters.
- `load_private_key_from_file` raises `ValueError` for an encrypted key whose PBKDF2 salt is `otherSource`. That raised an
  error of `pyasn1` too.
- `save_key` refuses `save_type="seed_and_raw"` for a FrodoKEM key with `ValueError`. It wrote a file that
  `load_private_key_from_file` refused. Use `"seed"` or `"raw"`.
- RSASSA-PSS with a salt length of 0 is signed and verified without salt. `sign_with_alg_id`, `sign_data`,
  `verify_signature_with_alg_id` and `verify_rsassa_pss_from_alg_id` took the length of the digest instead: they refused
  a valid signature and accepted one with the wrong salt length.
- RSA-KEM refuses with a `ValueError`, before it computes, a modulus over 16384 bits, and on encapsulation a public
  exponent over 64 bits for a modulus over 3072 bits: the limits of OpenSSL. A received key could cost minutes.
- `encaps()` of an X-Wing public key, and so `compute_encaps`, raises `InvalidKeyCombination` for an ephemeral key
  that is no X25519 private key. It drew a random one instead.
- `generate_key("composite-sig", ...)` generates ML-DSA-87 with ECDSA on `secp521r1` from `pq_name`, `trad_name` and
  `curve`, or for an existing `secp521r1` key. It raised `ValueError`; only the full algorithm name worked.
- The private key of a composite ML-DSA or ML-KEM key with an EC half no longer contains `publicKey` in its
  `ECPrivateKey`, as RFC 10073 Section 4 and draft-ietf-lamps-pq-composite-kem-24 Section 4 require. Key files saved
  before still load. `key_size` of these private keys and `private_bytes_raw()` of a composite ML-KEM one are smaller
  ([#55](https://github.com/Guiliano99/keyutils-py/issues/55)).
- A composite ML-DSA key with RSA and PKCS #1 v1.5 keeps its OID when it is saved. It was written with the OID for
  RSASSA-PSS: `composite-sig-ml-dsa-44-rsa2048` as `composite-sig-ml-dsa-44-rsa2048-pss`, and the two with ML-DSA-65
  likewise. The key now remembers the algorithm it was generated or loaded for, and `get_oid()`, `to_spki()`,
  `public_key()` and `generate_different_public_key` follow it; `prepare_spki`, signing and verifying still use
  PKCS #1 v1.5 unless the caller asks for RSASSA-PSS. A key built from two halves is for RSASSA-PSS as
  before; `CompositeSigPrivateKey` and `CompositeSigPublicKey` take `use_pss=False` for PKCS #1 v1.5. A file that was
  saved with the wrong OID loads as before, and stays an RSASSA-PSS key.
- A composite key loads only if its RSA or EC half has the encoding that RFC 10073 Section 4 and
  draft-ietf-lamps-pq-composite-kem-24 Section 4 require: `RSAPublicKey`, `RSAPrivateKey` or `ECPrivateKey`. A PKCS #8
  private key, an `ECPrivateKey` with explicit curve parameters, and a `SubjectPublicKeyInfo` in a composite KEM public
  key were loaded as well. They now raise
  `InvalidKeyData`, and so does a malformed RSA half of a composite signature public key, which raised `BadAsn1Data`.
- `id_rsa_kem_spki` is `1.2.840.113549.1.9.16.3.14` (RFC 9690). It was `1.2.840.113549.1.9.16.3`, the arc above
  the S/MIME algorithms, so `prepare_spki` with the key name `rsa-kem` and the RSA-KEM key classes wrote an OID that
  names no algorithm. What was written with the old OID has to be written again.
- A post-quantum or hybrid `OneAsymmetricKey` with a `publicKey` in version 0 is refused with `InvalidKeyData`, and so is
  a hybrid one with a version other than 0 or 1. RFC 5958 Section 2 defines only these two versions and requires
  version 1 (`v2`) for a `publicKey`. Such keys were loaded before. A decoded structure without a version and a version
  too large to print raise `InvalidKeyData` too.
- `encaps()` of a `DHKEMPublicKey`, such as the traditional half of a composite KEM or Chempat key, works without
  arguments and generates the ephemeral key, as the abstract `KEMPublicKey.encaps` declares. It raised `TypeError`.
- `HybridSigPublicKey.name` works for an Ed448 public key, and the class declares that its traditional half can be an
  RSA key. `HybridKEMPrivateKey` checked for an EC public key where its traditional half is a private key.
- `load_private_key_from_file` and `load_public_key_from_file` find the key in a PEM file with other text, such as the
  `Bag Attributes` of OpenSSL, UTF-8 comments or a certificate, as RFC 7468 Sections 2 and 5.2 permit. They raised
  `binascii.Error`, `UnicodeDecodeError`, `BadAsn1Data` or `InvalidKeyData`. Of several keys the first is loaded; an
  encrypted key was preferred to an unencrypted one before it.
- The same loaders raise `InvalidKeyData` for a file without a private or public key, for a malformed base64 body and
  for an encrypted block that is not an `EncryptedPrivateKeyInfo`. They now also refuse a PEM block whose BEGIN or END
  line has other text on it, whose END line is missing or has another label, and a key under the label of another kind,
  for example a private key under `PUBLIC KEY`. Most such files were loaded before.
- `generate_key("composite-sig", curve=...)` works with a curve alone and generates the first combination with it. It
  raised `AttributeError`. A curve that no combination has raises `ValueError`.
- An ML-DSA or ML-KEM private key with both a seed and an expanded key that do not belong together is refused, as
  RFC 9881 Section 8.2 and RFC 9935 Section 8 require: `MismatchingKey` from the loaders, `InvalidKeyData` from
  `MLKEMPrivateKey.from_private_bytes`. Such a key was loaded before.
- Without liboqs, `decaps` of an ML-KEM key refuses a ciphertext that is too long with `ValueError`, as FIPS 203
  Section 7.3 requires. It returned a wrong shared secret for ML-KEM-512, and for ML-KEM-768 and ML-KEM-1024 keys that
  were loaded in the expanded form.
- `decaps` of an X-Wing key refuses a ciphertext that is longer than 1120 octets with `ValueError`. It ignored the
  additional octets and returned the shared secret.
- RSAES-OAEP by `AlgorithmIdentifier` follows RFC 4055 Section 4.1, in `encrypt_data_with_public_key_alg_id`,
  `decrypt_data_with_public_key_alg_id` and `get_rsa_oaep_padding`. The parameter of `id-mgf1` is the
  `AlgorithmIdentifier` of a hash, as OpenSSL writes it. An absent field has its default (SHA-1, MGF1 with SHA-1, the
  empty label), and a label of up to 4096 octets is supported. Before, the output of `openssl cms` with OAEP raised
  `BadAsn1Data` or `PyAsn1Error`, and a label raised `NotImplementedError`.
  **Breaking:** the form that was read before, a bare hash OID as the parameter of `id-mgf1`, is no valid
  `RSAES-OAEP-params` and raises `BadAsn1Data`. So does a mask generation function other than MGF1, and a hash other than
  SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512, such as SHAKE or the OID of a signature algorithm.
- The FrodoKEM key classes check the length of raw keys without liboqs too. They accepted any length, so a Chempat
  public key with a FrodoKEM key that was cut off was loaded. A private key of the wrong length now raises
  `InvalidKeyData` with liboqs as well, like a public key and an ML-KEM key. It raised `ValueError`.
- An ML-KEM public key with a coefficient that is not smaller than 3329 is refused with `InvalidKeyData`, as FIPS 203
  Section 7.2 requires. An ML-KEM-512 key was loaded before: `encaps` then raised `RuntimeError` with liboqs, and used the
  invalid key without liboqs. An ML-KEM-768 or ML-KEM-1024 key with such a coefficient or of the wrong length raised
  `ValueError`.
- An ML-DSA or Falcon public key of the wrong length is refused with `InvalidKeyData`, in a `SubjectPublicKeyInfo` and as
  the public key of a `OneAsymmetricKey`. ML-DSA raised `ValueError`. Falcon loaded the key, even an empty one, and failed
  only in `verify`.
- An ML-KEM expanded private key whose `H(ek)` is not the hash of its encapsulation key is refused with
  `InvalidKeyData`, as FIPS 203 Section 7.3 and RFC 9935 Section 8 require. Such a key was loaded before; without
  liboqs, `decaps` then returned a wrong shared secret.
- An XMSSMT public or private key that names an unknown or unsupported parameter set is refused with `InvalidKeyData`,
  as an XMSS key already was. It raised `KeyError`.
- `==` of post-quantum, hybrid and traditional KEM private keys compares the keys. It compared only the class, so two
  different keys of the same class were equal. A stateful key that has signed is not equal to an older copy of itself.
- `to_spki()` of a composite KEM public key works; it raised a `TypeError`.
- `==` of post-quantum public keys compares the algorithm too. The same bytes loaded for two SLH-DSA, FrodoKEM or Falcon
  parameter sets of the same size were equal.
- An HSS private key that states another number of levels than its data has is refused with `InvalidKeyData` at once.
  The loader generated a new key for each missing level first, so a malformed key could block it.
- A failed load of an encrypted private key now always raises the same error. A wrong password, a damaged file and an
  unsupported key type all raise `InvalidKeyData` with one message, in `load_private_key_from_file`,
  `DSAPrivateKey.load` and `DHPrivateKey.load`. Before, `load_private_key_from_file` raised `ValueError`, `InvalidKeyData`, `NotImplementedError` or
  `MissingOQSDependencyError`, depending on the decrypted data.
- `private_bytes` and `save_key` write an SLH-DSA private key as `SK.seed || SK.prf || PK.seed || PK.root`
  (4n octets, RFC 9909 Section 7). Before, they wrote the 3n-octet seed, which OpenSSL refuses.
  `save_type="seed"` still writes the seed, and files with the seed still load. A key loaded from the full
  form has its seed too.
- `generate_key_based_on_alg_id` generates an EC key on `secp256k1`. It raised `ValueError` for this curve, because it had
  its own list of curves.
- `public_bytes()` without arguments returns the DER-encoded `SubjectPublicKeyInfo` for post-quantum, hybrid,
  RSA-KEM and DHKEM public keys. The old default, `Encoding.Raw` with `SubjectPublicKeyInfo`, always raised an error.
- `save_key` refuses `save_type="raw"` and `"seed_and_raw"` for a composite ML-DSA or ML-KEM key with `ValueError`, as
  `prepare_one_asymmetric_key` does: the standards define only the seed form. It wrote a file that could not be loaded,
  or raised `AttributeError`.
- `ChempatPrivateKey.from_private_bytes(key.private_bytes_raw(), name)` works
  for every Chempat algorithm; it read a length prefix that only the PKCS#8
  export wrote. The PKCS#8 export of a Chempat key with ML-KEM loads with
  `HybridKeyFactory.from_one_asym_key` (it raised `BadAsn1Data`), and a
  Chempat key loaded without its ML-KEM seed can be saved with the default
  save type.
- `PQKeyFactory.from_private_bytes` no longer generates a key to learn the private key size, which made loading a
  Chempat key with FrodoKEM take most of a second. It cut the input to that size; now ML-KEM `seed || expandedKey`
  loads as the right key and extra octets are refused.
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
  EC point (RFC 9180, Section 7.1.1, and draft-ietf-lamps-pq-composite-kem-24,
  Section 4). A compressed point was accepted and gave a different shared
  secret in RFC 9180 mode and in Composite KEM.
- `DHKEMPublicKey.name` of an RFC 9180 key is `dhkem-` followed by the
  traditional key name (for example `dhkem-ecdh-secp256r1`); it was only
  `dhkem-` because of operator precedence.
- RSA-KEM encapsulation draws the secret integer from `secrets` in the range `0..n-1` (RFC 9690 Appendix A.1). It used
  the `random` module, whose output can be predicted.
- `private_bytes` of the post-quantum, hybrid, stateful-hash and RSA-KEM private keys raises `ValueError` for an
  encryption other than `NoEncryption` and `BestAvailableEncryption`, for example one made with
  `PrivateFormat.PKCS12.encryption_builder()`. It returned the private key as unencrypted PEM.
- `sign_with_alg_id` and `verify_signature_with_alg_id` raise `BadSigAlgID` when a post-quantum or stateful-hash key
  does not belong to the OID of the algorithm identifier. An ML-DSA-44 key signed and verified under the OID of
  ML-DSA-65 or of ECDSA before.
- `sign_with_alg_id` and `verify_signature_with_alg_id` use the pre-hash mode for a HashML-DSA or HashSLH-DSA OID. They
  used the pure mode, so signatures made under such an OID by an older version no longer verify under it.
- ML-DSA verification raises `InvalidSignature` for a signature of the wrong length. The pre-hash mode accepted
  trailing bytes and raised `IndexError` for a short signature.
- `estimate_key_security_strength` works for ML-DSA and SLH-DSA private and public keys without liboqs (#86).
- `private_bytes` of an ML-DSA or ML-KEM private key writes keys that load again. `privateKey` now holds the
  `seed [0]` alternative of the RFC 9881 or RFC 9935 `CHOICE`, or `expandedKey` for a key without a seed, instead of
  the bare bytes, which the loaders refused with `BadAsn1Data`. Code that read the bare bytes from `privateKey` has to
  decode the `CHOICE`. ML-KEM Chempat keys are not changed by this.
- `load_public_key_from_spki` refuses a hybrid SPKI (composite signature, composite KEM, Chempat, X-Wing) with
  parameters, as it already did for a post-quantum key: a composite PUBLIC-KEY has "PARAMS ARE absent" (RFC 10073
  Section 5.3, draft-ietf-lamps-pq-composite-kem-24 Section 5.3). `InvalidKeyData`. Such an SPKI was loaded before.
- The composite signature (ECDSA) and composite KEM (ECDH) public-key loaders refuse a compressed EC point, in an SPKI
  and in the `publicKey` of a `OneAsymmetricKey`: RFC 10073 Section 4 and draft-ietf-lamps-pq-composite-kem-24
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
- `verify_signature` verifies DSA signatures (it raised `NotImplementedError`).
- `load_private_key_from_file` and `load_public_key_from_file` load DSA keys.
- `TradKeyFactory.load_public_key_from_spki` and
  `TradKeyFactory.load_private_key_from_one_asym_key` load DSA keys;
  `load_private_key_from_file`, `load_public_key_from_file` and `compute_ecdh`
  use them. Apart from DSA and DH, both methods still raise
  `NotImplementedError` for traditional keys. A DSA `OneAsymmetricKey` with a version other than 0
  or 1, or with a public key in version 0, raises `InvalidKeyData`.
- `compute_ecdh` no longer hands the key of a DSA or DH certificate to
  `cryptography`; it raises its usual "does not carry an ECDH public key"
  `ValueError`, or `InvalidKeyData` if that key is malformed.
- The pure-Python FrodoKEM implementation works with `bitstring` 4 and 5: the
  `BitArray(length=...)` / `BitArray(n)` calls and the `ConstBitStream` read of
  the secret key, which `bitstring` 5 removed, are replaced.
- `HSSPublicKey.from_public_bytes` and `HSSPrivateKey.from_private_bytes`
  raise `InvalidKeyData` for bytes that `pyhsslms` cannot parse (for example a
  truncated public key) instead of the `ValueError` of `pyhsslms`, as the HSS
  key constructors already did. A truncated HSS private key, which `pyhsslms`
  parses into a different key without an error, is now rejected as well.
- `validate_sig_alg_id`, `sign_with_alg_id`, `verify_signature_with_alg_id` and `verify_rsassa_pss_from_alg_id` read
  `RSASSA-PSS-params` as `get_sig_alg_info` does:
  - Omitted fields have their default values (RFC 4055 Section 3.1): SHA-1, MGF1 with SHA-1, salt length 20. Signing and
    verifying raised `PyAsn1Error`.
  - Trailing data (also in the MGF1 parameters), a `trailerField` other than 1, a `saltLength` outside 0 to 65535, a mask
    generation function other than MGF1, an MGF1 hash that differs from the hash, hash parameters other than NULL, and a
    hash that is unknown, SHA-3 or the OID of a signature algorithm raise `BadSigAlgIDParams`. `sign_with_alg_id` signed with SHA-256 or with another MGF1 hash than the identifier says. To
    make a signature that does not match its identifier, sign with
    `sign_data(data, key, use_rsa_pss=True, hash_alg=...)`.
  - An `AlgorithmIdentifier` without an OID raises `BadAlg`, no longer `PyAsn1Error`.
- `get_hash_from_oid` returns `None` for the OIDs of pure SLH-DSA, as it did for pure ML-DSA; `get_rsa_oaep_padding`
  no longer takes them as a hash.
- Decrypting an encrypted PKCS#8 key (`load_private_key_from_file`) refuses a
  PBKDF2 iteration count outside 1 to 10,000,000 and a `keyLength` other than
  32 with a `ValueError` before any key derivation, so a crafted file cannot
  make loading run for a time the attacker chooses.

## Not supported

- SHA-3 in an RSASSA-PSS, MGF1 or RSAES-OAEP `AlgorithmIdentifier`: no RFC defines it (RFC 9688 has PKCS #1 v1.5 and
  ECDSA only). `prepare_rsa_pss_alg_id`, `prepare_mgf1_alg_id`, `get_rsa_oaep_padding` and the
  functions that validate, sign or verify with an `AlgorithmIdentifier` refuse it. `sign_data` with
  `use_rsa_pss=True` and `sign_data_rsa_pss` take the hash by name and still sign with SHA-3, as before.
- `estimate_key_security_strength` for DH keys: the function is for the keys that X.509 certificates carry, so a DH
  key raises `NotImplementedError`.
- The eFrodoKEM-976/1344 variants: draft-ietf-lamps-frodokem-certificates-01
  removed their OIDs (`.3`, `.4`, `.7`, `.8`), because a certificate cannot
  enforce their limit of 256 ciphertexts per public key. `liboqs`
  provides them, `keyutils_py` does not use them.

# 0.0.1

- Created

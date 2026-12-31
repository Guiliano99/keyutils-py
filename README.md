<!--
SPDX-FileCopyrightText: Copyright 2025

SPDX-License-Identifier: Apache-2.0
-->
# keyutils-py

A self-contained Python library for **post-quantum** and **hybrid** key
operations: key generation, signing, verification, encapsulation,
decapsulation, ECDH, key persistence (PKCS#8 / SPKI), and security-strength
estimation. Built around `pyasn1`, `cryptography`, `pyhsslms`, and
optionally `liboqs`.

## Supported algorithms

| Family                  | Algorithms                                                                     | Backed by                       |
|-------------------------|--------------------------------------------------------------------------------|---------------------------------|
| PQ signature            | ML-DSA-44/65/87 (± pre-hash), SLH-DSA-* (12 modes), Falcon-512/1024 (± padded) | bundled FIPS 204/205 / liboqs   |
| PQ KEM                  | ML-KEM-512/768/1024, McEliece-* (5 modes), FrodoKEM-* (4 modes), SNTRUP761     | bundled Python code / liboqs    |
| PQ-Stateful-hash        | HSS / LMS, XMSS, XMSSMT                                                        | `pyhsslms` / liboqs             |
| Hybrid                  | composite-sig, composite-kem, chempat, xwing                                   | local                           |
| Traditional KEM helpers | RSA-KEM (RFC 9690), DHKEM (RFC 9180), ECDH                                     | `cryptography`                  |
| Traditional keys        | RSA, EC, Ed25519, Ed448, X25519, X448: generate and load, but not save         | `cryptography`                  |
| RSA signature           | PKCS#1 v1.5 (SHA-1/2/3), RSASSA-PSS (SHA-1/2/3 + SHAKE128/256)                 | `cryptography` + `pycryptodome` |

## Install

```bash
pip install -e .                # HSS / LMS works out of the box
pip install -e '.[pq]'          # adds liboqs for XMSS / XMSSMT / Falcon / McEliece / SNTRUP761
pip install -e '.[dev]'         # dev tooling
```

Without the `pq` extra, OQS-backed entry points raise
`MissingOQSDependencyError` at the dispatch boundary. FrodoKEM works without it,
but takes seconds per key.

If liboqs is installed, but the loaded build does not have the algorithm, the same
entry points raise `AlgorithmUnavailableError`, a `BadAlg`. Loading an encrypted private
key raises `InvalidKeyData` as for a wrong password, and the message names the missing
algorithms. `get_supported_pq_algorithms` lists only what the loaded liboqs has.

Match the native liboqs release to the Python binding (for example, liboqs
0.16.0 for liboqs-python 0.16.0.2). For Classic McEliece with liboqs 0.17,
build liboqs with `-DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON` and point
`OQS_INSTALL_PATH` to its install prefix; it is disabled by default upstream.
The project's Docker base image enables it and the stateful signature options.

## Quick tour

### 1. Generate, sign, verify

```python
from keyutils_py import generate_key, sign_data, verify_signature

key = generate_key("ml-dsa-44")
sig = sign_data(b"hello", key)
verify_signature(key.public_key(), sig, b"hello")
```

`generate_key` also takes `rsa` (`length=3072`), `ecdsa` or `ecdh` (`curve="secp384r1"`), `ed25519`, `ed448`, `x25519`
and `x448`. The result is a key of `cryptography`.

RSA keys of `cryptography` sign PKCS#1 v1.5 with SHA-256 by default. `verify_signature` takes the same options:

```python
sig = sign_data(b"hello", rsa_key, hash_alg="sha512")
verify_signature(rsa_key.public_key(), sig, b"hello", hash_alg="sha512")

# RSASSA-PSS. The default salt is as long as the digest, salt_length=0 is no salt.
sig = sign_data(b"hello", rsa_key, use_rsa_pss=True, hash_alg="shake256", salt_length=0)
verify_signature(rsa_key.public_key(), sig, b"hello", use_rsa_pss=True, hash_alg="shake256", salt_length=0)
```

### 2. Encapsulate, decapsulate

```python
from keyutils_py import generate_key, compute_encaps, compute_decaps

priv = generate_key("ml-kem-768")
shared, ct = compute_encaps(priv.public_key())
recovered = compute_decaps(priv, ct)
assert recovered == shared
```

For hybrid KEMs the same calls work; pass `other_key=` for ECDH-based
schemes:

```python
from cryptography.hazmat.primitives.asymmetric import x25519
from keyutils_py import generate_key, compute_encaps, compute_decaps

priv = generate_key("xwing")
ephemeral = x25519.X25519PrivateKey.generate()
shared, ct = compute_encaps(priv.public_key(), other_key=ephemeral)
```

### 3. ECDH (with cofactor option) — accepts a cert

```python
from cryptography.hazmat.primitives.asymmetric import ec
from keyutils_py import compute_ecdh

a = ec.generate_private_key(ec.SECP256R1())
b = ec.generate_private_key(ec.SECP256R1())

# public-key form
shared = compute_ecdh(a, b.public_key())
# or pass an rfc9480.CMPCertificate that carries an ECDH SPKI
# shared = compute_ecdh(a, peer_cert)
# cofactor multiplication for non-1 cofactor curves
shared = compute_ecdh(a, b.public_key(), use_cofactor=True)
```

### 4. Save and load (PKCS#8 PEM)

```python
from keyutils_py import generate_key, save_key, load_private_key_from_file

key = generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w8", levels=2)
save_key(key, "/tmp/k.pem", password="hunter2")
restored = load_private_key_from_file("/tmp/k.pem", password="hunter2")
```

### 5. Build a SubjectPublicKeyInfo

```python
from keyutils_py import generate_key, prepare_spki

key = generate_key("ml-dsa-44")
spki = prepare_spki(key)  # default
spki = prepare_spki(key, hash_alg="sha512")  # ML-DSA pre-hash OID
spki = prepare_spki(rsa_key, use_rsa_pss=True)  # RSA-PSS-tagged
spki = prepare_spki(for_kga=True, key_name="rsa")  # empty-key SPKI
```

### 6. AlgorithmIdentifier-driven sign/verify

```python
from keyutils_py import (
    prepare_rsa_pss_alg_id,
    sign_with_alg_id,
    validate_sig_alg_id,
    verify_signature_with_alg_id,
)

alg_id = prepare_rsa_pss_alg_id("sha256")
validate_sig_alg_id(alg_id)  # raises BadSigAlgIDParams if malformed
sig = sign_with_alg_id(rsa_key, alg_id, b"data")
verify_signature_with_alg_id(rsa_key.public_key(), alg_id, b"data", sig)
```

### 7. Estimate security strength

```python
from keyutils_py import generate_key, estimate_key_security_strength

estimate_key_security_strength(generate_key("xwing"))  # min(192, 128) = 128
estimate_key_security_strength(generate_key("ml-kem-1024"))  # 256
```

### 8. Negative-test helpers

`manipulate_sig_based_on_key` produces a guaranteed-invalid signature
shaped like the original (for regression tests):

```python
from keyutils_py import generate_key, sign_data, manipulate_sig_based_on_key

key = generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w8", levels=2)
sig = sign_data(b"msg", key)
broken = manipulate_sig_based_on_key(sig, key)  # corrupts LMOTS, leaves auth-path intact
```

### 9. Inspect stateful signatures

After verifying a signature, call `get_pq_stateful_sig_index_from_sig(signature, public_key)`
to get its XMSS, XMSSMT, or HSS index. For HSS with the same LMS tree height at every level,
the default index spans the whole hierarchy. For mixed tree heights, only leaf-only mode
(`return_lms_index=True`) is supported. A bottom LMS leaf repeats after a subtree rollover
and is not sufficient for reuse tracking.

`is_nist_approved_xmss(name)` and `is_nist_approved_xmssmt(name)` check the parameter sets
listed in [NIST SP 800-208](https://doi.org/10.6028/NIST.SP.800-208), not the signing device
or key's compliance with the publication's other requirements.

`save_key` and `load_private_key_from_file` preserve HSS signing state in plain or encrypted
PKCS#8 PEM. `load_private_key_from_one_asym_key` also accepts unencrypted DER. These APIs
do not prevent reuse caused by restoring an old copy or signing from multiple copies.

## Public API at a glance

The everyday surface lives at the top level:

| Concern | Functions |
|---|---|
| Lifecycle | `generate_key`, `generate_key_based_on_alg_id`, `save_key`, `load_private_key_from_file`, `load_private_key_from_one_asym_key`, `load_public_key_from_file`, `load_public_key_from_spki`, `MAX_PBKDF2_ITERATIONS` |
| In-memory key helpers | `prepare_one_asymmetric_key`, `generate_different_public_key`, `private_key_to_private_numbers`, `check_public_key_is_not_unique`, `check_if_private_key_in_list` |
| Signing | `sign_data`, `verify_signature`, `sign_with_alg_id`, `verify_signature_with_alg_id`, `verify_composite_signature_with_keys`, `validate_sig_alg_id`, `prepare_sig_alg_id`, `prepare_rsa_pss_alg_id` |
| Signature algorithm table | `get_sig_alg_info`, `SIG_ALG_OID_2_INFO`, `SigAlgInfo` |
| CMS SignerInfo digest | `cms_digest_algs`, `PURE_PQ_SIG_NAME_2_OID`, `prepare_hash_alg_id` |
| KEMs / ECDH | `compute_encaps`, `compute_decaps`, `kem_alg_id`, `encaps_with_alg_id`, `decaps_with_alg_id`, `compute_ecdh` |
| RSA key transport | `prepare_rsa_oaep_alg_id`, `get_rsa_oaep_padding`, `encrypt_data_with_public_key_alg_id`, `decrypt_data_with_public_key_alg_id` |
| SPKI | `prepare_spki`, `subject_public_key_info_from_pubkey` |
| Inspection | `get_key_name`, `get_supported_pq_algorithms`, `estimate_key_security_strength` |
| Stateful signatures | `get_pq_stateful_sig_index_from_sig`, `is_nist_approved_xmss`, `is_nist_approved_xmssmt` |
| Algorithm lists | `list_algorithms`, `oids_for_names`, `is_public_key_oid`, `AlgInfo`, `ML_DSA_PRE_HASH_OID_2_NAME` |
| Hashes | `compute_hash`, `sha_alg_name_to_oid`, `get_hash_from_oid` |
| DER | `encode_to_der`, `try_decode_pyasn1` |
| Errors | `BadAlg`, `BadSigAlgIDParams`, `AlgorithmUnavailableError`, `MissingOQSDependencyError` |
| Negative tests | `manipulate_sig_based_on_key` |

Power-user helpers live in topic submodules:

| Submodule | Contents |
|---|---|
| `keyutils_py.keyutils` | `prepare_alg_id`, `prepare_mgf1_alg_id`, `decode_alg_id_parameters`, `prepare_subject_public_key_info`, `get_supported_pq_stfl_algorithms`, `load_pq_stfl_keys_from_dir`, `modify_pq_stateful_sig_private_key` |
| `keyutils_py.compute` | `sign_data_rsa_pss`, `verify_rsassa_pss_from_alg_id`, `verify_rsassa_pss_shake` |
| `keyutils_py.oids` | `SIG_ALG_OID_2_PARAMETERS_SPEC`, the OID tables |
| `keyutils_py.enums` | `SigAlgParametersSpec`, `KeySaveType` |
| `keyutils_py.asn1utils` | `prepare_bit_string`, `get_asn1_bytes_value` |
| `keyutils_py.exceptions` | the other error classes |
| `keyutils_py.data_objects` | `FixedSHAKE128`, `FixedSHAKE256` |
| `keyutils_py.factories` | `HybridKeyFactory`, `PQKeyFactory`, `PQStatefulSigFactory`, `TradKeyFactory`, `AbstractKeyFactory` |

### What an import loads

Importing any submodule loads all key code. Python runs `keyutils_py/__init__.py` first, and that file imports the
key classes and the operations of every family. So `from keyutils_py.exceptions import BadAlg` costs as much as
`import keyutils_py`: roughly half a second, with `cryptography`, `pycryptodome`, `pyhsslms` and, if it is installed,
liboqs.

- If a program needs keys only sometimes, import `keyutils_py` inside the function that uses it.
- Without `liboqs-python`, the first import logs the warning `oqs module is not installed`.
- With `liboqs-python` but without the native liboqs, the first import downloads and builds liboqs. If that fails,
  `liboqs-python` ends the program with `SystemExit`, which `except ImportError` does not catch. Install liboqs before, or
  set `OQS_INSTALL_PATH` to its install prefix.

### In-memory helpers

- `prepare_one_asymmetric_key` returns an unencrypted RFC 5958 object: `"v1"` (0) omits `publicKey`, and `"v2"`
  (1, the default) includes it. A supplied public key must match. With no `key_save_type`, the builder uses the
  seed form where supported, otherwise the native private format. An explicit format never falls back to another
  format. Composite ML-DSA uses its ML-DSA component seed (RFC 10073 §4.2); FrodoKEM supports seed and raw
  encodings separately, not `seed_and_raw`.
- `generate_different_public_key` accepts a public or private key. It uses the same algorithm and parameters by
  default; `algorithm=` can request another supported algorithm. Pass the extracted key, not a certificate or CSR.
- `check_public_key_is_not_unique` returns `True` on reuse. `strict=False` compares complete keys; the default
  also detects either shared hybrid component. `check_if_private_key_in_list` applies the strict test to the
  corresponding public keys and never exports a private value.
- `private_key_to_private_numbers` returns **secret bytes**, whose format depends on the key. EC/DH use an
  unsigned scalar, DSA a DER INTEGER, RSA DER PKCS#1, and EdDSA/XDH raw bytes. ML-DSA, ML-KEM, FrodoKEM
  and X-Wing require a retained seed; SLH-DSA returns its seed, the first 3n octets of the private key. Other PQ
  keys use their raw representation; other hybrids use their serialized private value. Stateful signatures export serialized signing state, not a seed. Do not initialize
  more than one live signer from that state. These bytes are not a generic key-generation input.
- `verify_composite_signature_with_keys` verifies using separately supplied ML-DSA and traditional public keys,
  in either order. Both signatures must verify under the supplied `AlgorithmIdentifier`. Trust in the keys is
  the caller's responsibility.

## Listing what's available

```bash
$ python -m keyutils_py
keyutils-py — PQ + hybrid key library

Stateful-hash families:
  hss: 80 algorithm(s)
  xmss: 21 algorithm(s)
  xmssmt: 16 algorithm(s)

PQ signature + KEM families:
  ml-dsa: 6 algorithm(s)
  slh-dsa: 24 algorithm(s)
  ...
```

## Development

```bash
# Install dev tooling
pip install -e '.[dev]'

# Run the suite
python -m unittest discover -s tests

# Lint and type-check
ruff check .
ruff format --check .
pyright
```

## License

Apache-2.0. See `LICENSES/`.

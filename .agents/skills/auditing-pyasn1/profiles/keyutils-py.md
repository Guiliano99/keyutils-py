<!--
SPDX-FileCopyrightText: Copyright 2026

SPDX-License-Identifier: Apache-2.0
-->
# Profile: keyutils-py

Use this with `SKILL.md` in the keyutils-py repository. The code is in `keyutils_py/`, the tests in `tests/`. Commands
run from the repository root with `.venv/bin/python`, which `make setup-dev` creates; `AGENTS.md`, "Setup and gates",
says how to set up. The script `scripts/check_pyasn1_facts.py` needs only pyasn1 and pyasn1-alt-modules.

## Rules from the repository

- A variable or argument that holds an ASN.1 object is tested with `is None`, a field with `field.isValue`, and a
  Boolean field is read with `bool(field)`: `univ.Boolean` has no `asBoolean()`. (`AGENTS.md`, "pyasn1"; rule 1 of
  `SKILL.md`.) The `rest` that a decode returns is `bytes`, so `if rest:` is correct.
- Tests call the exposed API of the package, not factories or private helpers. (`AGENTS.md`, "Tests use the public
  API".)
- Negative testing is a use of the package: `manipulate_sig_based_on_key` and
  `modify_pq_stateful_sig_private_key` produce invalid material on purpose. (`AGENTS.md`, "Purpose".)

## Helpers to reuse

`keyutils_py/asn1utils.py` has four functions, and no others. `keyutils_py.utils` re-exports the first two.

- `encode_to_der(structure)` encodes DER. `try_decode_pyasn1(data, asn1_spec, verbose=False)` decodes DER and returns
  `(decoded, rest)`. It raises `BadAsn1Data` if the data does not decode and `TypeError` if `data` is not `bytes`,
  `univ.Any` or `univ.OctetString`. It does not refuse `rest` [31]; the caller does. In `keyutils_py/` only these two
  functions call the pyasn1 encoder and decoder.
- `prepare_bit_string(value, target=None)` builds a BIT STRING from bytes or a hex string. With a `target` it returns
  `target.clone(value=bits)`, so a tagged field keeps its tag.
- `get_asn1_bytes_value(item)` returns `item.asOctets()` of a BIT STRING, OCTET STRING or `univ.Any`, and raises
  `TypeError` for other types.
- `keyutils_py/keyutils.py` builds the structures: `prepare_alg_id`, `prepare_hash_alg_id`, `prepare_mgf1_alg_id`,
  `prepare_rsa_pss_alg_id`, `prepare_sig_alg_id`, `decode_alg_id_parameters` (replaces `parameters` by the decoded
  structure, in place) and `prepare_spki` (the public name of `prepare_subject_public_key_info`).
- There is no shared helper for named bits, for times or for refusing bytes after a structure (`keys/trad_keys.py` has a
  private `_decode` that refuses them), and `keyutils_py/` and `tests/` hold no `datetime`, `GeneralizedTime`,
  `UTCTime` or X.509 keyUsage value. Rules 6 (named bits) and 8 (times) apply
  when you add one.

## What the code does now (measured on this branch)

- Rule 1: a scan of `keyutils_py/` and `tests/` for `if name:` and `not name` on names that hold an ASN.1 object
  (built by `rfc*` or `univ` calls, `prepare_*`, `try_decode_pyasn1`, or annotated with an ASN.1 type) found none. The
  package tests fields with `.isValue` (`grep -rn '\.isValue' keyutils_py`) and has no `["field"] is None`.
- Rule 7: `grep -rn 'try_decode_pyasn1(' keyutils_py` lists the call sites. Some of them refuse a non-empty
  `rest`, among them the file loaders and `keys/trad_keys.py`. These call sites do not:
  - Two decode bytes that a caller passes in: `HybridKeyFactory.from_one_asym_key` (`factories/hybrid_factory.py`) and
    `PQKeyFactory.from_one_asym_key` (`factories/pq_factory.py`). `load_private_key_from_file` refuses it
    (`keyutils.py`).
  - Some decode DER that was made a moment before. In `keys/trad_kem_keys.py` and `keys/abstract_wrapper_keys.py`,
    `cryptography` made it. In `factories/abstract_factory.py`, `_export_public_key` (called from
    `AbstractKeyFactory._get_public_bytes` and `HybridKeyFactory._may_get_pub_key`) decodes the `public_bytes` of the
    key, and `save_private_key_to_one_asym_key` decodes the `private_bytes` of the key.
  - Some decode the `parameters` of an AlgorithmIdentifier (`keyutils.py`, `compute.py`, and the PBES2 parameters in
    `keys/key_pyasn1_utils.py`).
- Rule 9: `keyutils_py/data_objects.py` defines ASN.1 classes (`Both*` and `*PrivateKeyASN1`) for the private keys of
  ML-DSA and ML-KEM. pyasn1-alt-modules 0.4.10 has `rfc9881.ML_DSA_{44,65,87}_PrivateKey` and
  `rfc9935.ML_KEM_{512,768,1024}_PrivateKey`; for random values in the `seed`, `expandedKey` and `both` forms, the six
  `*PrivateKeyASN1` classes encode the same bytes as these. Many of the `univ.ObjectIdentifier("...")` literals in
  `oids.py` and `keyutils.py` equal a constant of pyasn1-alt-modules with the same meaning: `id_sha1` (in `oids.py` and
  in `keyutils.py`), `id_sha224`, `id_sha256`, `id_sha384`, `id_sha512`, `id_shake128`, `id_shake256`,
  `rsaEncryption`, `id_dsa`, `id_alg_xmss_hashsig` and `id_alg_xmssmt_hashsig`. The Falcon OIDs and
  `1.3.6.1.5.5.7.6` have no constant. The literal `id_rsa_kem_spki` in `oids.py` (under the comment "RSA-KEM SPKI
  OID (RFC 9690)") is `1.2.840.113549.1.9.16.3`, which is the `rfc9688.id_alg` arc, while `rfc9690.id_rsa_kem_spki` is
  `1.2.840.113549.1.9.16.3.14`. The literal is probably wrong and is a defect for a fix of its own; do not replace it
  by `rfc9688.id_alg`. `test_rsa_kem` in `tests/test_rsa_pss.py` asserts the same string, so the fix changes that test
  too. The literal of `"ecc"` in `_KGA_KEY_NAMES_2_OID` (`keyutils.py`) is `1.2.840.10045.3.1.7`
  (`rfc5480.secp256r1`), but `_prepare_spki_for_kga` writes it into `spki["algorithm"]["algorithm"]`, where RFC 5480
  puts `id-ecPublicKey` (`rfc5480.id_ecPublicKey`). It is probably wrong and is a defect for a fix of its own; do not
  replace it by `rfc5480.secp256r1`.
- `prepare_bit_string` and `get_asn1_bytes_value` have no caller. The package calls `univ.BitString.fromOctetString` in
  several places outside `asn1utils.py` and `.asOctets()` directly [34]; use the helpers in new code.
- `clone()`, `deepcopy` and `copy.copy` are not used on an ASN.1 object. The one `clone` call is in
  `prepare_bit_string`, with a value. `copy.copy(seed)` in `keys/xwing.py` copies bytes.

## Tests

- The unit tests are `tests/test_*.py` and `tests/tests_pqc_stateful_sigs/`. Run them with `make unit_tests`
  (`python3 -m unittest discover -s tests`).
- `tests/test_keystore.py` and `tests/test_trad_keys.py` use `encode_to_der` and `try_decode_pyasn1` and discard `rest`
  (`grep -rnE 'encode_to_der|try_decode_pyasn1' tests`). Other files call the pyasn1 codec directly
  (`grep -rn 'pyasn1.codec' tests`), among them `tests/test_dispatch.py` and
  `tests/tests_pqc_stateful_sigs/tests_hss/test_hss_key_loading.py`. A new test uses the two helpers and checks `rest`
  (rule 7).
- A round trip through keyutils-py proves that it agrees with itself. What reads the DER too:
  - `cryptography` loads the DER that keyutils-py saves for an ML-KEM or ML-DSA key and derives the same public key
    (`TestCryptographyInteroperability` in `tests/test_pq_keys.py`; it calls a factory, do not copy that).
  - The liboqs tests (`tests/test_interop_pq_kem_oqs.py`) pass raw key bytes and ciphertexts to liboqs. They build and
    decode no SPKI or OneAsymmetricKey, so they cover no ASN.1 structure.
- The script exits 0 with "45 of 45 claims hold" and prints `references/output-pyasn1-0.6.5.txt` exactly, except the
  first line, for pyasn1 0.6.5, the version in `uv.lock`. For another version run it and compare with that file.

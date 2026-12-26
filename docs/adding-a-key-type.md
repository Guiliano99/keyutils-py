<!--
SPDX-FileCopyrightText: Copyright 2026

SPDX-License-Identifier: Apache-2.0
-->

# Adding a key type or a crypto backend to keyutils-py

## 1. Purpose and how to use it

- Use this guide to add an algorithm or a crypto library to `keyutils-py`. It is for developers
  and coding agents. Repository rules (`AGENTS.md`, where the branch has one) win over it.
- It describes the tree with DSA behind `TradKeyFactory._TRAD_ALGORITHMS`; a branch with a
  `CombinedKeyFactory` routes differently and exports more names: re-check sections 2 and 4.
- Read section 2, the checklist of your family in section 3, then sections 4 to 8.
- Prove every change through exposed functions: assert the TYPE they return, and round trip.
- Find code by symbol (`grep -rn "<symbol>" keyutils_py`). Source paths without a
  prefix are under `keyutils_py/`; `tests/`, `docs/`, `data/dockerfiles/` and root files are not.

## 2. The few registration points

`[H]` marks a hand-kept list or an `isinstance` chain: a new class falls out of it silently, as
`BadAlg`, `NotImplementedError`, `ValueError` or an empty listing.

| Register | File: symbol | For |
|---|---|---|
| Sig OID to name | `oids.py`: `<ALG>_OID_2_NAME`, `TRAD_SIG_OID_2_NAME` | trad |
| Signature row | `oids.py`: loop in `_build_sig_alg_rows` (a new table; a new entry needs nothing) | sig OID |
| Public key OID `[H]` | `oids.py`: `PUBLIC_KEY_OID_2_NAME` (PQ, stateful and hybrid come from their tables) | trad |
| Hash | `_hash_table.py`: `HASHES` (OID, object, strength, NULL); its docstring names the lists of what RSASSA-PSS, OAEP and KDF3 accept | hash |
| PQ name to OID | `oids.py`: `PQ_SIG_NAME_2_OID`, `PQ_KEM_NAME_2_OID` | PQ |
| Stateful OID | `oids.py`: `PQ_STATEFUL_HASH_SIG_NAME_2_OID` | stfl |
| Unions, export | `types.py`: imports, `TradSignKey`, `__all__` | own class |
| Trad registry | `factories/trad_factory.py`: `_TRAD_ALGORITHMS`, `generate_trad_key` | trad |
| Names of a family | `supported_algorithms` of the public key class (see below) | PQ, stfl, hybrid |
| PQ maps `[H]` | `factories/pq_factory.py`: `_prefixes_2_*`; load, save chains | PQ |
| Stateful `[H]` | `factories/pq_stfl_factory.py`: both prefix maps (3d item 3) | stfl |
| Predicates `[H]` | `utils.py`: `is_pq_*_algorithm`, `is_stateful_hash_algorithm` | PQ, stfl |
| liboqs gate `[H]` | `utils.py`: `_OQS_REQUIRED_PREFIXES`, `algorithm_needs_oqs` | liboqs |
| Private, save `[H]` | `keyutils.py`: `_is_private_key`, `save_key` guard and branch | own class |
| Sign, verify `[H]` | `compute.py`: `sign_data`, `verify_signature`, `sign_with_alg_id`, `verify_signature_with_alg_id` | own class |
| Key fits OID `[H]` | `compute.py`: `_TRAD_SIG_KEY_TYPES` | trad |
| Strength `[H]` | `security.py`: public-key branch, stateful class tuple | trad, stfl |
| CMS digests `[H]` | `cms_algs.py`: `_SECURITY_BITS`, the family tuples of both tables | PQ sig, EdDSA |

"For": the family that needs the row. PQ, KEM and stateful classes pass the `types.py` unions
and the `save_key` guard through their abstract bases, so do not add them to `types.py`.

`supported_algorithms()` is an abstract classmethod of every PQ, stateful and hybrid key class
(`AlgorithmFamily` in `keys/abstract_wrapper_keys.py`): a class without it cannot be instantiated.

- The public class returns the names from the one table that defines them: `<FAM>_NAME_2_OID` of
  `oids.py`, or the parameter table of a stateful family. The private class returns
  `<Fam>PublicKey.supported_algorithms()`. Do not write the names again as a list or in a branch.
- `_check_name` of a new class tests `name in self.supported_algorithms()`.
- List the names that `key.name` can have. Pre-hash signature names are left out: they
  share the key of the pure algorithm. Composite signatures list the OID
  names, so their RSA-PSS names (`...-pss`) are listed although `key.name` has no `-pss`.
- The list does not depend on liboqs. `get_supported_pq_algorithms` and
  `get_supported_pq_stfl_algorithms` leave out what the installation cannot use.
- `generate_pq_key` picks the class whose list has the name. The two listings above,
  `get_supported_keys` and `get_all_kem_algs` follow from the prefix maps and the lists.
- Traditional keys (3a) do not have the method: `TradKeyFactory.supported_algorithms` names them.

```python
class QuxPublicKey(PQKEMPublicKey):
    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the Qux algorithm names."""
        return list(QUX_NAME_2_OID)


class QuxPrivateKey(PQKEMPrivateKey):
    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the Qux algorithm names."""
        return QuxPublicKey.supported_algorithms()
```

## 3. One checklist per family

### 3a. Traditional key with its own class (DSA is the model)

Give a new traditional algorithm its own classes and a `_TRAD_ALGORITHMS` entry, also when
`cryptography` implements it: no new `if oid ==` branch that loads or generates a key. About 11
files change: split into stacked PRs (classes, tables, factory first).

1. Write the private and public class in `keys/trad_keys.py` with the call shapes of the
   `cryptography` classes: `sign(data, hash_alg)`, `verify(signature, data, hash_alg)` (raises
   `InvalidSignature`), `public_bytes`, `private_bytes`, `public_key()`, `key_size`, `load`,
   `generate`, `__eq__`, `__hash__`. Parse errors become `InvalidKeyData`. The module MUST NOT
   import `keyutils_py.types`.
2. `oids.py`: add `<ALG>_OID_2_NAME` (value `<key name>-<hash>`), merge it into
   `TRAD_SIG_OID_2_NAME`, and add the table with `MUST_BE_ABSENT` or `MUST_BE_NULL` to
   `_build_sig_alg_rows`: it makes the rows of `SIG_ALG_OID_2_INFO`, and
   `SIG_ALG_OID_2_PARAMETERS_SPEC` is a view of them. `prepare_sig_alg_id` reads the row, too: it
   writes NULL for `MUST_BE_NULL`. Proof: `validate_sig_alg_id` accepts the right parameters and
   raises `BadSigAlgIDParams` for the wrong ones.
3. Give the classes a `name` property, or add them to `KEY_CLASS_MAPPING` (keyed by the class
   `__name__`): it MUST equal the prefix of the OID-table values. Proof: `get_key_name`.
4. `types.py`: import both classes and add them to `__all__`, `TradSignKey` and
   `TradVerifyKey` (these feed `TradPrivateKey` and `SignKey`: a class only in
   `TradPrivateKey` gives `BadAlg` "not a signature private key"). Elsewhere import them from
   `keyutils_py.types`. A key that does not sign goes into `TradPrivateKey`
   and `TradPublicKey` instead, as DH does. Proof: `assertIsInstance(key, keyutils_py.types.<Class>)`.
5. Add `_TradAlgorithm(name, public_class, private_class, signature_oids)` to
   `TradKeyFactory._TRAD_ALGORITHMS`, keyed by the public key OID. Add that OID with the key name
   to `oids.PUBLIC_KEY_OID_2_NAME` too: nothing compares the two, and without it
   `is_public_key_oid` is `False` and `list_algorithms("public_key")` lacks the key. SPKI and
   PKCS#8 loading and the certificate path of `compute.py` follow from the entry; generation by
   `AlgorithmIdentifier` needs item 6 too. Proof (after item 6): `load_*_key_from_file` return the classes for a file
   with the key OID (a signature OID as key algorithm raises `NotImplementedError`, by design);
   `generate_key_based_on_alg_id(prepare_alg_id(oid))` returns the private class for the key
   OID and for each signature OID. An entry with `from_alg_id=False` (DH) is not generated that
   way: `generate_key_based_on_alg_id` raises `BadAlg` for its OIDs.
6. Add the name to `supported_algorithms` and a branch to `generate_trad_key` (else
   `ValueError` "Unsupported traditional algorithm"). Proof: two generated keys differ; domain
   parameters in the `AlgorithmIdentifier` and an unknown OID raise `BadAlg`.
7. `keyutils.py`: add the private class to `_is_private_key`, to the `save_key` guard and to
   its PKCS#8 branch. Proof: `save_key` then `load_private_key_from_file` gives an equal key,
   with and without a password; `prepare_spki(private)` reloads to `key.public_key()`.
8. `compute.py`: add a branch to `sign_data` and `verify_signature` (default hash; a new option is
   a keyword-only parameter, there is no `**kwargs`); without it both raise `NotImplementedError`
   (loading needs no `compute.py` change, signing does). Add both
   classes to `_TRAD_SIG_KEY_TYPES` under the key name: `_check_key_matches` then accepts only the
   family OIDs (`BadSigAlgID` otherwise) and refuses them for foreign keys, for
   `check_consistency_sig_alg_id_and_key`, `sign_with_alg_id` and `verify_signature_with_alg_id`. Add a
   branch to `sign_with_alg_id`, and to `verify_signature_with_alg_id` or refuse there with `BadAlg`. Proof:
   round trips, and one `assertRaises` per refusal.
9. `security.py`: add a public-key branch (the `_TRAD_PRIVATE_KEY_TYPES` entry is optional:
   `public_key()` covers it). Proof: `estimate_key_security_strength` is equal for both halves.
10. `_KGA_KEY_NAMES_2_OID[<name>]` when `prepare_spki(for_kga=True, key_name=...)` must work
    (an unknown name fails at DER encoding). Key agreement also needs `compute_ecdh`, the wrap
    in `compute_encaps`, `CURVE_2_COFACTORS`. Proof: the SPKI encodes; both sides share a secret.
11. Fixtures from another implementation in `keyutils_py/data/keys/trad_keys/`:
    `private-key-<alg>-<size>.pem`, `public-key-<alg>-<size>.pem`. MUST NOT delete, rename or
    regenerate a key file. Only `keys/**/*.pem` ships in the wheel.
12. Update `NOT_IMPLEMENTED_HINT`, the algorithm lists in the texts of `TradKeyFactory` (message of
    `_require_trad_oid`, docstrings), `CHANGELOG.md`, `README.md`.

No change: `manipulate_sig_based_on_key`, `prepare_spki`, `_AllSigPriv`/`_AllSigPub`. RSA, EC,
EdDSA, X25519 and X448 file loading stays unsupported (`_require_trad_oid` raises
`NotImplementedError`).

### 3b. Post-quantum signature key (ML-DSA, SLH-DSA, Falcon style)

1. `oids.py`: add `<FAM>_NAME_2_OID`, its `_OID_2_NAME`, and merge it into `PQ_SIG_NAME_2_OID`.
   A pre-hash variant (spelled `<name>-<hash>`) also goes into `PQ_SIG_PRE_HASH_OID_2_NAME`, and
   the family into `get_hash_from_oid`. The parameter loop and the loaders derive from these.
   Proof: `generate_key_based_on_alg_id(prepare_alg_id(oid))` returns the class; `prepare_spki`
   carries the OID with absent parameters; `validate_sig_alg_id` with NULL raises
   `BadSigAlgIDParams`.
2. Subclass `PQSignaturePublicKey` and `PQSignaturePrivateKey` in `keys/sig_keys.py`; copy the
   member set of `MLDSAPublicKey`/`MLDSAPrivateKey`, with `supported_algorithms` (section 2).
   Define `_get_header_name` on BOTH classes (without it the public PEM label is `PQ`, the private
   one `BASE`), `nist_level` when liboqs is not the backend (the default reads liboqs data), and `from_private_bytes` raising
   `InvalidKeyData` (the base raises `ValueError`). Proof: the first line of
   `private_bytes(Encoding.PEM, ...)` and of `public_key().public_bytes(Encoding.PEM, ...)`
   (`save_key` ignores the label); `estimate_key_security_strength` returns an `int`; a cut key
   raises `InvalidKeyData`.
3. Add the prefix to both prefix maps (`generate_pq_key` and the listings follow), a branch in
   `_load_private_sig_key`, `load_public_key_from_spki` and `save_keys_with_support_seed`, and the
   class in the `_may_get_pub_key` tuple when the backend derives the public key. A seed/expandedKey/both
   CHOICE private key (the ML-DSA and ML-KEM format) also needs its CHOICE classes,
   from pyasn1-alt-modules if it has them, in `_pq_name_2_ser_structures`, the prefix test in
   `from_one_asym_key` (else the bytes reach the raw loader) and a branch in
   `load_ml_private_key_from_one_asym_key` (its `else` returns `MLKEMPrivateKey`). Proof:
   `save_key` for each `save_type` (`seed`, `raw`, `seed_and_raw`), then
   `load_private_key_from_file`: `assertIsInstance` and equal `public_key()`.
4. Add the prefix to `utils.is_pq_sig_algorithm` (else `generate_key` raises
   `NotImplementedError`). List the prefix in `_OQS_REQUIRED_PREFIXES` only when liboqs
   is the sole backend (a name without `-<params>` needs a test of its own in
   `algorithm_needs_oqs`). Proof: `generate_key(name)` returns the class; without liboqs a
   liboqs-only name raises `MissingOQSDependencyError`, and `AlgorithmUnavailableError` with a
   liboqs that was built without it. `utils.liboqs_has` compares the name with those of liboqs.
5. Do not add the classes to `types.py`: it has their abstract bases, and `sig_keys.py` imports it
   (`AGENTS.md`, Rule 2). Import them from `keys/sig_keys.py`. A composite component also needs
   a row in `_COMPOSITE_SIG_TABLE` AND in `ALL_COMPOSITE_SIG_COMBINATIONS`.
6. Fixtures: `keyutils_py/data/keys/pq_keys/private-key-<name>-<seed|raw>.pem`, from another
   implementation where one exists.

No change: `sign_data`, `verify_signature`, `get_key_name`, `validate_sig_alg_id`, `prepare_sig_alg_id`,
`estimate_key_security_strength` (when `nist_level` exists). `sign_with_alg_id` and
`verify_signature_with_alg_id` compare the OID with `key.get_oid()` (`_check_key_matches`). Proof: a foreign OID raises
`BadSigAlgID` in both (model: `tests/test_key_oid_binding.py`).

### 3c. KEM key (post-quantum, traditional key agreement as KEM, hybrid)

1. `oids.py`: add `<FAM>_NAME_2_OID`, its `_OID_2_NAME`, and merge it into `PQ_KEM_NAME_2_OID`.
2. Subclass `PQKEMPublicKey` and `PQKEMPrivateKey` in `keys/kem_keys.py`; copy the member set of
   the ML-KEM classes, with `supported_algorithms` (section 2). `encaps` MUST return
   `(shared_secret, ciphertext)`. Wrong key size MUST raise `InvalidKeyData`: override
   `from_private_bytes`, whose base raises `ValueError`. Define `_get_header_name` and, without
   liboqs, `nist_level`.
3. In `pq_factory.py` add the prefix to both prefix maps (generation, `get_all_kem_algs` and the
   listings follow), the prefix list of `_load_private_kem_key`, and the save and SPKI branches of
   3b item 3 (a CHOICE KEM needs its whole list). Add `is_pq_kem_algorithm` and the liboqs gate
   (3b item 4). Do not add the classes to `types.py` (3b item 5).
4. Hybrid: append new Chempat names at the END of `_CHEMPAT_NAMES` and composite KEM names at
   the END of `_COMPOSITE_KEM_MLKEM_NAMES`, or give the family a list of its own as
   `_COMPOSITE_KEM_FRODOKEM_NAMES` (OIDs are positional; a test pins an existing OID).
   `supported_algorithms` and the Chempat combinations of `hybrid_factory.py` follow. Also edit
   `_COMPOSITE_KEM_COMBINATIONS` (its order sets the default of an incomplete request),
   `COMPOSITE_KEM_LABELS`, `CURVE_NAME_2_CONTEXT_NAME`. A composite KEM with a new KEM family also
   needs its class and private key size in `_load_composite_kem_from_private_bytes`, and, if it
   carries the expanded key, the FrodoKEM checks of `_save_keys_with_support_seed`,
   `_export_private_key` and `_one_asymmetric_key_save_type`. A Chempat with a new KEM family also needs
   `keys/chempat_key.py` (the `isinstance` chains of `from_public_bytes`, `get_context` and
   `parse_keys`, a class pair whose public class sets `_pq_key_class`).
5. Key agreement as KEM: `compute_encaps` wraps a bare EC, X25519 or X448 public key into
   `DHKEMPublicKey`; `compute_decaps` does NOT wrap the private key. A new curve needs
   `KEY_TYPE_TO_ID`, `CURVE_NAMES_TO_INSTANCES` (generation by `AlgorithmIdentifier` follows) and
   `CURVE_2_COFACTORS`.
6. Proof: `ss, ct = compute_encaps(priv.public_key())`; `len(ct) == ct_length`;
   `compute_decaps(priv, ct) == ss`, also after `save_key` and reload; strength > 0. The same round trip
   with `encaps_with_alg_id` and `decaps_with_alg_id`; the OID of another KEM raises `InvalidKeyCombination`.

### 3d. Stateful hash-based signature key (XMSS, XMSSMT, HSS)

1. Add ONE family OID to `PQ_STATEFUL_HASH_SIG_NAME_2_OID`. A new parameter set of an existing
   family changes the parameter tables in `keys/stateful_sig_keys.py` and, for HSS, the name
   lists and regexes in `keys/hss_validation.py`.
2. Subclass `PQHashStatefulSigPublicKey` and `PQHashStatefulSigPrivateKey`. Implement
   `supported_algorithms` from the parameter table of the family (section 2). Implement
   `from_private_bytes(data)` yourself: the base classmethod is not abstract and returns `None`,
   and the factory passes no name. Implement `from_public_bytes(data)`, `sign`, `verify`,
   `get_leaf_index`, `max_sig_size`, `sigs_remaining`, `used_keys`, `hash_alg`,
   `_export_private_key`, `_export_public_key` and `key_bit_security` (`security.py` reads it).
   An unknown parameter code MUST raise `InvalidKeyData`. Accept the bare family name with a
   default parameter set: generation by `AlgorithmIdentifier` passes it. Name parameter sets
   `<family>_<params>`: `get_oid` splits on `-` only for `xmss-` and `xmssmt-` names, so
   `qux-<params>` gives `KeyError`.
3. In `pq_stfl_factory.py` add the family to both prefix maps; `get_supported_keys` and the listings
   follow (a missing entry gives `ValueError` "No matching prefix found"). In `utils.py` extend
   `is_stateful_hash_algorithm` and, for a liboqs-backed family, `algorithm_needs_oqs` (not
   `is_xmss_or_xmssmt`: it means XMSS). Extend the class tuple of
   `_get_pq_stfl_nist_security_strength` in `security.py`.
4. Negative-test helpers: add an `isinstance` branch to `_manipulate_pq_stateful_signature_bytes`,
   `_mutate_stateful_payload`, `_default_lms_max_sig_size`, `_get_index`,
   `modify_pq_stateful_sig_private_key`. Proof:
   `verify_signature` of a `manipulate_sig_based_on_key` result raises `InvalidSignature`;
   `modify_pq_stateful_sig_private_key(key, last_index=True, index=n)` changes `sigs_remaining`.
5. State: `sign_data` advances the key in memory; `save_key` writes the live state and ignores
   `save_type`. Proof: sign, `save_key`, `load_private_key_from_file`: `sigs_remaining` is kept
   and the next signature has `public_key().get_leaf_index(sig) == 1`. An exhausted key MUST
   refuse to sign: `assertRaises` around `sign_data` at `sigs_remaining == 0`.
6. Fixtures: `keyutils_py/data/keys/<dir>/private-key-<alg>.pem` (`/` is written `_layers_`);
   add a directory constant to `keyutils_py/data/__init__.py` and re-export it from
   `tests/conftest.py`. Proof: `load_pq_stfl_keys_from_dir` returns `isinstance` values.
7. A liboqs-backed family MUST raise `MissingOQSDependencyError` without liboqs.

No change: `sign_data`, `verify_signature`, `get_key_name`. Different: one OID per family,
mutable state, no hash. The alg-id functions check the OID as for a PQ key (3b).

### 3e. New backend or library for an existing algorithm

Pick a pattern: (1) replace the key class (DSA: a wrapper over `pycryptodome`); (2) add a backend
inside one key class (ML-DSA, ML-KEM, FrodoKEM); (3) bridge per call (RSASSA-PSS: replace every
call of the old primitive, in `compute.py` and `keys/composite_sig.py`). Name and OID tables
do not change.

1. Selection and fallback (pattern 2): `_initialize_key` of the class picks the backend in one
   fixed order (cryptography native, liboqs, bundled code under `fips/`). Every operation needs a
   branch per backend: sign, verify, encaps, decaps, sizes, `nist_level`, `from_*_bytes`. A
   liboqs-only algorithm stays in `_OQS_REQUIRED_PREFIXES` until a fallback exists (the listings
   read that gate); then remove it there and register native names in `keys/_crypto_backend.py`.
2. Keep the old contract: `InvalidSignature` on failed verify, `InvalidKeyData` on bad input,
   the keyword names `encoding=` and `format=`, `(ss, ct)` order. Cap input sizes first.
3. `pyproject.toml`: add the dependency with a bounded range and a comment naming its user
   (a library with system dependencies goes behind an extra); regenerate `uv.lock`. A change to
   `pyproject.toml` or `data/dockerfiles/Dockerfile.*` rebuilds the CI image: own PR.
4. `ruff.toml`: to retire a library for an algorithm, ban its import under
   `[lint.flake8-tidy-imports.banned-api]` (TID251) with a message that names the wrapper; ban
   the member (`...padding.PSS`), not a module that other algorithms use. A generic
   `load_der_*` call bypasses the ban: route by OID first (`TradKeyFactory.is_trad_oid`).
5. Tests (section 5): fixtures written by the other library load and verify through
   `load_*_from_file` and `verify_signature`; signatures from `sign_data` verify with the other
   library called directly; both directions. Models: `TestFixtureLoad` and
   `TestSignVerify.test_verify_accepts_other_hashes` in `tests/test_trad_keys.py`. Copy only the
   assertion of `TestCrossBackendInterop` (`tests/test_cryptography_backend.py`): it is one
   direction and sets private attributes. RSA keys are not loaded from files: use
   `generate_key_based_on_alg_id`. `sign_data` and `verify_signature` take them, see
   `tests/test_sign_verify_by_name.py`.
6. Add `docs/adr/NNNN-<alg>-backed-by-<library>.md`, numbered after the highest ADR on the
   target branch and on open changes: the decision, `## Policy` (what generate, sign and verify
   accept), `## Differences to <old library>`. `CHANGELOG.md`: `Changed`, `Not supported`.

## 4. The exposed functions matrix

P = in `keyutils_py/__init__.py` `__all__`. K = public in `keyutils_py.keyutils` only (import it
from there): `prepare_alg_id`, `get_supported_pq_stfl_algorithms`, `modify_pq_stateful_sig_private_key`
are K, not P. Scope: signature functions take traditional, PQ and stateful keys; `compute_encaps`,
`compute_decaps` and the `kem_alg_id` functions KEMs; `compute_ecdh` key agreement. `prepare_sig_alg_id` takes a key of every
signature family and raises `BadAlg` for any other key. For PQ, stateful and composite keys the OID
comes from `key.get_oid()`; for an ML-DSA or SLH-DSA key a `hash_alg` with a row in
`PQ_SIG_PRE_HASH_OID_2_NAME` selects the pre-hash OID. A new family changes three tests that pin the
family listings: `test_pq_keys`, `test_smoke` and `test_algorithm_lists`.

| Function (scope) | What a new key must do; proving assertion | Model test |
|---|---|---|
| `generate_key` (P) | PQ/stateful name: `isinstance`, `.name`; RSA, EC, EdDSA, X25519, X448: `isinstance` | `test_pq_keys`, `test_generate_trad_keys` |
| `generate_key_based_on_alg_id` (P) | `isinstance` per OID; bad OID `BadAlg` | `test_trad_keys` |
| `save_key` (P) | round trip, with and without password | `test_trad_keys` |
| `load_*_key_from_file` (P) | `isinstance`; cut file `InvalidKeyData` | `test_trad_keys` |
| `load_public_key_from_spki`, `load_private_key_from_one_asym_key` (P) | `isinstance` (private: DER of a `save_key` file); cut DER `InvalidKeyData`; traditional: `_TRAD_ALGORITHMS` only | `test_keyutils_loaders` |
| `prepare_spki` (P) | OID, parameters per spec, reload equal | `test_rsa_pss` |
| `get_key_name` (P) | equal name for both halves | `test_dispatch` |
| `estimate_key_security_strength` (P) | value for both halves | `test_security_utils` |
| `sign_data`, `verify_signature` (P) | round trip; tampered: error | `test_ml_dsa_sign_verify` |
| `sign_with_alg_id`, `verify_signature_with_alg_id` (P) | round trip (DSA: no verify); foreign OID raises | `test_trad_keys`, `test_key_oid_binding` |
| `check_consistency_sig_alg_id_and_key` (P) | own OIDs pass for both halves; foreign OID `BadSigAlgID` | `test_sig_alg_id_key_consistency` |
| `validate_sig_alg_id` (P) | right parameters pass; wrong `BadSigAlgIDParams` | `test_dispatch` |
| `prepare_sig_alg_id` (P) | OID per hash, default without a hash; passes `validate_sig_alg_id` | `test_prepare_sig_alg_id` |
| `compute_encaps`, `compute_decaps` (P) | `(ss, ct)`; equal secrets | `test_ml_kem_encaps` |
| `kem_alg_id`, `encaps_with_alg_id`, `decaps_with_alg_id` (P) | equal secrets; foreign OID `InvalidKeyCombination` | `test_kem_alg_id` |
| `compute_ecdh` (P) | agreement keys: equal secrets | `test_dispatch` |
| `manipulate_sig_based_on_key` (P) | verify raises `InvalidSignature` | skeleton, section 5 |
| `get_supported_pq_algorithms` (P), `get_supported_pq_stfl_algorithms` (K) | new names under their family | `test_pq_keys`, `test_smoke` |
| `load_pq_stfl_keys_from_dir` (K) | values are `isinstance` | `test_smoke` |
| `modify_pq_stateful_sig_private_key` (K) | `sigs_remaining` set | `test_exhaust_stfl_keys` |
| `MissingOQSDependencyError` (P) | raised for liboqs-only names | `test_pq_keys` |
| `AlgorithmUnavailableError` (P) | raised if the loaded liboqs lacks the algorithm | `test_algorithm_unavailable` |

Find names with `grep -n "^class\|def test" tests/<file>.py` (`test_exhaust_stfl_keys` is in
`tests/tests_pqc_stateful_sigs/`). Many model tests call a factory, an underscore helper or
`keyutils_py.keys` and read `keyutils_py.data`: copy their assertions, not their imports.

## 5. The unit-test recipe

- A test calls ONLY exposed functions: P or K of section 4 (`keyutils_py.keyutils` is a public
  submodule; `factories`, `keys`, `fips`, `data` are internals). It MUST NOT call a factory class
  or an underscore helper. Methods of a returned object (`key.public_key()`) are fine.
- Prove private routing by the TYPE of the returned object: `assertIsInstance(x, Cls)` with
  `Cls` imported as `AGENTS.md`, Rule 2 says, plus a round trip. Every test has a GIVEN/WHEN/THEN
  docstring. Use `unittest`.
- Negative cases use the same functions: wrong OID, wrong parameters, truncated key, foreign key
  with the algorithm OID. Write crafted PEM files to a temporary directory (a truncated key:
  drop base64 lines) and load them with `load_*_from_file`: `InvalidKeyData`. The private-key
  loader of PQ and KEM keys does not check parameters: test wrong parameters on the SPKI.
- Fixtures come from `keyutils_py/data` through `tests/conftest.py` (`DATA_KEYS_DIR`, ...).
  Cover both backends where two exist, verifying with the other library called directly. A fix
  comes with a test that fails without it.

Skeleton for a traditional algorithm (DSA shown; change the lines marked `NEW`):

```python
import os
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5480, rfc9481

from keyutils_py import (
    estimate_key_security_strength,
    generate_key_based_on_alg_id,
    get_key_name,
    load_private_key_from_file,
    load_public_key_from_file,
    manipulate_sig_based_on_key,
    prepare_sig_alg_id,
    prepare_spki,
    save_key,
    sign_data,
    sign_with_alg_id,
    validate_sig_alg_id,
    verify_signature,
)
from keyutils_py.exceptions import BadAlg, BadSigAlgID, BadSigAlgIDParams
from keyutils_py.keyutils import prepare_alg_id
from keyutils_py.types import DSAPrivateKey, DSAPublicKey  # NEW
from tests.conftest import DATA_KEYS_DIR

KEY_OID, SIG_OID = rfc5480.id_dsa, rfc5480.id_dsa_with_sha256  # NEW
FIXTURE = os.path.join(DATA_KEYS_DIR, "trad_keys", "private-key-dsa-2048.pem")  # NEW
PUBLIC = os.path.join(DATA_KEYS_DIR, "trad_keys", "public-key-dsa-2048.pem")  # NEW
DATA = b"keyutils-py test message"


class TestNewTraditionalKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = load_private_key_from_file(FIXTURE, password=None)

    def test_generate_by_alg_id(self):
        """GIVEN the key OID and a signature OID.

        WHEN a key is generated from each.
        THEN the key OID gives the new class and the signature OID raises BadAlg.
        """
        for oid in (KEY_OID, SIG_OID):
            key = generate_key_based_on_alg_id(prepare_alg_id(oid))
            self.assertIsInstance(key, DSAPrivateKey)
            self.assertIsInstance(key.public_key(), DSAPublicKey)
        with self.assertRaises(BadAlg):
            generate_key_based_on_alg_id(prepare_alg_id(univ.ObjectIdentifier("1.2.3.4")))
        with self.assertRaises(BadAlg):  # domain parameters in the AlgorithmIdentifier
            generate_key_based_on_alg_id(prepare_alg_id(KEY_OID, value=univ.Null("")))

    def test_load_save_name_strength(self):
        """GIVEN a private key loaded from a fixture.

        WHEN it is saved, reloaded, named and rated.
        THEN both loads give equal keys, names and strengths.
        """
        self.assertIsInstance(load_public_key_from_file(PUBLIC), DSAPublicKey)
        self.assertEqual(load_public_key_from_file(PUBLIC), self.key.public_key())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            for password in ("secret", None):
                save_key(self.key, path, password=password)
                loaded = load_private_key_from_file(path, password=password)
                self.assertIsInstance(loaded, DSAPrivateKey)
                self.assertEqual(loaded, self.key)
        for key in (self.key, self.key.public_key()):
            self.assertEqual(get_key_name(key), "dsa")
            self.assertEqual(estimate_key_security_strength(key), 112)
        self.assertEqual(prepare_spki(self.key)["algorithm"]["algorithm"], KEY_OID)

    def test_sign_verify_and_alg_id_binding(self):
        """GIVEN a private key and a signature.

        WHEN the signature is altered or a foreign OID, key or NULL parameter is used.
        THEN each call raises its specific error.
        """
        pub, signature = self.key.public_key(), sign_data(DATA, self.key)
        verify_signature(pub, signature, DATA)
        with self.assertRaises(InvalidSignature):
            verify_signature(pub, manipulate_sig_based_on_key(signature, self.key), DATA)
        alg_id = prepare_sig_alg_id(self.key, "sha256")
        verify_signature(pub, sign_with_alg_id(self.key, alg_id, DATA), DATA)
        with self.assertRaises(BadSigAlgID):
            sign_with_alg_id(self.key, prepare_alg_id(rfc9481.ecdsa_with_SHA256), DATA)
        foreign = generate_key_based_on_alg_id(prepare_alg_id(rfc9481.ecdsa_with_SHA256))
        with self.assertRaises(BadSigAlgID):
            sign_with_alg_id(foreign, alg_id, DATA)
        with self.assertRaises(BadSigAlgIDParams):
            validate_sig_alg_id(prepare_alg_id(SIG_OID, value=univ.Null("")))
```

For PQ, KEM and stateful keys build the test from the Proof lines of section 3: `generate_key(name)`
for every name of the family table (a pre-hash name gives the pure key, so compare the SPKI OID
with `PQ_NAME_2_OID[key.name]`), `save_key` and reload for each `save_type`, then sign and verify,
or `compute_encaps` and `compute_decaps`, or the leaf index of a stateful key. Import
`generate_key`, `compute_encaps`, `compute_decaps` from `keyutils_py` and the classes from
their `keys/` module (`AGENTS.md`, Rule 2).

## 6. Docs and housekeeping

- `CHANGELOG.md`: add under `# Unreleased`; sections `Added`, `Changed`, `Removed`, `Fixed`,
  `Not supported`. `README.md`: add the algorithm to the "Supported algorithms" table (family,
  algorithms, "Backed by"); edit the API table only when `__all__` changes. Keep
  `NOT_IMPLEMENTED_HINT` true. ADR only for a backend change or a policy decision (3e item 6).
- REUSE: a new file needs a copyright header or a covering `REUSE.toml` annotation
  (`keyutils_py/data/**`, `docs/adr/**` are covered). codespell: add flagged algorithm names
  to `ignore-words-list` in `[tool.codespell]`.
- Gates, as `.github/workflows/check_quality.yml` runs them: `ruff check`, `ruff format --check`
  (line length 120), `reuse lint`, `codespell . --check-filenames`, `pylint --fail-under=9.4
  keyutils_py`, `python -m unittest discover -s tests`, `pyright` (skips the key modules listed in
  `pyrightconfig.json`, but checks a new one).
  PR size: one concern, about 400 lines and 10 files.

## 7. The traps

- A new traditional class that is not in `_TRAD_SIG_KEY_TYPES` fits no OID, and one without its own
  branch in the alg-id functions is signed with as if it were a PQ key (3a item 8). Detect:
  `sign_with_alg_id(new_key, prepare_alg_id(<own OID>), data)` MUST return a signature that
  verifies, and the OID of another family MUST raise `BadSigAlgID`.
- `get_pq_alg_name` (called by the hybrid paths only) matches by substring over
  `PQ_NAME_2_OID`: a new name containing an old one (`ml-dsa-44-sha512`) can resolve to the old
  one. Detect: `save_key` a Chempat or composite key with the new name, load it, assert the
  `.name` of its PQ component.
- `nist_level` of the PQ base classes reads liboqs data, and the suite always has liboqs.
  Detect: patch `oqs` to `None` in `keyutils_py.keys.abstract_pq` and in your key module, THEN
  generate or load the key and call `estimate_key_security_strength`; a key object made before
  the patch keeps its liboqs handle. Define `nist_level` yourself, as the ML-DSA and SLH-DSA classes
  do (3b).
- A liboqs-only name missing from the gate fails late. Detect: in `setUp` set
  `keyutils_py.utils.OQS_AVAILABLE = False`, restore it in `tearDown`, call `generate_key`.

## 8. Finish line

Definition of done:

1. List every file that mentions a sibling algorithm but not the new one, and justify each:

   ```
   SIB='<sibling name>|<SiblingClass>'; NEW='<new name>|<NewClass>|<dotted OID>'
   P="keyutils_py tests docs README.md CHANGELOG.md pyproject.toml ruff.toml REUSE.toml"
   diff <(grep -rlE "$SIB" $P | sort) <(grep -rlE "$NEW" $P | sort)
   ```

2. Every `[H]` row of section 2 for your family has the new class or name, and every function
   of section 4 whose scope covers your family has a test for the new key.
3. No test calls a factory, an underscore helper or a `keyutils_py.keys` class. The only
   matches allowed are the `oqs` patch of section 7 and the import of a PQ, stateful, hybrid or
   traditional KEM class, for `isinstance` or to wrap a bare private key in `DHKEMPrivateKey` for
   `compute_decaps`:
   `grep -nE "Factory|factories|keyutils_py\.keys|import .*\b_[a-z]|^ +_[a-z_]+,$" <test file>`.
4. Round trip and negative cases (section 5) pass; `python -m unittest discover -s tests`
   passes (needs the `pq` extra: `tests/conftest.py` raises `ImportError` without liboqs).
5. The gates of section 6 pass; docs and `NOT_IMPLEMENTED_HINT` are updated; a backend change
   has an ADR. The PR is one concern, at most about 400 lines and 10 files. No key file was
   deleted, renamed or regenerated.

# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""keyutils-py: PQ + hybrid key library.

Public top-level surface (most callers stop here)::

    from keyutils_py import (
        generate_key,  # keyutils
        generate_key_based_on_alg_id,  # keyutils
        sign_data,
        verify_signature,  # compute
        sign_with_alg_id,  # compute
        verify_signature_with_alg_id,  # compute
        validate_sig_alg_id,  # keyutils
        prepare_sig_alg_id,  # keyutils
        prepare_rsa_pss_alg_id,  # keyutils
        subject_public_key_info_from_pubkey,  # keyutils
        check_consistency_sig_alg_id_and_key,  # compute
        check_consistency_sig_alg_id_and_spki,  # keyutils
        save_key,  # keyutils
        load_private_key_from_file,  # keyutils
        load_private_key_from_one_asym_key,  # keyutils
        load_public_key_from_file,  # keyutils
        load_public_key_from_spki,  # keyutils
        compute_encaps,
        compute_decaps,  # compute
        kem_alg_id,  # compute
        encaps_with_alg_id,  # compute
        decaps_with_alg_id,  # compute
        compute_ecdh,  # compute
        prepare_rsa_oaep_alg_id,  # keyutils
        get_rsa_oaep_padding,  # compute
        encrypt_data_with_public_key_alg_id,  # compute
        decrypt_data_with_public_key_alg_id,  # compute
        get_key_name,  # keyutils
        get_supported_pq_algorithms,  # keyutils
        get_pq_stateful_sig_index_from_sig,  # keyutils
        estimate_key_security_strength,  # security
        is_nist_approved_xmss,  # security
        is_nist_approved_xmssmt,  # security
        manipulate_sig_based_on_key,  # keyutils
        prepare_spki,  # keyutils
        is_public_key_oid,  # keyutils
        list_algorithms,  # algorithms
        oids_for_names,  # algorithms
        compute_hash,  # oids
        sha_alg_name_to_oid,  # oids
        get_hash_from_oid,  # oids
        encode_to_der,  # asn1utils
        try_decode_pyasn1,  # asn1utils
    )

Submodules (when you need more):

* ``keyutils_py.algorithms`` — the algorithms by kind, with their names and OIDs.
* ``keyutils_py.compute`` — sign / verify / RSA-PSS / encaps / decaps / ECDH.
* ``keyutils_py.keyutils`` — generate, save/load, SPKI, alg-id builders, manipulation.
* ``keyutils_py.security`` — security-strength estimation.
* ``keyutils_py.asn1utils`` — DER encode/decode and a ``BitString`` builder
* ``keyutils_py.oids`` — OID maps + curve registry + sig parameter catalog.
* ``keyutils_py.enums`` — :class:`KeySaveType`, :class:`SigAlgParametersSpec`.
* ``keyutils_py.data_objects`` — SHAKE wrappers with a fixed digest size.
* ``keyutils_py.types`` — key types and narrowing helpers.
* ``keyutils_py.utils`` — internal helpers (PEM, OQS gating, predicates).
* ``keyutils_py.exceptions`` — package-specific error hierarchy.
* ``keyutils_py.factories``, ``.keys``, ``.fips``, ``.data`` — internals.

Importing any of them loads all key code, because this file imports the key and
compute modules eagerly.

XMSS / XMSSMT / Falcon / McEliece / SNTRUP761 need liboqs; install the ``pq``
extra. Without it, those entry points raise :class:`MissingOQSDependencyError`.
If the loaded liboqs does not have the Falcon, McEliece or SNTRUP761 algorithm,
they raise :class:`AlgorithmUnavailableError`.
HSS / LMS work without liboqs via ``pyhsslms``, and ML-DSA / ML-KEM / SLH-DSA /
FrodoKEM with the bundled Python code. FrodoKEM is slow there: seconds per key.
"""

from keyutils_py.algorithms import AlgInfo, list_algorithms, oids_for_names
from keyutils_py.asn1utils import encode_to_der, try_decode_pyasn1
from keyutils_py.cms_algs import PURE_PQ_SIG_NAME_2_OID, cms_digest_algs
from keyutils_py.compute import (
    check_consistency_sig_alg_id_and_key,
    compute_decaps,
    compute_ecdh,
    compute_encaps,
    decaps_with_alg_id,
    decrypt_data_with_public_key_alg_id,
    encaps_with_alg_id,
    encrypt_data_with_public_key_alg_id,
    get_rsa_oaep_padding,
    kem_alg_id,
    sign_data,
    sign_with_alg_id,
    verify_composite_signature_with_keys,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.exceptions import AlgorithmUnavailableError, BadAlg, BadSigAlgIDParams, MissingOQSDependencyError
from keyutils_py.keys.key_pyasn1_utils import MAX_PBKDF2_ITERATIONS
from keyutils_py.keyutils import (
    check_consistency_sig_alg_id_and_spki,
    check_if_private_key_in_list,
    check_public_key_is_not_unique,
    generate_different_public_key,
    generate_key,
    generate_key_based_on_alg_id,
    get_key_name,
    get_pq_stateful_sig_index_from_sig,
    get_supported_pq_algorithms,
    is_public_key_oid,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_file,
    load_public_key_from_spki,
    manipulate_sig_based_on_key,
    prepare_hash_alg_id,
    prepare_one_asymmetric_key,
    prepare_rsa_oaep_alg_id,
    prepare_rsa_pss_alg_id,
    prepare_sig_alg_id,
    prepare_spki,
    private_key_to_private_numbers,
    save_key,
    subject_public_key_info_from_pubkey,
    validate_sig_alg_id,
)
from keyutils_py.oids import (
    ML_DSA_PRE_HASH_OID_2_NAME,
    SIG_ALG_OID_2_INFO,
    SigAlgInfo,
    compute_hash,
    get_hash_from_oid,
    get_sig_alg_info,
    sha_alg_name_to_oid,
)
from keyutils_py.security import estimate_key_security_strength, is_nist_approved_xmss, is_nist_approved_xmssmt
from keyutils_py.types import (
    ensure_is_kem_priv_key,
    ensure_is_kem_pub_key,
    ensure_is_pq_sign_key,
    ensure_is_pq_verify_key,
    ensure_is_sign_key,
    ensure_is_single_sign_key,
    ensure_is_single_verify_key,
    ensure_is_trad_sign_key,
    ensure_is_verify_key,
    is_kem_private_key,
    is_kem_public_key,
    is_private_key,
)

__all__ = [
    # Key lifecycle
    "generate_key",
    "generate_key_based_on_alg_id",
    "generate_different_public_key",
    "prepare_one_asymmetric_key",
    "save_key",
    "load_private_key_from_file",
    "load_private_key_from_one_asym_key",
    "load_public_key_from_file",
    "load_public_key_from_spki",
    "MAX_PBKDF2_ITERATIONS",
    # Signatures
    "sign_data",
    "verify_signature",
    "sign_with_alg_id",
    "verify_signature_with_alg_id",
    "verify_composite_signature_with_keys",
    "validate_sig_alg_id",
    "prepare_sig_alg_id",
    "prepare_rsa_pss_alg_id",
    "check_consistency_sig_alg_id_and_key",
    "check_consistency_sig_alg_id_and_spki",
    "get_sig_alg_info",
    "SigAlgInfo",
    "SIG_ALG_OID_2_INFO",
    "ensure_is_sign_key",
    "ensure_is_verify_key",
    "ensure_is_pq_sign_key",
    "ensure_is_pq_verify_key",
    "ensure_is_single_sign_key",
    "ensure_is_single_verify_key",
    "ensure_is_trad_sign_key",
    # Digest algorithm of a CMS SignerInfo
    "cms_digest_algs",
    "PURE_PQ_SIG_NAME_2_OID",
    "prepare_hash_alg_id",
    # KEMs and ECDH
    "compute_encaps",
    "compute_decaps",
    "kem_alg_id",
    "encaps_with_alg_id",
    "decaps_with_alg_id",
    "compute_ecdh",
    "is_kem_public_key",
    "ensure_is_kem_pub_key",
    "is_kem_private_key",
    "ensure_is_kem_priv_key",
    # RSA key transport
    "prepare_rsa_oaep_alg_id",
    "get_rsa_oaep_padding",
    "encrypt_data_with_public_key_alg_id",
    "decrypt_data_with_public_key_alg_id",
    # SPKI
    "subject_public_key_info_from_pubkey",
    "prepare_spki",
    # Hashes
    "compute_hash",
    "sha_alg_name_to_oid",
    "get_hash_from_oid",
    # DER
    "encode_to_der",
    "try_decode_pyasn1",
    # Inspection
    "AlgInfo",
    "list_algorithms",
    "oids_for_names",
    "is_public_key_oid",
    "ML_DSA_PRE_HASH_OID_2_NAME",
    "check_if_private_key_in_list",
    "check_public_key_is_not_unique",
    "private_key_to_private_numbers",
    "get_key_name",
    "get_supported_pq_algorithms",
    "get_pq_stateful_sig_index_from_sig",
    "estimate_key_security_strength",
    "is_private_key",
    "is_nist_approved_xmss",
    "is_nist_approved_xmssmt",
    # Negative tests
    "manipulate_sig_based_on_key",
    # Exceptions
    "BadAlg",
    "BadSigAlgIDParams",
    "AlgorithmUnavailableError",
    "MissingOQSDependencyError",
]

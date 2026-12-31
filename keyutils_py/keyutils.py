# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""High-level user-facing key utilities.

* Lifecycle: :func:`generate_key`, :func:`generate_key_based_on_alg_id`,
  :func:`save_key`, :func:`load_private_key_from_file`,
  :func:`load_public_key_from_file`, :func:`load_pq_stfl_keys_from_dir`.
* Inspection: :func:`get_supported_pq_algorithms`,
  :func:`get_supported_pq_stfl_algorithms`, :func:`get_key_name`.
* SPKI: :func:`prepare_spki`, :func:`prepare_subject_public_key_info`,
  :func:`subject_public_key_info_from_pubkey`.
* Algorithm-identifier builders + validators: :func:`validate_sig_alg_id`,
  :func:`check_consistency_sig_alg_id_and_spki`,
  :func:`prepare_alg_id`, :func:`prepare_sig_alg_id`, :func:`prepare_hash_alg_id`,
  :func:`prepare_mgf1_alg_id`, :func:`prepare_rsa_pss_alg_id`, :func:`prepare_rsa_oaep_alg_id`,
  :func:`decode_alg_id_parameters`.
* Negative-test entry point: :func:`manipulate_sig_based_on_key`
  (the only exposed mutation helper; the byte-level
  :func:`keyutils_py.utils.manipulate_first_byte` stays internal).
"""

from __future__ import annotations

import base64
import logging
import math
import os
import textwrap
from collections.abc import Iterable
from typing import Any, Dict, List, Optional, Tuple, TypeVar, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from pyasn1.error import PyAsn1Error
from pyasn1.type import base, univ
from pyasn1_alt_modules import rfc4055, rfc5280, rfc5480, rfc5958, rfc8017, rfc9480, rfc9481

from keyutils_py._hash_table import get_hash_info
from keyutils_py.asn1utils import prepare_bit_string
from keyutils_py.enums import KeySaveType, SigAlgParametersSpec
from keyutils_py.exceptions import (
    BadAlg,
    BadAsn1Data,
    BadSigAlgID,
    BadSigAlgIDParams,
    InvalidKeyCombination,
    InvalidKeyData,
    MissingOQSDependencyError,
)
from keyutils_py.factories.hybrid_factory import HybridKeyFactory
from keyutils_py.factories.pq_factory import PQKeyFactory
from keyutils_py.factories.pq_stfl_factory import PQStatefulSigFactory
from keyutils_py.factories.trad_factory import TradKeyFactory
from keyutils_py.keys.abstract_pq import (
    PQKEMPrivateKey,
    PQSignaturePrivateKey,
    PQSignaturePublicKey,
)
from keyutils_py.keys.abstract_wrapper_keys import (
    AbstractCompositePrivateKey,
    HybridPrivateKey,
)
from keyutils_py.keys.chempat_key import ChempatPrivateKey
from keyutils_py.keys.composite_sig import CompositeSigPrivateKey, CompositeSigPublicKey
from keyutils_py.keys.kem_keys import FrodoKEMPrivateKey, MLKEMPrivateKey
from keyutils_py.keys.key_pyasn1_utils import (
    LEGACY_ENCRYPTED_PEM_HEADER,
    load_encrypted_private_key,
    load_legacy_encrypted_private_key,
)
from keyutils_py.keys.sig_keys import MLDSAPrivateKey, SLHDSAPrivateKey
from keyutils_py.keys.stateful_sig_keys import (
    HSS_ALGORITHM_DETAILS,
    HSSPrivateKey,
    XMSSMTPrivateKey,
    XMSSPrivateKey,
    compute_hss_signature_index,
)
from keyutils_py.keys.trad_kem_keys import DHKEMPrivateKey, DHKEMPublicKey, RSADecapKey, RSAEncapKey
from keyutils_py.keys.xwing import XWingPrivateKey
from keyutils_py.oids import (
    _OAEP_HASH_NAMES,
    ALG_ID_PARAMETERS_OID_2_SPEC,
    COMPOSITE_SIG_OID_TO_NAME,
    ECDSA_OID_2_NAME,
    KEY_CLASS_MAPPING,
    PQ_NAME_2_OID,
    PQ_OID_2_NAME,
    PQ_SIG_PRE_HASH_NAME_2_OID,
    PQ_SIG_PRE_HASH_OID_2_NAME,
    PQ_STATEFUL_HASH_SIG_OID_2_NAME,
    PUBLIC_KEY_OID_2_NAME,
    RSA_OID_2_NAME,
    RSASSA_PSS_OID_2_NAME,
    SIG_ALG_OID_2_INFO,
    SIG_ALG_OID_2_PARAMETERS_SPEC,
    TRAD_SIG_NAME_2_OID,
    get_curve_name_by_oid,
    get_sig_alg_info,
    hash_name_to_instance,
    id_rsa_kem_spki,
    may_return_oid_to_name,
)
from keyutils_py.types import (
    DHPrivateKey,
    DHPublicKey,
    DSAPrivateKey,
    DSAPublicKey,
    EllipticCurvePublicKey,
    HSSPublicKey,
    HybridKEMPublicKey,
    HybridSigPublicKey,
    PQHashStatefulSigPrivateKey,
    PQHashStatefulSigPublicKey,
    PrivateKey,
    PublicKey,
    X448PrivateKey,
    X448PublicKey,
    X25519PrivateKey,
    X25519PublicKey,
)
from keyutils_py.utils import (
    NOT_IMPLEMENTED_HINT,
    OQS_AVAILABLE,
    algorithm_needs_oqs,
    decode_pem_string,
    encode_to_der,
    is_stateful_hash_algorithm,
    liboqs_has,
    manipulate_first_byte,
    read_pem_block,
    require_oqs_if_needed,
    try_decode_pyasn1,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# AlgorithmIdentifier validation + builders
# ---------------------------------------------------------------------------


def validate_sig_alg_id(alg_id: rfc9480.AlgorithmIdentifier) -> None:
    """Validate a signature ``AlgorithmIdentifier`` against the catalog.

    Catalog-driven (see :func:`keyutils_py.oids.get_sig_alg_info`, used with ``strict=True``):
    covers RSA / RSASSA-PSS / ECDSA / EdDSA / PQ / stateful-hash / composite-sig. This is the rule for
    a sender: absent parameters of a PKCS#1 v1.5 identifier are refused, although
    :func:`keyutils_py.verify_signature_with_alg_id` accepts them with SHA-2.

    :raises BadSigAlgIDParams: parameters don't match the expected shape.
    :raises BadAlg: OID is not a recognised signature algorithm.
    """
    from keyutils_py.compute import _validate_sig_alg_id  # pylint: disable=import-outside-toplevel

    _validate_sig_alg_id(alg_id)


def _pss_key_loads_without_parameters(spki: rfc5280.SubjectPublicKeyInfo) -> bool:
    """Tell whether the RSA key in ``spki`` loads as an ``id-RSASSA-PSS`` key without parameters."""
    without_parameters = rfc5280.SubjectPublicKeyInfo()
    without_parameters["algorithm"] = prepare_alg_id(rfc9481.id_RSASSA_PSS)
    without_parameters["subjectPublicKey"] = spki["subjectPublicKey"]
    try:
        load_public_key_from_spki(without_parameters)
    except InvalidKeyData:
        return False
    return True


def check_consistency_sig_alg_id_and_spki(
    alg_id: rfc9480.AlgorithmIdentifier, spki: rfc5280.SubjectPublicKeyInfo
) -> None:
    """Check that a signature ``AlgorithmIdentifier`` may be used with the key of a ``SubjectPublicKeyInfo``.

    A loaded key does not say everything: an ``id-RSASSA-PSS`` key becomes a plain RSA key without its parameters, and
    the two OIDs of a composite key with an RSA half give the same key. So this function checks more than
    :func:`keyutils_py.check_consistency_sig_alg_id_and_key`, which it calls first:

    * An ``id-RSASSA-PSS`` key is only for RSASSA-PSS (RFC 4055 Section 1.2).
    * If that key has parameters, the signature has the same hash and MGF1 hash, and a salt that is not shorter
      (Section 3.3, case 3). An absent field stands for its DEFAULT value. A SHAKE identifier (RFC 8702) has no
      parameters, so it does not match. An ``rsaEncryption`` key and a key without parameters set no limit (cases 1
      and 2).
    * A composite signature has the OID of its key, so a key for RSASSA-PSS is not for PKCS #1 v1.5.

    The parameters of an ``id-RSASSA-PSS`` key are read before the key is loaded. Two rules are stricter than RFC 4055
    Section 3.1: the hash and the MGF1 hash are equal, which the RFC only recommends, and a key that writes out the
    DEFAULT hash, mask generation function or salt length is refused, because its loader reads only DER. In the
    signature a DEFAULT value may be written out.

    One rule is **not** checked: an ML-DSA or SLH-DSA key passes for the pure and for the pre-hash OIDs of its set,
    whichever of them its SubjectPublicKeyInfo has. RFC 9909 Section 8 allows an SLH-DSA key only its own OID, and
    RFC 9881 Section 8.3 does not allow HashML-DSA at all.

    The other parameters of ``alg_id`` are not looked at; :func:`validate_sig_alg_id` checks them.

    :param alg_id: The signature algorithm identifier.
    :param spki: The key. It is not changed.
    :raises BadSigAlgID: If the key does not fit ``alg_id`` or is not a signature key, or if ``alg_id`` is no signature
        algorithm.
    :raises BadSigAlgIDParams: If an ``id-RSASSA-PSS`` key has parameters, and they or those of the signature cannot be
        read or do not match. It is a ``BadSigAlgID``.
    :raises BadAlg: If the algorithm of the key is not supported.
    :raises InvalidKeyData: If the key is malformed, see :func:`load_public_key_from_spki` for this and other errors.
    """
    from keyutils_py.compute import (  # pylint: disable=import-outside-toplevel
        check_consistency_sig_alg_id_and_key,
    )

    key_oid, sig_oid = spki["algorithm"]["algorithm"], alg_id["algorithm"]
    is_pss_key = key_oid == rfc9481.id_RSASSA_PSS
    # The identifier of the key has the form of a signature identifier, so the same function reads its parameters.
    key_info = get_sig_alg_info(spki["algorithm"]) if is_pss_key and spki["algorithm"]["parameters"].isValue else None
    try:
        key = load_public_key_from_spki(spki)
    except InvalidKeyData as err:
        if key_info is None or not _pss_key_loads_without_parameters(spki):
            raise
        raise BadSigAlgIDParams(
            "The parameters of the id-RSASSA-PSS key can be read, but they are not DER. Most likely a DEFAULT value is "
            "written out (SHA-1, MGF1 with SHA-1, saltLength 20): DER leaves it out."
        ) from err
    except NotImplementedError as err:
        raise BadAlg(f"The key algorithm {may_return_oid_to_name(key_oid)} is not supported.") from err

    check_consistency_sig_alg_id_and_key(alg_id, key)
    info = get_sig_alg_info(sig_oid)
    if info.family == "composite" and key_oid != sig_oid:
        raise BadSigAlgID(
            f"The composite signature {info.name} does not match the key {may_return_oid_to_name(key_oid)}."
        )
    if is_pss_key and not info.pss:
        raise BadSigAlgID(
            f"An id-RSASSA-PSS key is only for RSASSA-PSS signatures, not for {info.name} (RFC 4055 Section 1.2)."
        )
    if key_info is None:
        return
    sig_info = get_sig_alg_info(alg_id)
    if (sig_info.hash_alg, sig_info.mgf1_hash_alg) != (key_info.hash_alg, key_info.mgf1_hash_alg):
        raise BadSigAlgIDParams(
            f"The signature has the hash {sig_info.hash_alg}, but the id-RSASSA-PSS key asks for {key_info.hash_alg} "
            "(RFC 4055 Section 3.3)."
        )
    if (sig_info.salt_length or 0) < (key_info.salt_length or 0):
        raise BadSigAlgIDParams(
            f"The saltLength of the signature ({sig_info.salt_length}) is less than that of the key "
            f"({key_info.salt_length}) (RFC 4055 Section 3.3)."
        )


def _cast_to_bytes(data: Union[bytes, str, base.Asn1Item]) -> bytes:
    """Normalise byte carriers to plain ``bytes``."""
    if isinstance(data, str):
        return bytes.fromhex(data[2:]) if data.startswith("0x") else data.encode("utf-8")
    if isinstance(data, bytes):
        return data
    if isinstance(data, (univ.Any, univ.OctetString)):
        return data.asOctets()
    raise TypeError(f"Expected bytes/str/univ.Any/univ.OctetString, got {type(data).__name__}")


def prepare_alg_id(
    oid: univ.ObjectIdentifier,
    value: Optional[Union[bytes, str, base.Asn1Item]] = None,
    fill_random_params: bool = False,
) -> rfc5280.AlgorithmIdentifier:
    """Tiny composable builder for an ``AlgorithmIdentifier``."""
    if value is not None and fill_random_params:
        raise ValueError("Only one of `value` or `fill_random_params` can be provided.")
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    if value is not None:
        if isinstance(value, (bytes, str)):
            alg_id["parameters"] = univ.Any(_cast_to_bytes(value))
        else:
            alg_id["parameters"] = value
    elif fill_random_params:
        alg_id["parameters"] = univ.Any(encode_to_der(univ.OctetString(os.urandom(16))))
    return alg_id


def prepare_hash_alg_id(
    hash_alg: str, fill_random_params: bool = False, *, with_null: Optional[bool] = None
) -> rfc5280.AlgorithmIdentifier:
    """Build the ``AlgorithmIdentifier`` for a SHA / SHA-3 / SHAKE hash.

    :param hash_alg: The hash name, e.g. ``sha256``.
    :param fill_random_params: Fill the parameters with random bytes (a negative test).
    :param with_null: ``None`` writes NULL parameters for SHA-1 and SHA-2, the form inside RSASSA-PSS, OAEP and MGF1
        (RFC 4055 Section 2.1), and absent parameters for the other hashes. ``False`` writes absent parameters, which
        RFC 5754 Section 2 requires for a SHA-2 digest algorithm in CMS. ``True`` writes NULL.
    :raises ValueError: If the hash is unknown, ``with_null`` is ``True`` for a hash other than SHA-1 and SHA-2
        (RFC 9688 Section 2 and RFC 8702 Section 3.1: they are absent), or it is combined with ``fill_random_params``.
    """
    row = get_hash_info(hash_alg)
    if fill_random_params:
        if with_null is not None:
            raise ValueError("Only one of `fill_random_params` or `with_null` can be provided.")
        return prepare_alg_id(row.oid, fill_random_params=True)
    if with_null and not row.null_params:
        raise ValueError(f"The parameters of {hash_alg} must be absent, `with_null=True` is not possible.")
    if row.null_params and with_null is not False:
        return prepare_alg_id(row.oid, value=univ.Null(""))
    return prepare_alg_id(row.oid)


def _refuse_sha3_for_rsa(hash_alg: str) -> None:
    """Refuse SHA-3 for RSASSA-PSS and MGF1: no RFC defines it (RFC 9688 has PKCS #1 v1.5 and ECDSA only)."""
    if hash_alg.lower().startswith("sha3_"):
        raise ValueError(f"Unsupported hash algorithm: {hash_alg}")


def prepare_mgf1_alg_id(hash_alg: str, fill_random_params: bool = False) -> rfc5280.AlgorithmIdentifier:
    """Build the ``AlgorithmIdentifier`` for MGF1 over a given hash."""
    _refuse_sha3_for_rsa(hash_alg)
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = rfc8017.id_mgf1
    alg_id["parameters"] = prepare_hash_alg_id(hash_alg, fill_random_params=fill_random_params)
    return alg_id


def prepare_rsa_pss_alg_id(
    hash_alg: str,
    salt_length: Optional[int] = None,
    mgf1_hash_alg: Optional[str] = None,
    fill_random_params: bool = False,
) -> rfc9480.AlgorithmIdentifier:
    """Build the ``AlgorithmIdentifier`` for RSASSA-PSS. The hash names may be in any case.

    :raises ValueError: If a hash name is not known, or no RFC defines RSASSA-PSS with the hash (SHA-3).
    """
    hash_alg = get_hash_info(hash_alg).name
    if hash_alg in {"shake128", "shake256"}:
        oid = rfc9481.id_RSASSA_PSS_SHAKE128 if hash_alg == "shake128" else rfc9481.id_RSASSA_PSS_SHAKE256
        return prepare_alg_id(oid, fill_random_params=fill_random_params)
    if fill_random_params:
        return prepare_alg_id(rfc9481.id_RSASSA_PSS, fill_random_params=True)

    _refuse_sha3_for_rsa(hash_alg)
    inner_hash_alg_id = prepare_hash_alg_id(hash_alg)
    mgf_alg_id = prepare_mgf1_alg_id(mgf1_hash_alg or hash_alg)
    hash_inst = hash_name_to_instance(hash_alg)

    params = rfc4055.RSASSA_PSS_params()
    params["hashAlgorithm"]["algorithm"] = inner_hash_alg_id["algorithm"]
    if inner_hash_alg_id["parameters"].isValue:
        params["hashAlgorithm"]["parameters"] = inner_hash_alg_id["parameters"]
    params["maskGenAlgorithm"]["algorithm"] = mgf_alg_id["algorithm"]
    params["maskGenAlgorithm"]["parameters"] = mgf_alg_id["parameters"]
    params["saltLength"] = salt_length if salt_length is not None else hash_inst.digest_size

    return prepare_alg_id(rfc9481.id_RSASSA_PSS, value=params)


def prepare_rsa_oaep_alg_id(
    hash_alg: str = "sha256", mgf1_hash_alg: Optional[str] = None, label: bytes = b""
) -> rfc9480.AlgorithmIdentifier:
    """Build the ``AlgorithmIdentifier`` ``id-RSAES-OAEP`` for RSA key transport (RFC 4055 Section 4.1).

    SHA-1, MGF1 with SHA-1 and the empty label are the DEFAULT values. Their fields are left out, as the RFC requires.

    :param hash_alg: The hash name, in any case: SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512.
    :param mgf1_hash_alg: The hash name of MGF1. ``None`` means ``hash_alg``, as the RFC recommends.
    :param label: The label (``P`` in the RFC). :func:`keyutils_py.get_rsa_oaep_padding` reads at most 4096 octets.
    :raises ValueError: If a hash name is unknown, or is not one of the five hashes.
    """
    hash_name, mgf1_name = (get_hash_info(name).name for name in (hash_alg, mgf1_hash_alg or hash_alg))
    for name in (hash_name, mgf1_name):
        if name not in _OAEP_HASH_NAMES:
            raise ValueError(f"Unsupported hash algorithm for RSAES-OAEP: {name}")

    params = rfc4055.RSAES_OAEP_params()
    if hash_name != "sha1":
        hash_alg_id = prepare_hash_alg_id(hash_name)
        params["hashFunc"]["algorithm"] = hash_alg_id["algorithm"]
        params["hashFunc"]["parameters"] = hash_alg_id["parameters"]
    if mgf1_name != "sha1":
        mgf_alg_id = prepare_mgf1_alg_id(mgf1_name)
        params["maskGenFunc"]["algorithm"] = mgf_alg_id["algorithm"]
        params["maskGenFunc"]["parameters"] = mgf_alg_id["parameters"]
    if label:
        params["pSourceFunc"]["algorithm"] = rfc4055.id_pSpecified
        params["pSourceFunc"]["parameters"] = univ.OctetString(label)

    # As DER: the encoder of pyasn1 leaves out an optional field that is an empty SEQUENCE, but they must be present.
    return prepare_alg_id(rfc4055.id_RSAES_OAEP, value=encode_to_der(params))


def prepare_sig_alg_id(
    key: Union[PrivateKey, PublicKey],
    hash_alg: Optional[str] = None,
    use_rsa_pss: bool = False,
) -> rfc5280.AlgorithmIdentifier:
    """Build the signature ``AlgorithmIdentifier`` for a signing or verifying key of any signature family.

    What ``hash_alg`` does depends on the family of the key:

    * RSA, ECDSA and DSA: it selects the OID, e.g. ``ecdsa-with-SHA384`` for an EC key with ``sha384``. ``None``
      means ``sha256``.
    * ML-DSA and SLH-DSA: the hash that has a pre-hash OID for the key selects that OID (HashML-DSA with ``sha512``,
      HashSLH-DSA with the hash of the parameter set). ``None`` and **every other known hash give the pure OID**,
      without an error.
    * EdDSA, Falcon, HSS, XMSS, XMSSMT and composite: it is ignored, the key has no OID per hash.

    Warning: do not pass the digest algorithm of a CMS SignerInfo on as ``hash_alg`` for an ML-DSA or SLH-DSA key,
    unless the pre-hash mode is wanted: ``sha512`` with an ML-DSA key gives HashML-DSA. CMS uses only the pure mode
    (RFC 9882, RFC 9814), which is ``hash_alg=None``.

    :param key: The signature key, private or public.
    :param hash_alg: The digest name (e.g. ``sha256``) in any case, or ``None`` for the default of the key.
    :param use_rsa_pss: Select RSASSA-PSS instead of PKCS#1 v1.5: ``id-RSASSA-PSS`` for an RSA key, the ``-pss`` OID
        for a composite key with an RSA half. Ignored for every other key.
    :raises BadAlg: If the key is not a signature key, if an RSA, ECDSA or DSA key has no OID for the hash, if
        a composite key has no OID for the padding (ML-DSA-87 with RSA has only the ``-pss`` OID), or if the hash name
        is not known (not checked for composite and stateful-hash keys).
    :raises ValueError: If RSASSA-PSS is not defined for the hash, see :func:`prepare_rsa_pss_alg_id`.
    """
    if isinstance(key, (CompositeSigPrivateKey, CompositeSigPublicKey)):
        try:
            return prepare_alg_id(key.get_oid(use_pss=use_rsa_pss))
        except InvalidKeyCombination as err:
            raise BadAlg(f"No signature AlgorithmIdentifier with use_rsa_pss={use_rsa_pss}: {err}") from err
    if isinstance(key, (PQHashStatefulSigPrivateKey, PQHashStatefulSigPublicKey)):
        return prepare_alg_id(key.get_oid())
    if hash_alg is not None:
        try:
            hash_alg = get_hash_info(hash_alg).name
        except ValueError as err:
            raise BadAlg(f"No signature AlgorithmIdentifier with hash {hash_alg!r}: the hash is not known.") from err
    if isinstance(key, (PQSignaturePrivateKey, PQSignaturePublicKey)):
        return prepare_alg_id(PQ_SIG_PRE_HASH_NAME_2_OID.get(f"{key.name}-{hash_alg}", key.get_oid()))

    try:
        name = get_key_name(key)
    except ValueError as err:
        raise BadAlg(f"Not a signature key: {type(key).__name__}.") from err
    trad_hash_alg = "sha256" if hash_alg is None else hash_alg
    if name == "rsa" and use_rsa_pss:
        return prepare_rsa_pss_alg_id(trad_hash_alg)
    # The name of an EdDSA key is the name of its OID; the other names carry the hash.
    oid = TRAD_SIG_NAME_2_OID.get(name, TRAD_SIG_NAME_2_OID.get(f"{name}-{trad_hash_alg}"))
    if oid is None:
        raise BadAlg(f"No signature AlgorithmIdentifier for a {name!r} key with hash {hash_alg!r}.")
    if SIG_ALG_OID_2_INFO[oid].params is SigAlgParametersSpec.MUST_BE_NULL:
        return prepare_alg_id(oid, value=univ.Null(""))
    return prepare_alg_id(oid)


def decode_alg_id_parameters(alg_id: rfc5280.AlgorithmIdentifier) -> rfc5280.AlgorithmIdentifier:
    """Replace ``alg_id["parameters"]`` with its structured form (mutates ``alg_id``).

    No-op if no spec is registered for the OID or if the field is already
    structured. Returns the same ``alg_id`` for chaining.
    """
    spec = ALG_ID_PARAMETERS_OID_2_SPEC.get(alg_id["algorithm"])
    if spec is None:
        return alg_id
    if isinstance(alg_id["parameters"], spec):
        return alg_id
    if not alg_id["parameters"].isValue:
        return alg_id
    decoded, _ = try_decode_pyasn1(alg_id["parameters"], spec())
    alg_id["parameters"] = decoded
    return alg_id


# ---------------------------------------------------------------------------
# Lifecycle: generate
# ---------------------------------------------------------------------------


def _check_trad_key_options(name: str, params: Dict[str, Any]) -> None:
    """Refuse an option that a traditional key does not have, instead of generating a key with the defaults."""
    options = {
        "rsa": ("length", "public_exponent"),
        **dict.fromkeys(("ed25519", "ed448", "x25519", "x448"), ()),
    }.get(name, ("curve",))
    unknown = [option for option, value in params.items() if value is not None and option not in options]
    if unknown:
        raise TypeError(f"generate_key({name!r}) has no option {', '.join(unknown)}.")


def generate_key(algorithm: str = "hss", **params):
    """Generate a private key.

    See the package README for the algorithm name reference.

    :param algorithm: The algorithm name, in any case.
    :param params: Options of the algorithm: ``length`` (2048) and ``public_exponent`` (65537) for ``rsa``, ``curve``
        (``secp256r1``) for ``ecdsa``, ``ecdh``, ``ec`` and ``ecc``, which all give the same kind of key.
        ``None`` stands for the default.
    :raises NotImplementedError: For an unknown name, and for ``dsa`` and ``dh``.
    :raises TypeError: For an option that the algorithm does not have; the names of HSS, XMSS and XMSSMT ignore it.
    :raises ValueError: For a length, an exponent or a curve that is not supported.
    """
    from keyutils_py.utils import is_hybrid_algorithm, is_supported_pq_algorithm  # avoid load-order issues

    name = algorithm.lower()
    if is_hybrid_algorithm(name):
        if name in HybridKeyFactory.supported_algorithms():
            return HybridKeyFactory.generate_hybrid_key(name, **params)
        return HybridKeyFactory.generate_hybrid_key_by_name(name)
    if name in TradKeyFactory.supported_algorithms() and name not in ("dsa", "dh"):
        _check_trad_key_options(name, params)
        return TradKeyFactory.generate_trad_key(name, **params)
    if not is_supported_pq_algorithm(name):
        raise NotImplementedError(f"{algorithm!r}: {NOT_IMPLEMENTED_HINT}")
    require_oqs_if_needed(name)
    if is_stateful_hash_algorithm(name):
        return PQStatefulSigFactory.generate_pq_stateful_key(name, **params)
    return PQKeyFactory.generate_key_by_name(name, **params)


def _generate_replacement_key(source: PublicKey, name: str) -> PrivateKey:
    if name in {"rsa", "rsa-kem"}:
        params = {}
        if isinstance(source, (RSAPublicKey, RSAEncapKey)):
            numbers = source.public_numbers() if isinstance(source, RSAPublicKey) else source.public_numbers
            params = {"length": numbers.n.bit_length(), "public_exponent": numbers.e}
        rsa_key = TradKeyFactory.generate_rsa_key(**params)
        return RSADecapKey(rsa_key) if name == "rsa-kem" else rsa_key
    if name in {"dhkem", "ecdh-kem"}:
        curve = "secp256r1"
        if isinstance(source, DHKEMPublicKey):
            curve = source.curve_name
        elif isinstance(source, ec.EllipticCurvePublicKey):
            curve = source.curve.name
        elif isinstance(source, X25519PublicKey):
            curve = "x25519"
        elif isinstance(source, X448PublicKey):
            curve = "x448"
        return DHKEMPrivateKey.generate_key(curve, use_rfc9180=name == "dhkem")
    if name in {"ec", "ecc", "ecdsa", "ecdh"}:
        curve = source.curve.name if isinstance(source, ec.EllipticCurvePublicKey) else None
        if isinstance(source, DHKEMPublicKey) and source.curve_name not in {"x25519", "x448"}:
            curve = source.curve_name
        return TradKeyFactory.generate_trad_key(name, curve=curve)
    if name == "dh" and isinstance(source, DHPublicKey):
        return DHPrivateKey.generate(p=source.p, g=source.g, q=source.q)
    if name == "dsa" and isinstance(source, DSAPublicKey):
        return TradKeyFactory.generate_trad_key(name, length=source.key_size, domain=(source.p, source.q, source.g))
    if name in TradKeyFactory.supported_algorithms():
        return TradKeyFactory.generate_trad_key(name)
    if isinstance(source, HSSPublicKey) and name in {source.name, "hss"}:
        return generate_key(source.name, levels=source.levels)
    return generate_key(name)


def generate_different_public_key(
    key_source: Union[PrivateKey, PublicKey], algorithm: Optional[str] = None
) -> PublicKey:
    """Generate a fresh public key of the source type, or of an explicitly requested algorithm.

    The source is a public or private key object. The default retains RSA size
    and exponent, EC curve, DH/DSA domain, and the PQ or hybrid parameter set.
    HSS retains the public root parameter set and depth; the factory uses that
    parameter set at each level, since other levels are not encoded in the
    public key. No source secret or signing state is reused.
    """
    source = key_source.public_key() if isinstance(key_source, PrivateKey) else key_source
    if not isinstance(source, PublicKey):
        raise TypeError("key_source must be a supported public or private key object.")
    if algorithm is not None:
        name = algorithm.lower()
    elif isinstance(source, DHPublicKey):
        name = "dh"
    elif isinstance(source, DHKEMPublicKey):
        name = "dhkem" if source.use_rfc9180 else "ecdh-kem"
    elif isinstance(source, CompositeSigPublicKey):
        # `source.name` does not tell the padding of an RSA half.
        name = COMPOSITE_SIG_OID_TO_NAME[source.get_oid()]
    else:
        name = get_key_name(source)
    for _ in range(100):
        candidate = _generate_replacement_key(source, name).public_key()
        if not _same_public_key(source, candidate):
            return candidate
    raise ValueError("Failed to generate a different public key.")


def _generate_trad_key_from_alg_id(alg_id: rfc5280.AlgorithmIdentifier) -> Any:
    """Generate a DSA / RSA / ECDSA / EdDSA / X25519 / X448 key from an alg_id."""
    oid = alg_id["algorithm"]
    trad_name = TradKeyFactory.trad_algorithm_name(oid)
    if trad_name is not None:
        if alg_id["parameters"].isValue:
            raise BadAlg(f"Generating a {trad_name.upper()} key for given domain parameters is not supported.")
        return TradKeyFactory.generate_trad_key(trad_name)
    if oid == rfc9481.id_Ed25519:
        return TradKeyFactory.generate_trad_key("ed25519")
    if oid == rfc9481.id_Ed448:
        return TradKeyFactory.generate_trad_key("ed448")
    if oid == rfc9481.id_X25519:
        return TradKeyFactory.generate_trad_key("x25519")
    if oid == rfc9481.id_X448:
        return TradKeyFactory.generate_trad_key("x448")
    if oid in RSA_OID_2_NAME or oid in RSASSA_PSS_OID_2_NAME or oid == rfc9481.rsaEncryption:
        return TradKeyFactory.generate_trad_key("rsa")
    if oid == rfc5480.id_ecPublicKey or oid in ECDSA_OID_2_NAME:
        params = alg_id["parameters"]
        if params.isValue:
            substrate = params.asOctets() if hasattr(params, "asOctets") else encode_to_der(params)
            curve_oid_obj, rest = try_decode_pyasn1(substrate, rfc5480.ECParameters())
            if rest:
                raise BadAsn1Data("ECParameters")
            curve_name = get_curve_name_by_oid(curve_oid_obj["namedCurve"])
            return TradKeyFactory.generate_trad_key("ecdsa", curve=curve_name)
        return TradKeyFactory.generate_trad_key("ecdsa")
    raise BadAlg(f"Cannot generate traditional key for OID: {may_return_oid_to_name(oid)}.")


def generate_key_based_on_alg_id(alg_id: rfc5280.AlgorithmIdentifier) -> Any:
    """Generate a fresh private key matching ``alg_id``."""
    oid = alg_id["algorithm"]
    if oid in PQ_STATEFUL_HASH_SIG_OID_2_NAME:
        name = PQ_STATEFUL_HASH_SIG_OID_2_NAME[oid]
        require_oqs_if_needed(name)
        return PQStatefulSigFactory.generate_pq_stateful_key(name)
    if oid in PQ_OID_2_NAME:
        name = PQ_OID_2_NAME[oid]
        if oid in PQ_SIG_PRE_HASH_OID_2_NAME:
            name = "-".join(PQ_SIG_PRE_HASH_OID_2_NAME[oid].split("-")[:-1])
        require_oqs_if_needed(name)
        return PQKeyFactory.generate_key_by_name(name)
    if HybridKeyFactory.is_hybrid_oid(oid):
        if oid in COMPOSITE_SIG_OID_TO_NAME:
            return HybridKeyFactory.generate_hybrid_key_by_name(COMPOSITE_SIG_OID_TO_NAME[oid])
        return HybridKeyFactory.generate_hybrid_key_by_name(may_return_oid_to_name(oid))
    return _generate_trad_key_from_alg_id(alg_id)


# ---------------------------------------------------------------------------
# Lifecycle: save / load
# ---------------------------------------------------------------------------


def save_key(
    key,
    path: str,
    password: Optional[str] = "11111",
    save_type: Optional[str] = None,
) -> None:
    """Write ``key`` to ``path`` as a (optionally encrypted) PEM file.

    :param key: The private key.
    :param path: The file to write.
    :param password: The password, or an empty value for an unencrypted file.
    :param save_type: ``"seed"``, ``"raw"`` or ``"seed_and_raw"``. By default the seed form for a key type whose
        standard defines one, and otherwise the private key itself, as RFC 9909 Section 7 requires for SLH-DSA.
        For SLH-DSA, ``"seed_and_raw"`` writes the same as ``"raw"``. Ignored for Chempat and composite FrodoKEM
        keys, which have a single private key form. Composite ML-DSA and ML-KEM keys have only the seed form.
    :raises ValueError: If ``save_type`` is not ``"seed"`` for a composite ML-DSA or ML-KEM key, or is
        ``"seed_and_raw"`` for a FrodoKEM key.
    """
    if not isinstance(
        key,
        (
            PQHashStatefulSigPrivateKey,
            PQSignaturePrivateKey,
            PQKEMPrivateKey,
            HybridPrivateKey,
            DHPrivateKey,
            DSAPrivateKey,
        ),
    ):
        raise NotImplementedError(f"{type(key).__name__}: {NOT_IMPLEMENTED_HINT}")

    if save_type is None:
        save_type = _one_asymmetric_key_save_type(key, None).value

    if password:
        enc_alg: Union[serialization.NoEncryption, serialization.BestAvailableEncryption] = (
            serialization.BestAvailableEncryption(password.encode("utf-8"))
        )
    else:
        enc_alg = serialization.NoEncryption()

    if isinstance(key, HybridPrivateKey):
        der = HybridKeyFactory.save_private_key_one_asym_key(
            private_key=key,
            save_type=save_type,
            version=1,
        )
    elif isinstance(key, (PQHashStatefulSigPrivateKey, DHPrivateKey, DSAPrivateKey)):
        del save_type  # ignored
        data = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=enc_alg,
        )
        with open(path, "wb") as fh:
            fh.write(data)
        return
    else:
        require_oqs_if_needed(key.name)
        der = PQKeyFactory.save_private_key_one_asym_key(
            private_key=key,
            save_type=save_type,
            version=1,
        )

    if password:
        from keyutils_py.keys.key_pyasn1_utils import (
            encrypt_private_key_pkcs8_pem,  # pylint: disable=import-outside-toplevel
        )

        data = encrypt_private_key_pkcs8_pem(private_key_der=der, password=password)
    else:
        body = "\n".join(textwrap.wrap(base64.b64encode(der).decode("ascii"), 64))
        data = (f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n").encode("ascii")

    with open(path, "wb") as fh:
        fh.write(data)


def _one_asymmetric_key_save_type(private_key: PrivateKey, requested: Optional[Union[str, KeySaveType]]) -> KeySaveType:
    # A composite key uses the PQ component's seed, not its expanded secret, except for FrodoKEM, where it is the
    # other way round. The composite loader splits off that fixed-size part first.
    material = private_key.pq_key if isinstance(private_key, ChempatPrivateKey) else private_key
    if isinstance(material, AbstractCompositePrivateKey):
        allowed = (KeySaveType.RAW if isinstance(material.pq_key, FrodoKEMPrivateKey) else KeySaveType.SEED,)
    elif isinstance(material, (MLDSAPrivateKey, MLKEMPrivateKey, XWingPrivateKey)):
        allowed = (KeySaveType.SEED, KeySaveType.RAW, KeySaveType.SEED_AND_RAW)
    elif isinstance(material, FrodoKEMPrivateKey):
        # The existing loader distinguishes seed and expanded forms by length.
        allowed = (KeySaveType.SEED, KeySaveType.RAW)
    else:
        allowed = (KeySaveType.RAW,)
    selected = allowed[0] if requested is None else KeySaveType.get(requested)
    if selected not in allowed:
        raise ValueError(f"{type(private_key).__name__} does not support {selected.value!r} in OneAsymmetricKey.")
    return selected


def prepare_one_asymmetric_key(
    private_key: PrivateKey,
    public_key: Optional[PublicKey] = None,
    version: Union[int, str] = "v2",
    *,
    key_save_type: Optional[Union[str, KeySaveType]] = None,
    include_public_key: Optional[bool] = None,
) -> rfc5958.OneAsymmetricKey:
    """Build an unencrypted RFC 5958 OneAsymmetricKey without writing a file.

    ``v1`` (0) omits the public key and ``v2`` (1) includes it. An explicit
    public key must match the one held or derived by ``private_key``. An omitted
    save type uses the seed form for keys with a seed encoding, and the sole
    supported encoding otherwise. Explicit requests never fall back to another
    format. The returned structure contains secret material.
    """
    if isinstance(version, str):
        if version not in ("v1", "v2"):
            raise ValueError("OneAsymmetricKey version must be 'v1', 'v2', 0 or 1.")
        version = 0 if version == "v1" else 1
    if not isinstance(version, int) or isinstance(version, bool) or version not in (0, 1):
        raise ValueError("OneAsymmetricKey version must be 'v1', 'v2', 0 or 1.")
    include = version == 1
    if (include_public_key is not None and include_public_key is not include) or (
        not include and public_key is not None
    ):
        raise ValueError("OneAsymmetricKey v1 omits publicKey and v2 includes it.")
    if not isinstance(private_key, PrivateKey):
        raise TypeError("private_key must be a supported private key object.")
    if public_key is not None:
        if not isinstance(public_key, PublicKey):
            raise TypeError("public_key must be a supported public key object.")
        if not _same_public_key(private_key.public_key(), public_key):
            raise InvalidKeyData("Public key does not match the private key.")

    save_type = _one_asymmetric_key_save_type(private_key, key_save_type)
    if isinstance(private_key, HybridPrivateKey):
        if (
            not include
            and isinstance(private_key, ChempatPrivateKey)
            and not isinstance(private_key.pq_key, (MLKEMPrivateKey, FrodoKEMPrivateKey))
        ):
            raise ValueError("This Chempat key requires its public key for reloading; use v2.")
        der = HybridKeyFactory.save_private_key_one_asym_key(
            private_key, version=version, save_type=save_type, include_public_key=include
        )
    elif isinstance(private_key, (PQKEMPrivateKey, PQSignaturePrivateKey)):
        der = PQKeyFactory.save_private_key_one_asym_key(
            private_key, version=version, save_type=save_type, include_public_key=include
        )
    else:
        # Traditional and stateful serializers already define the correct inner
        # key value and algorithm parameters (including current signing state).
        der = private_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    value, rest = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
    if rest:
        raise BadAsn1Data("OneAsymmetricKey")
    value["version"] = version
    if include and not value["publicKey"].isValue:
        spki = subject_public_key_info_from_pubkey(private_key.public_key())
        value["publicKey"] = prepare_bit_string(spki["subjectPublicKey"].asOctets(), target=value["publicKey"])
    if not include:
        value.setComponentByName("publicKey")
    return value


def private_key_to_private_numbers(private_key: PrivateKey) -> bytes:
    """Export the seed or algorithm-specific private value (not a universal seed format).

    EC and finite-field DH return a minimal unsigned scalar; DSA returns a DER
    INTEGER; RSA returns DER PKCS#1. EdDSA and XDH return raw private bytes.
    ML-DSA, ML-KEM, FrodoKEM and X-Wing require a retained seed; an
    expanded-only key must not silently return a different representation.
    SLH-DSA returns its seed, the first 3n octets of the private key.
    Other PQ keys return raw material, and other hybrids their serialized
    private value. Stateful signatures return current serialized signer state;
    never use it to create two active signers or treat it as a keygen seed.
    The result is secret, and some encodings need external algorithm parameters
    or a public key to reconstruct the object.
    """
    if isinstance(
        private_key, (MLDSAPrivateKey, MLKEMPrivateKey, SLHDSAPrivateKey, FrodoKEMPrivateKey, XWingPrivateKey)
    ):
        return private_key.private_numbers()
    if isinstance(private_key, (ec.EllipticCurvePrivateKey, DHPrivateKey)):
        scalar = private_key.x if isinstance(private_key, DHPrivateKey) else private_key.private_numbers().private_value
        return scalar.to_bytes((scalar.bit_length() + 7) // 8, "big")
    if isinstance(private_key, DSAPrivateKey):
        return encode_to_der(univ.Integer(private_key.x))
    if isinstance(private_key, RSAPrivateKey):
        return private_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
    if isinstance(private_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey, X25519PrivateKey, X448PrivateKey)):
        return private_key.private_bytes_raw()
    if isinstance(private_key, (RSADecapKey, DHKEMPrivateKey)):
        return private_key.encode()
    if isinstance(private_key, (PQHashStatefulSigPrivateKey, PQKEMPrivateKey, PQSignaturePrivateKey)):
        return private_key.private_bytes_raw()
    if isinstance(private_key, HybridPrivateKey):
        return prepare_one_asymmetric_key(private_key)["privateKey"].asOctets()
    raise TypeError(f"Expected a supported private key, got {type(private_key).__name__}.")


def _load_private_key_from_one_asym_key(one_asym_key: rfc5958.OneAsymmetricKey):
    alg_id = one_asym_key["privateKeyAlgorithm"]
    oid = alg_id["algorithm"]
    if oid in PQ_STATEFUL_HASH_SIG_OID_2_NAME:
        require_oqs_if_needed(PQ_STATEFUL_HASH_SIG_OID_2_NAME[oid])
        return PQStatefulSigFactory.load_private_key_from_one_asym_key(one_asym_key)
    if oid in PQ_OID_2_NAME:
        require_oqs_if_needed(PQ_OID_2_NAME[oid])
        return PQKeyFactory.from_one_asym_key(one_asym_key)
    if HybridKeyFactory.is_hybrid_oid(oid):
        return HybridKeyFactory.from_one_asym_key(one_asym_key)
    if TradKeyFactory.is_trad_oid(oid):
        return TradKeyFactory.load_private_key_from_one_asym_key(one_asym_key)
    raise NotImplementedError(f"Algorithm {may_return_oid_to_name(oid)}: {NOT_IMPLEMENTED_HINT}")


def load_private_key_from_one_asym_key(data: Union[bytes, rfc5958.OneAsymmetricKey]):
    """Load a private key from a ``OneAsymmetricKey`` (DER bytes or a decoded structure).

    :raises InvalidKeyData: If DER bytes do not decode to a ``OneAsymmetricKey``, or the key in it is malformed.
    :raises MismatchingKey: If the structure has a public key that does not match. It is an ``InvalidKeyData``. DSA and
        DH keys raise a plain ``InvalidKeyData``, and so does an EC key for the public key inside its ``ECPrivateKey``.
        Falcon and McEliece keys are not checked.
    :raises BadAlg: If the key needs something that is not supported, e.g. an EC curve.
    :raises BadAsn1Data: If DER bytes have a remainder.
    :raises NotImplementedError: For key types the loaders do not support.
    """
    if isinstance(data, (bytes, bytearray)):
        try:
            one_asym_key, rest = try_decode_pyasn1(bytes(data), rfc5958.OneAsymmetricKey())
        except Exception as exc:  # noqa: BLE001
            raise InvalidKeyData("Failed to decode OneAsymmetricKey.") from exc
        if rest:
            raise BadAsn1Data("OneAsymmetricKey")
    else:
        one_asym_key = data
    return _load_private_key_from_one_asym_key(one_asym_key)


def _decode_key_block(block: bytes, filepath: str) -> bytes:
    """Return the DER bytes of a block that ``read_pem_block`` found."""
    try:
        return decode_pem_string(block)
    except ValueError as exc:
        raise InvalidKeyData(f"The key in {filepath} is not valid base64.") from exc


def load_private_key_from_file(filepath: str, password: Optional[str] = "11111"):
    """Load the first private key of a PEM file (PKCS#8, encrypted or plain).

    The label of the PEM block is ``PRIVATE KEY`` or ends with it. Text, comments and other blocks around the key are
    ignored. A file with only the base64 text of an unencrypted key is read too.

    The PKCS #1 and SEC 1 files of OpenSSL (``RSA PRIVATE KEY``, ``EC PRIVATE KEY``) are not read.

    A ``<NAME> PRIVATE KEY`` block that the cmp-test-suite encrypted (``Proc-Type`` and ``DEK-Info`` headers) is
    also read, if its label is ``AES-256-CBC``.

    :raises InvalidKeyData: If the file has no private key, if its PEM block or the key in it is malformed, if the
        public key in it does not match, or if an encrypted key cannot be decrypted or loaded. In the last case the
        message is the same for a wrong password, a damaged file and an unsupported key type, see
        ``load_encrypted_private_key``.
    :raises BadAsn1Data: If data follows an unencrypted key inside the block, or if the encryption parameters of an
        encrypted key are absent or cannot be decoded.
    :raises ValueError: If the key is encrypted and the password is ``None``, the encryption is not supported, or data
        follows the key inside the block.
    :raises BadAlg: If an unencrypted key needs something that is not supported, e.g. an EC curve.
    :raises NotImplementedError: For an unencrypted key of a type the loaders do not support.
    """
    block = read_pem_block(filepath, "PRIVATE KEY")
    if block.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        if password is None:
            raise ValueError("Password required to decrypt PKCS#8 encrypted private key.")
        return load_encrypted_private_key(
            _decode_key_block(block, filepath), password, load_private_key_from_one_asym_key
        )
    if block.startswith(b"-----BEGIN ") and LEGACY_ENCRYPTED_PEM_HEADER in block:
        if password is None:
            raise ValueError("Password required to decrypt the encrypted private key.")
        return load_legacy_encrypted_private_key(block, password, load_private_key_from_one_asym_key)
    der = _decode_key_block(block, filepath)
    try:
        one_asym_key, rest = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
    except Exception as exc:  # noqa: BLE001
        raise InvalidKeyData(f"Failed to decode OneAsymmetricKey from {filepath}.") from exc
    if rest:
        raise BadAsn1Data("OneAsymmetricKey")
    return _load_private_key_from_one_asym_key(one_asym_key)


def load_public_key_from_spki(data: Union[bytes, rfc5280.SubjectPublicKeyInfo]):
    """Load a public key from a ``SubjectPublicKeyInfo`` (DER bytes or a decoded structure).

    :raises InvalidKeyData: If DER bytes do not decode to a ``SubjectPublicKeyInfo``, or the key in it is malformed.
    :raises BadAlg: If the key needs something that is not supported, e.g. an EC curve.
    :raises BadAsn1Data: If DER bytes have a remainder.
    :raises NotImplementedError: For key types the loaders do not support.
    """
    if isinstance(data, (bytes, bytearray)):
        try:
            spki, rest = try_decode_pyasn1(bytes(data), rfc5280.SubjectPublicKeyInfo())
        except Exception as exc:  # noqa: BLE001
            raise InvalidKeyData("Failed to decode SubjectPublicKeyInfo.") from exc
        if rest:
            raise BadAsn1Data("SubjectPublicKeyInfo")
    else:
        spki = data
    oid = spki["algorithm"]["algorithm"]
    if oid in PQ_STATEFUL_HASH_SIG_OID_2_NAME:
        require_oqs_if_needed(PQ_STATEFUL_HASH_SIG_OID_2_NAME[oid])
        return PQStatefulSigFactory.load_public_key_from_spki(spki)
    if oid in PQ_OID_2_NAME:
        require_oqs_if_needed(PQ_OID_2_NAME[oid])
        return PQKeyFactory.load_public_key_from_spki(spki)
    if HybridKeyFactory.is_hybrid_oid(oid):
        return HybridKeyFactory.load_hybrid_public_key_from_spki(spki)
    if TradKeyFactory.is_trad_oid(oid):
        return TradKeyFactory.load_public_key_from_spki(spki)
    raise NotImplementedError(f"Algorithm {may_return_oid_to_name(oid)}: {NOT_IMPLEMENTED_HINT}")


def is_public_key_oid(oid: Union[str, univ.ObjectIdentifier]) -> bool:
    """Tell whether ``oid`` is the algorithm of a ``SubjectPublicKeyInfo`` that a certificate may carry.

    It is ``True`` for the traditional key algorithms (``rsaEncryption``, ``id-RSASSA-PSS``, RSA-KEM,
    ``id-ecPublicKey``, Ed25519, Ed448, X25519, X448, DSA, DH as ``dhpublicnumber`` and ``dhKeyAgreement``), ML-DSA,
    ML-KEM, SLH-DSA, Falcon, FrodoKEM, McEliece, sntrup761, HSS, XMSS, XMSS^MT, the composite signatures and KEMs,
    Chempat and X-Wing. These are the OIDs of ``list_algorithms("public_key")``.

    The HashSLH-DSA identifiers are public key identifiers (RFC 9909 Section 5). The HashML-DSA identifiers are not,
    although :func:`load_public_key_from_spki` reads them as the pure key (RFC 9881 Section 8.3). It is ``False``
    for every other OID too, also for ``id-ecDH`` and ``id-ecMQV`` (RFC 5480 Section 2.1.2), for which this package
    has no key.

    The parameters are not looked at and ``liboqs`` is not needed.

    :param oid: The OID or its dotted string. An OID field without a value gives ``False``.
    :raises ValueError: If ``oid`` is a string that cannot be read as a dotted OID.
    """
    # An OID object is not turned into a string: that raises ValueError for a received arc of thousands of digits.
    if isinstance(oid, str):
        try:
            oid = univ.ObjectIdentifier(oid)
        except PyAsn1Error:
            raise ValueError("Not a dotted object identifier.") from None
    return oid.isValue and oid in PUBLIC_KEY_OID_2_NAME


def load_public_key_from_file(filepath: str):
    """Load the first public key of a PEM file (``SubjectPublicKeyInfo``).

    The label of the PEM block is ``PUBLIC KEY`` or ends with it. Text, comments and other blocks around the key are
    ignored. A file with only the base64 text of a key is read too.

    :raises InvalidKeyData: If the file has no public key or the key is malformed.
    :raises BadAlg: If the key needs something that is not supported, e.g. an EC curve.
    :raises BadAsn1Data: If data follows the ``SubjectPublicKeyInfo`` inside the block.
    :raises NotImplementedError: For key types the loaders do not support.
    """
    der = _decode_key_block(read_pem_block(filepath, "PUBLIC KEY"), filepath)
    try:
        spki, rest = try_decode_pyasn1(der, rfc5280.SubjectPublicKeyInfo())
    except Exception as exc:  # noqa: BLE001
        raise InvalidKeyData(f"Failed to decode SubjectPublicKeyInfo from {filepath}.") from exc
    if rest:
        raise BadAsn1Data("SubjectPublicKeyInfo")
    return load_public_key_from_spki(spki)


def _stateful_hash_filename_to_algorithm(filename: str) -> Optional[str]:
    name = filename.replace("_layers_", "/")
    if name.endswith(".pem"):
        name = name[: -len(".pem")]
    if name.startswith("private-key-"):
        name = name[len("private-key-") :]
    if not is_stateful_hash_algorithm(name):
        return None
    return name


def load_pq_stfl_keys_from_dir(
    directory: str,
    password: Optional[str] = "11111",
) -> Dict[str, PQHashStatefulSigPrivateKey]:
    """Load every stateful-hash private key in ``directory`` (non-recursive)."""
    keys: Dict[str, PQHashStatefulSigPrivateKey] = {}
    if not os.path.isdir(directory):
        raise FileNotFoundError(directory)
    skipped_xmss = 0
    for entry in sorted(os.listdir(directory)):
        path = os.path.join(directory, entry)
        if not os.path.isfile(path) or not entry.endswith(".pem"):
            continue
        algorithm = _stateful_hash_filename_to_algorithm(entry)
        if algorithm is None:
            continue
        try:
            # Checked before the file is read: an encrypted file does not tell why it cannot be loaded.
            require_oqs_if_needed(algorithm)
            loaded = load_private_key_from_file(path, password=password)
        except MissingOQSDependencyError:
            skipped_xmss += 1
            continue
        if isinstance(loaded, PQHashStatefulSigPrivateKey):
            keys[algorithm] = loaded
    if skipped_xmss:
        logger.warning(
            "Skipped %d XMSS/XMSSMT key file(s) in %s because liboqs is not installed.",
            skipped_xmss,
            directory,
        )
    return keys


# ---------------------------------------------------------------------------
# Inspection
# ---------------------------------------------------------------------------


def get_pq_stateful_sig_index_from_sig(
    signature: bytes,
    key: PQHashStatefulSigPrivateKey | PQHashStatefulSigPublicKey,
    return_lms_index: bool = False,
) -> int:
    """Extract the index used by an XMSS, XMSSMT, or HSS/LMS signature.

    By default, HSS returns a hierarchy-wide index for keys with the same LMS tree
    height at every level, not just the leaf in the bottom tree. Set
    ``return_lms_index=True`` to return that bottom leaf instead. This flag has no
    effect for XMSS or XMSSMT. Use the hierarchy-wide index to track HSS reuse.

    This function does not verify the signature or establish which key made it.
    Verify the signature before recording its index as used.

    :raises ValueError: If the signature encoding cannot be parsed.
    :raises InvalidSignature: If the index or HSS hierarchy is inconsistent with the key.
    :raises NotImplementedError: If the key type is unsupported or a global HSS index
        is requested for a signature with different LMS tree heights.
    """
    if isinstance(key, PQHashStatefulSigPrivateKey):
        key = key.public_key()
    if isinstance(key, HSSPublicKey):
        return compute_hss_signature_index(signature, key, return_lms_index=return_lms_index)
    if isinstance(key, PQHashStatefulSigPublicKey):
        return key.get_leaf_index(signature)
    raise NotImplementedError(f"Unsupported key type for signature index extraction. Got: {type(key).__name__}")


def get_supported_pq_stfl_algorithms(
    family: Optional[str] = None,
) -> Union[Dict[str, List[str]], List[str]]:
    """Return supported stateful-hash algorithms.

    ``family=None`` → ``{"hss": [...], "xmss": [...], "xmssmt": [...]}``.
    """
    families = PQStatefulSigFactory.get_algorithms_by_family()
    if family is None:
        return families
    if family not in families:
        raise ValueError(f"Unknown family {family!r}. Valid families: {list(families)}")
    return families[family]


def get_supported_pq_algorithms(
    family: Optional[str] = None,
) -> Union[Dict[str, List[str]], List[str]]:
    """Return supported PQ signature + KEM algorithms (excluding stateful-hash).

    An algorithm that needs liboqs is listed only if the loaded liboqs has it.
    """
    families = {
        name: sorted(alg for alg in algorithms if not algorithm_needs_oqs(alg) or (OQS_AVAILABLE and liboqs_has(alg)))
        for name, algorithms in PQKeyFactory.get_algorithms_by_family().items()
    }
    if family is None:
        return families
    if family not in families:
        raise ValueError(f"Unknown family {family!r}. Valid families: {list(families)}")
    return families[family]


def get_key_name(key: Union[PrivateKey, PublicKey]) -> str:
    """Return the canonical algorithm name for ``key``."""
    if hasattr(key, "name"):
        return key.name  # type: ignore[union-attr]
    cls_name = key.__class__.__name__
    if cls_name in KEY_CLASS_MAPPING:
        return KEY_CLASS_MAPPING[cls_name]
    raise ValueError(f"Unknown key class: {cls_name!r}.")


def _public_key_der(key: PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _same_public_key(first: PublicKey, second: PublicKey) -> bool:
    if isinstance(first, DHKEMPublicKey) or isinstance(second, DHKEMPublicKey):
        # A standalone DH key and its KEM wrapper serialize to the same SPKI.
        if not isinstance(first, DHKEMPublicKey) or not isinstance(second, DHKEMPublicKey):
            return False
        if first.use_rfc9180 != second.use_rfc9180:
            return False
    if isinstance(first, CompositeSigPublicKey) and isinstance(second, CompositeSigPublicKey):
        # The OID can name another RSA padding for the same key.
        return first == second
    return _public_key_der(first) == _public_key_der(second)


def _same_key_material(first: PublicKey, second: PublicKey) -> bool:
    if isinstance(first, (RSAPublicKey, RSAEncapKey)) and isinstance(second, (RSAPublicKey, RSAEncapKey)):
        left = first.public_numbers if isinstance(first, RSAEncapKey) else first.public_numbers()
        right = second.public_numbers if isinstance(second, RSAEncapKey) else second.public_numbers()
        return left == right
    return _public_key_der(first) == _public_key_der(second)


def check_public_key_is_not_unique(first: PublicKey, second: PublicKey, *, strict: bool = True) -> bool:
    """Return whether the keys reuse public key material.

    With ``strict=False``, compare complete keys, including their algorithms.
    In strict mode, also detect either shared hybrid component. A component and
    its standalone key match even if RSA-KEM or DHKEM wraps one of them.
    """
    if not strict:
        return _same_public_key(first, second)
    left = (first.pq_key, first.trad_key) if isinstance(first, (HybridKEMPublicKey, HybridSigPublicKey)) else (first,)
    right = (
        (second.pq_key, second.trad_key) if isinstance(second, (HybridKEMPublicKey, HybridSigPublicKey)) else (second,)
    )
    return any(_same_key_material(a, b) for a in left for b in right)


def check_if_private_key_in_list(keys: Iterable[PrivateKey], key: PrivateKey) -> bool:
    """Detect reuse of ``key`` or one of its hybrid components without exporting private material."""
    candidate = key.public_key()
    return any(check_public_key_is_not_unique(existing.public_key(), candidate) for existing in keys)


# ---------------------------------------------------------------------------
# SPKI builders
# ---------------------------------------------------------------------------


def _is_private_key(key: object) -> bool:
    """Return True if ``key`` is a private key (has a ``public_key()`` method)."""
    return isinstance(
        key,
        (
            RSAPrivateKey,
            DHPrivateKey,
            DSAPrivateKey,
            ec.EllipticCurvePrivateKey,
            ed25519.Ed25519PrivateKey,
            ed448.Ed448PrivateKey,
            X25519PrivateKey,
            X448PrivateKey,
        ),
    ) or hasattr(key, "_export_private_key")


def _to_public_key(key: Union[PrivateKey, PublicKey]) -> PublicKey:
    """Reduce a private key to its public key; pass-through for public keys."""
    if _is_private_key(key) and hasattr(key, "public_key"):
        return key.public_key()  # type: ignore[union-attr,return-value]
    return key  # type: ignore[return-value]


def _prepare_rsa_pss_spki(
    key: RSAPublicKey,
    hash_alg: Optional[str] = None,
) -> rfc5280.SubjectPublicKeyInfo:
    """SPKI carrying an RSA-PSS-tagged ``algorithm`` and the RSA public key."""
    spki = rfc5280.SubjectPublicKeyInfo()
    der_data = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.PKCS1,
    )
    spki["subjectPublicKey"] = univ.BitString.fromOctetString(der_data)
    spki["algorithm"] = prepare_rsa_pss_alg_id(hash_alg or "sha256")
    return spki


def subject_public_key_info_from_pubkey(
    public_key: PublicKey,
    use_rsa_pss: bool = False,
    hash_alg: Optional[str] = None,
) -> rfc5280.SubjectPublicKeyInfo:
    """Convert ``public_key`` to an :class:`rfc5280.SubjectPublicKeyInfo`.

    :param public_key: The public key.
    :param use_rsa_pss: Whether to write the RSASSA-PSS OID for an RSA key or a composite signature key with an RSA
        half. Ignored for every other key.
    :param hash_alg: The hash of the RSASSA-PSS parameters (default ``"sha256"``) of an RSA key with ``use_rsa_pss``, or
        of the pre-hash OID of an ML-DSA or SLH-DSA key. Ignored for every other key but Falcon, which has none.
    :raises BadAlg: If an ML-DSA, SLH-DSA or Falcon key has no pre-hash OID for ``hash_alg``.
    :raises InvalidKeyCombination: If a composite signature key has no OID for the RSA padding, as ML-DSA-87 with RSA
        and PKCS #1 v1.5.
    :raises ValueError: If RSASSA-PSS is not defined for ``hash_alg``.
    """
    if isinstance(public_key, CompositeSigPublicKey):
        return public_key.to_spki(use_pss=use_rsa_pss)
    if isinstance(public_key, RSAPublicKey) and use_rsa_pss:
        return _prepare_rsa_pss_spki(public_key, hash_alg=hash_alg)

    oid = None
    if hash_alg is not None and isinstance(public_key, PQSignaturePublicKey):
        checked_hash = public_key.check_hash_alg(hash_alg.lower())
        if checked_hash is None:
            raise BadAlg(f"Hash {hash_alg!r} is not supported for {public_key.name}.")
        oid = PQ_NAME_2_OID.get(public_key.name + "-" + checked_hash)

    der_data = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki, rest = try_decode_pyasn1(der_data, rfc5280.SubjectPublicKeyInfo())
    if rest:
        raise BadAsn1Data("SubjectPublicKeyInfo")
    if oid is not None:
        spki["algorithm"]["algorithm"] = oid
    return spki


_KGA_KEY_NAMES_2_OID = {
    "rsa": univ.ObjectIdentifier("1.2.840.113549.1.1.1"),
    "dsa": univ.ObjectIdentifier("1.2.840.10040.4.1"),
    "ecc": rfc5480.id_ecPublicKey,
    "rsa-kem": id_rsa_kem_spki,
    "rsa_kem": id_rsa_kem_spki,
}


def _prepare_spki_for_kga(
    key: Optional[Union[PrivateKey, PublicKey]],
    key_name: Optional[str],
    use_pss: bool,
    add_null: bool,
    add_params_rand_bytes: bool,
) -> rfc5280.SubjectPublicKeyInfo:
    """Produce an empty-key SPKI (KGA mode).

    An EC algorithm keeps the curve of ``key``; without an EC key, ``key_name="ecc"`` stands for P-256.
    """
    if add_null and add_params_rand_bytes:
        raise ValueError("Either `add_null` or `add_params_rand_bytes` can be set, not both.")
    spki = rfc5280.SubjectPublicKeyInfo()
    spki["subjectPublicKey"] = univ.BitString("")
    if key is not None:
        key = _to_public_key(key)
        is_ec = isinstance(key, DHKEMPublicKey) and key.get_oid() == rfc5480.id_ecPublicKey
        if key_name == "ecc" and (is_ec or isinstance(key, EllipticCurvePublicKey)):
            key_name = None  # the key says the same and names its curve
    if key_name and key_name in _KGA_KEY_NAMES_2_OID:
        spki["algorithm"]["algorithm"] = _KGA_KEY_NAMES_2_OID[key_name]
        if key_name == "ecc":
            ec_params = rfc5480.ECParameters()
            ec_params["namedCurve"] = rfc5480.secp256r1
            spki["algorithm"]["parameters"] = univ.Any(encode_to_der(ec_params))
    elif key is not None:
        key_alg_id = subject_public_key_info_from_pubkey(public_key=key, use_rsa_pss=use_pss)["algorithm"]
        spki["algorithm"]["algorithm"] = key_alg_id["algorithm"]
        if key_alg_id["algorithm"] == rfc5480.id_ecPublicKey:
            # RFC 5480 Section 2.1.1: the parameters MUST always be present.
            spki["algorithm"]["parameters"] = key_alg_id["parameters"]
    if add_null:
        spki["algorithm"]["parameters"] = univ.Null("")
    if add_params_rand_bytes:
        spki["algorithm"]["parameters"] = univ.BitString.fromOctetString(os.urandom(16))
    return spki


def prepare_subject_public_key_info(
    key: Optional[Union[PrivateKey, PublicKey]] = None,
    *,
    for_kga: bool = False,
    key_name: Optional[str] = None,
    use_rsa_pss: bool = False,
    hash_alg: Optional[str] = None,
    invalid_key_size: bool = False,
    add_params_rand_bytes: bool = False,
    add_null: bool = False,
) -> rfc5280.SubjectPublicKeyInfo:
    """Prepare a :class:`SubjectPublicKeyInfo` for a Certificate / CSR / CertTemplate."""
    if key is None and not for_kga:
        raise ValueError("Either a `key` must be provided or `for_kga` must be True.")
    if add_null and add_params_rand_bytes:
        raise ValueError("Either `add_null` or `add_params_rand_bytes` can be set, not both.")

    if isinstance(key, AbstractCompositePrivateKey) and not for_kga:
        public_key_obj = key.public_key()
        pub_bytes = public_key_obj.public_bytes_raw()
        spki = rfc5280.SubjectPublicKeyInfo()
        if invalid_key_size:
            pub_bytes = pub_bytes + b"\x00"
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(pub_bytes)
        if isinstance(key, CompositeSigPrivateKey):
            oid = key.get_oid(use_pss=use_rsa_pss)
        else:
            oid = key.get_oid()
        spki["algorithm"]["algorithm"] = oid
        if add_null:
            spki["algorithm"]["parameters"] = univ.Null("")
        if add_params_rand_bytes:
            spki["algorithm"]["parameters"] = univ.BitString.fromOctetString(os.urandom(16))
        return spki

    if key is not None:
        key = _to_public_key(key)

    if for_kga:
        return _prepare_spki_for_kga(
            key=key,
            key_name=key_name,
            use_pss=use_rsa_pss,
            add_null=add_null,
            add_params_rand_bytes=add_params_rand_bytes,
        )

    if key_name in {"rsa-kem", "rsa_kem"}:
        if not isinstance(key, RSAPublicKey):
            raise BadAlg("`key_name='rsa-kem'` requires an RSA public key.")
        rsa_kem_pub = RSAEncapKey(key)
        spki = rfc5280.SubjectPublicKeyInfo()
        spki["algorithm"]["algorithm"] = rsa_kem_pub.get_oid()
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(rsa_kem_pub.encode())
    elif isinstance(key, RSAPublicKey) and use_rsa_pss:
        spki = _prepare_rsa_pss_spki(key, hash_alg=hash_alg)
    else:
        spki = subject_public_key_info_from_pubkey(
            public_key=key,  # type: ignore[arg-type]
            use_rsa_pss=use_rsa_pss,
            hash_alg=hash_alg,
        )

    if invalid_key_size:
        tmp = spki["subjectPublicKey"].asOctets() + b"\x00\x00"
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(tmp)
    if add_params_rand_bytes:
        spki["algorithm"]["parameters"] = univ.BitString.fromOctetString(os.urandom(16))
    if add_null:
        spki["algorithm"]["parameters"] = univ.Null("")
    return spki


# Short alias.
prepare_spki = prepare_subject_public_key_info


# ---------------------------------------------------------------------------
# Negative-test helper
# ---------------------------------------------------------------------------


def manipulate_sig_based_on_key(
    data: bytes,
    key: Optional[Union[PrivateKey, PublicKey]] = None,
) -> bytes:
    """Mutate ``data`` so it no longer verifies under ``key``.

    Friendly entry point for negative tests:

    * Stateful-hash keys (HSS / XMSS / XMSSMT) → mutate the signature
      payload after the LMS leaf-index prefix. For HSS this targets the
      LMOTS portion only, leaving the auth-path intact.
    * Anything else, or ``key=None`` → flip the first byte of ``data``.

    :returns: The mutated bytes (same length as the input).
    """
    if key is None:
        return manipulate_first_byte(data)
    if isinstance(key, PQHashStatefulSigPrivateKey):
        return _manipulate_pq_stateful_signature_bytes(data, key, manipulate_sig=True)
    return manipulate_first_byte(data)


def _manipulate_pq_stateful_signature_bytes(
    data: bytes,
    key: PQHashStatefulSigPrivateKey,
    manipulate_sig: bool = True,
    index: Optional[int] = None,
) -> bytes:
    """Mutate a stateful-hash signature (XMSS / XMSSMT / HSS) for negative tests."""
    index_start = 0
    alg_details: Optional[Dict[str, Any]] = None
    if isinstance(key, XMSSPrivateKey):
        index_length = 4
    elif isinstance(key, XMSSMTPrivateKey):
        index_length = math.ceil(key.tree_height / 8)
    elif isinstance(key, HSSPrivateKey):
        index_length = 4
        alg_details = HSS_ALGORITHM_DETAILS.get(key.name)
        if alg_details is None:
            raise ValueError(f"Unsupported HSS algorithm for manipulation: {key.name}")
        if key.levels < 1:
            raise ValueError("HSS keys must declare at least one LMS level.")
        header_length = 4
        per_level_span = alg_details["lms_signature_length"] + alg_details["lms_public_key_length"]
        index_start = header_length + max(0, key.levels - 1) * per_level_span
    else:
        raise NotImplementedError("Stateful-signature manipulation is only implemented for XMSS, XMSSMT, and HSS keys.")

    signature_start = index_start + index_length
    if len(data) < signature_start:
        raise ValueError("Signature data is too short to contain the LMS leaf-index prefix.")

    if manipulate_sig:
        if len(data) == signature_start:
            raise ValueError("No signature payload available after the index prefix to manipulate.")
        suffix = _mutate_stateful_payload(key, data[signature_start:])
        return data[:signature_start] + suffix

    if index is None:
        index = _default_lms_max_sig_size(key, alg_details)
    if index < 0:
        raise ValueError("The signature index must be non-negative.")
    max_value = (1 << (index_length * 8)) - 1
    if index > max_value:
        raise ValueError(f"index={index} does not fit in {index_length} bytes.")
    index_bytes = index.to_bytes(index_length, "little")
    return data[:index_start] + index_bytes + data[signature_start:]


def _default_lms_max_sig_size(
    key: PQHashStatefulSigPrivateKey,
    details: Optional[Dict[str, Any]] = None,
) -> int:
    if isinstance(key, HSSPrivateKey):
        info = details or HSS_ALGORITHM_DETAILS.get(key.name)
        if info is None:
            raise ValueError(f"Unsupported HSS algorithm for manipulation: {key.name}")
        return info["max_per_tree"]
    return key.max_sig_size


def _mutate_stateful_payload(
    key: PQHashStatefulSigPrivateKey,
    payload: bytes,
) -> bytes:
    if isinstance(key, HSSPrivateKey):
        return _mutate_hss_lms_signature(key, payload)
    return manipulate_first_byte(payload)


def _mutate_hss_lms_signature(key: HSSPrivateKey, payload: bytes) -> bytes:
    details = HSS_ALGORITHM_DETAILS.get(key.name)
    if details is None:
        raise ValueError(f"Unsupported HSS algorithm for manipulation: {key.name}")
    lmots_length = details["lmots_signature_length"]
    if len(payload) < lmots_length:
        raise ValueError("Signature payload is too short to contain the LMOTS portion.")
    return manipulate_first_byte(payload[:lmots_length]) + payload[lmots_length:]


def _get_index(
    key: Union[XMSSPrivateKey, XMSSMTPrivateKey],
    last_index: bool,
    index: Optional[int],
) -> Tuple[bytes, int]:
    """Compute serialized index bytes and their byte-length for XMSS / XMSSMT."""
    if not isinstance(key, (XMSSPrivateKey, XMSSMTPrivateKey)):
        raise NotImplementedError("Index manipulation is only implemented for XMSS and XMSSMT keys.")
    length = 4 if isinstance(key, XMSSPrivateKey) else math.ceil(key.tree_height / 8)
    if index is not None and last_index:
        index_bytes = (key.max_sig_size - 1).to_bytes(length, "big")
    elif index is not None:
        index_bytes = index.to_bytes(length, "big")
    else:
        index_bytes = key.max_sig_size.to_bytes(length, "big")
    return index_bytes, length


def modify_pq_stateful_sig_private_key(
    key: PQHashStatefulSigPrivateKey,
    last_index: bool = False,
    index: Optional[int] = None,
    used_index: bool = False,
) -> PQHashStatefulSigPrivateKey:
    """Rewrite a stateful key's internal counter for negative / exhaustion tests.

    :param key: The stateful-hash private key to modify.
    :param last_index: Set the counter to ``max_sig_size - 1`` (one sign left).
    :param index: Set the counter to this exact value.
    :param used_index: Restore the key to the state saved at position ``index``
        inside ``key.used_keys`` (default: last saved state).
    """
    index = int(index) if index is not None else None
    if used_index:
        if index is not None and len(key.used_keys) < index:
            raise ValueError(f"index {index} exceeds used_keys length {len(key.used_keys)} for {key.name}")
        slot = index if index is not None else -1
        return key.from_private_bytes(key.used_keys[slot])

    if isinstance(key, (XMSSPrivateKey, XMSSMTPrivateKey)):
        private_bytes = key.private_bytes_raw()
        index_bytes, length = _get_index(key, last_index, index)
        key_bytes = private_bytes[:4] + index_bytes + private_bytes[4 + length :]
        public_key_bytes = key.public_key().public_bytes_raw()
        if isinstance(key, XMSSPrivateKey):
            return XMSSPrivateKey(alg_name=key.name, private_bytes=key_bytes, public_key=public_key_bytes)
        return XMSSMTPrivateKey(alg_name=key.name, private_bytes=key_bytes, public_key=public_key_bytes)

    if isinstance(key, HSSPrivateKey):
        modified_key = HSSPrivateKey.from_private_bytes(key.private_bytes_raw())
        hss = modified_key._hss
        if hss is None:
            raise ValueError("HSS private key is not properly initialized.")
        if index is not None and last_index:
            target = hss.maxSignatures() - 1
        elif index is not None:
            target = index
        else:
            target = hss.maxSignatures()
        if target >= hss.maxSignatures():
            for level_key in hss.prv:
                level_key.q = level_key.maxSignatures()
        elif hss.levels > 0 and hss.prv:
            hss.prv[0].q = target
        return HSSPrivateKey.from_private_bytes(hss.serialize())

    raise NotImplementedError(f"modify_pq_stateful_sig_private_key: unsupported key type {type(key).__name__}")


# Suppress unused-import noise (TypeVar / Tuple kept for downstream callers).
_ = (TypeVar, Tuple, SIG_ALG_OID_2_PARAMETERS_SPEC)


__all__ = [
    # Lifecycle
    "generate_key",
    "generate_key_based_on_alg_id",
    "save_key",
    "load_private_key_from_file",
    "load_public_key_from_file",
    "load_pq_stfl_keys_from_dir",
    # Inspection
    "get_supported_pq_algorithms",
    "get_supported_pq_stfl_algorithms",
    "get_key_name",
    # SPKI
    "prepare_spki",
    "prepare_subject_public_key_info",
    "subject_public_key_info_from_pubkey",
    # AlgorithmIdentifier helpers
    "validate_sig_alg_id",
    "check_consistency_sig_alg_id_and_spki",
    "prepare_alg_id",
    "prepare_hash_alg_id",
    "prepare_mgf1_alg_id",
    "prepare_rsa_pss_alg_id",
    "prepare_rsa_oaep_alg_id",
    "prepare_sig_alg_id",
    "decode_alg_id_parameters",
    # Negative-test helpers
    "manipulate_sig_based_on_key",
    "modify_pq_stateful_sig_private_key",
    # Loading
    "load_private_key_from_one_asym_key",
    "load_public_key_from_spki",
    "is_public_key_oid",
]

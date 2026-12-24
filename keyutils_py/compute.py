# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Cryptographic computations: sign, verify, encapsulate, decapsulate, ECDH.

Top-level entry points:

* :func:`sign_data` / :func:`verify_signature` — algorithm-by-key dispatch.
* :func:`sign_with_alg_id` / :func:`verify_signature_with_alg_id` — driven
  by an :class:`AlgorithmIdentifier`.
* :func:`sign_data_rsa_pss`, :func:`verify_rsassa_pss_from_alg_id`,
  :func:`verify_rsassa_pss_shake` — RSASSA-PSS variants.
* :func:`compute_encaps` / :func:`compute_decaps` — KEM operations across
  PQ, hybrid, RSA-KEM, and DHKEM keys.
* :func:`kem_alg_id`, :func:`encaps_with_alg_id`, :func:`decaps_with_alg_id`
  — KEM operations driven by an :class:`AlgorithmIdentifier`.
* :func:`compute_ecdh` — accepts a :class:`CMPCertificate` or an ECDH
  public key. Supports cofactor multiplication for EC curves.
"""

from __future__ import annotations

import logging
from typing import Any, Optional, Tuple, Union, get_args

from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, x448, x25519
from pyasn1.codec.der import encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5990, rfc8017, rfc9480, rfc9481

from keyutils_py.data_objects import FixedSHAKE128, FixedSHAKE256
from keyutils_py.exceptions import (
    BadAlg,
    BadAsn1Data,
    BadDataFormat,
    BadSigAlgID,
    BadSigAlgIDParams,
    InvalidKeyCombination,
    InvalidKeyData,
)
from keyutils_py.factories.trad_factory import TradKeyFactory
from keyutils_py.keys.abstract_pq import (
    PQKEMPrivateKey,
    PQKEMPublicKey,
    PQSignaturePrivateKey,
    PQSignaturePublicKey,
)
from keyutils_py.keys.abstract_stateful_hash_sig import (
    PQHashStatefulSigPrivateKey,
    PQHashStatefulSigPublicKey,
)
from keyutils_py.keys.abstract_wrapper_keys import (
    AbstractHybridRawPrivateKey,
    AbstractHybridRawPublicKey,
    HybridSigPrivateKey,
    HybridSigPublicKey,
    KEMPrivateKey,
    KEMPublicKey,
)
from keyutils_py.keys.composite_kem import CompositeKEMPrivateKey, CompositeKEMPublicKey
from keyutils_py.keys.composite_sig import CompositeSigPublicKey
from keyutils_py.keys.sig_keys import MLDSAPublicKey
from keyutils_py.keys.trad_kem_keys import DHKEMPublicKey, RSADecapKey, RSAEncapKey
from keyutils_py.oids import (
    _HASH_OID_2_NAME,
    COMPOSITE_SIG_OID_TO_NAME,
    CURVE_2_COFACTORS,
    DSA_OID_2_NAME,
    ECDSA_OID_2_NAME,
    KEM_OID_2_NAME,
    PQ_SIG_OID_2_NAME,
    PQ_SIG_PRE_HASH_OID_2_NAME,
    PQ_STATEFUL_HASH_SIG_OID_2_NAME,
    RSA_OID_2_NAME,
    RSASSA_PSS_OID_2_NAME,
    SIG_ALG_OID_2_PARAMETERS_SPEC,
    TRAD_SIG_OID_2_NAME,
    get_hash_from_oid,
    hash_name_to_instance,
    may_return_oid_to_name,
)
from keyutils_py.types import DSAPrivateKey, DSAPublicKey, ECDHPrivateKey, ECDHPublicKey, SignKey, VerifyKey
from keyutils_py.utils import (
    NOT_IMPLEMENTED_HINT,
    encode_to_der,
    require_oqs_if_needed,
    try_decode_pyasn1,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Signature parameter validation (catalog-driven, exposed via keyutils.validate_sig_alg_id)
# ---------------------------------------------------------------------------


def _is_parameters_null(params_field) -> bool:
    """Return True if the AlgorithmIdentifier ``parameters`` field carries ASN.1 NULL."""
    if not params_field.isValue:
        return False
    if isinstance(params_field, univ.Null):
        return True
    if hasattr(params_field, "asOctets"):
        return params_field.asOctets() == b"\x05\x00"
    return False


def _validate_sig_alg_id(alg_id: rfc9480.AlgorithmIdentifier) -> None:
    """Catalog-driven validator; called by :func:`keyutils.validate_sig_alg_id`."""
    from keyutils_py.enums import SigAlgParametersSpec  # local import to keep enum module light

    oid = alg_id["algorithm"]
    spec = SIG_ALG_OID_2_PARAMETERS_SPEC.get(oid)
    if spec is None:
        raise BadAlg(f"Unsupported signature AlgorithmIdentifier OID: {oid}.")

    has_value = alg_id["parameters"].isValue

    if spec is SigAlgParametersSpec.MUST_BE_ABSENT:
        if has_value:
            raise BadSigAlgIDParams(
                f"AlgorithmIdentifier `parameters` must be absent for {oid}; got {alg_id['parameters'].prettyPrint()}"
            )
        return
    if spec is SigAlgParametersSpec.MUST_BE_NULL:
        if not _is_parameters_null(alg_id["parameters"]):
            raise BadSigAlgIDParams(
                f"AlgorithmIdentifier `parameters` must be NULL for {oid}; "
                f"got {alg_id['parameters'].prettyPrint() if has_value else '<absent>'}"
            )
        return
    if spec is SigAlgParametersSpec.MUST_BE_RSASSA_PSS_PARAMS:
        if not has_value:
            raise BadSigAlgIDParams(f"RSASSA-PSS requires `parameters` to be present (OID {oid}).")
        if not isinstance(alg_id["parameters"], rfc4055.RSASSA_PSS_params):
            try:
                try_decode_pyasn1(alg_id["parameters"], rfc4055.RSASSA_PSS_params())
            except Exception as exc:
                raise BadSigAlgIDParams(f"RSASSA-PSS `parameters` is not a valid RSASSA-PSS-params: {exc}") from exc
        return
    raise NotImplementedError(f"Unsupported SigAlgParametersSpec: {spec!r}")


# ---------------------------------------------------------------------------
# RSA-PSS sign / verify
# ---------------------------------------------------------------------------


def sign_data_rsa_pss(
    private_key: rsa.RSAPrivateKey,
    data: bytes,
    hash_alg: Optional[str] = None,
    salt_length: Optional[int] = None,
    second_hash_alg: Optional[str] = None,
) -> bytes:
    """Sign ``data`` with RSASSA-PSS (SHA-* via cryptography, SHAKE via PyCryptodome)."""
    if hash_alg in {"shake128", "shake256"}:
        return _sign_data_rsa_pss_shake(private_key, data, hash_alg, salt_length)

    hash_alg = hash_alg or "sha256"
    hash_algorithm = hash_name_to_instance(hash_alg)
    second_hash_algorithm = hash_name_to_instance(second_hash_alg) if second_hash_alg else hash_algorithm
    pss_padding = padding.PSS(
        mgf=padding.MGF1(hash_algorithm),
        salt_length=salt_length or hash_algorithm.digest_size,
    )
    return private_key.sign(data=data, padding=pss_padding, algorithm=second_hash_algorithm)


def _sign_data_rsa_pss_shake(
    private_key: rsa.RSAPrivateKey,
    data: bytes,
    hash_alg: Optional[str] = None,
    salt_length: Optional[int] = None,
) -> bytes:
    """Sign with RSASSA-PSS-SHAKE128 / SHAKE256 via PyCryptodome."""
    if hash_alg is None:
        hash_alg = "shake256"
    if hash_alg not in {"shake128", "shake256"}:
        raise ValueError(f"Unsupported hash for SHAKE-PSS: {hash_alg!r}.")

    hash_for_signing = FixedSHAKE128.new(data) if hash_alg == "shake128" else FixedSHAKE256.new(data)

    pem_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if salt_length is None:
        salt_length = hash_for_signing.digest_size

    pycrypto_key = RSA.import_key(pem_data)
    signer = pss.new(pycrypto_key, salt_bytes=salt_length)
    signature = signer.sign(hash_for_signing)  # type: ignore[arg-type]
    logger.debug("RSA-PSS-%s Signature: %s", hash_alg, signature.hex())
    return signature


def verify_rsassa_pss_from_alg_id(
    public_key: rsa.RSAPublicKey,
    data: bytes,
    signature: bytes,
    alg_id: rfc9480.AlgorithmIdentifier,
) -> None:
    """Verify an RSASSA-PSS signature using the parameters carried in ``alg_id``."""
    oid = alg_id["algorithm"]
    if oid in (rfc9481.id_RSASSA_PSS_SHAKE128, rfc9481.id_RSASSA_PSS_SHAKE256):
        verify_rsassa_pss_shake(public_key, data, signature, alg_id)
        return

    if oid != rfc9481.id_RSASSA_PSS:
        raise BadAlg(f"Unsupported RSASSA-PSS OID: {oid}.")

    if not alg_id["parameters"].isValue:
        raise BadSigAlgIDParams("RSASSA-PSS requires `parameters` to be present.")

    if isinstance(alg_id["parameters"], rfc4055.RSASSA_PSS_params):
        params = alg_id["parameters"]
    else:
        params, _ = try_decode_pyasn1(alg_id["parameters"], rfc4055.RSASSA_PSS_params())

    salt_length = int(params["saltLength"])
    hash_alg = get_hash_from_oid(params["hashAlgorithm"]["algorithm"])
    if hash_alg is None:
        raise BadSigAlgIDParams("Unrecognised hash algorithm in RSASSA-PSS parameters.")
    hash_algorithm = hash_name_to_instance(hash_alg)

    mgf_oid = params["maskGenAlgorithm"]["algorithm"]
    if mgf_oid != rfc8017.id_mgf1:
        raise BadSigAlgIDParams(f"`maskGenAlgorithm` must be MGF1, got {mgf_oid}.")

    mgf_params_field = params["maskGenAlgorithm"]["parameters"]
    if isinstance(mgf_params_field, rfc9480.AlgorithmIdentifier):
        mgf = mgf_params_field
    else:
        mgf, _ = try_decode_pyasn1(mgf_params_field, rfc9480.AlgorithmIdentifier())

    if mgf["algorithm"] != params["hashAlgorithm"]["algorithm"]:
        raise BadSigAlgIDParams("MGF1 hash and `hashAlgorithm` must match.")

    public_key.verify(
        signature=signature,
        data=data,
        padding=padding.PSS(
            mgf=padding.MGF1(algorithm=hash_algorithm),
            salt_length=salt_length or hash_algorithm.digest_size,
        ),
        algorithm=hash_algorithm,
    )


def verify_rsassa_pss_shake(
    public_key: rsa.RSAPublicKey,
    data: bytes,
    signature: bytes,
    alg_id: rfc9480.AlgorithmIdentifier,
    salt_length: Optional[int] = None,
) -> None:
    """Verify RSASSA-PSS-SHAKE128 / SHAKE256 via PyCryptodome (RFC 9481 §3.2.3)."""
    if alg_id["parameters"].isValue:
        raise BadDataFormat("RSASSA-PSS-SHAKE: `parameters` must be absent.")

    if alg_id["algorithm"] == rfc9481.id_RSASSA_PSS_SHAKE128:
        hash_for_verifying = FixedSHAKE128.new(data)
    elif alg_id["algorithm"] == rfc9481.id_RSASSA_PSS_SHAKE256:
        hash_for_verifying = FixedSHAKE256.new(data)
    else:
        raise BadAlg(f"Unsupported SHAKE-PSS OID: {alg_id['algorithm']}.")

    n, e = public_key.public_numbers().n, public_key.public_numbers().e
    pub_key_tmp = RSA.construct((n, e))
    if salt_length is None:
        salt_length = hash_for_verifying.digest_size

    verifier = pss.new(pub_key_tmp, salt_bytes=salt_length)
    try:
        verifier.verify(hash_for_verifying, signature)  # type: ignore[arg-type]
    except ValueError as err:
        raise InvalidSignature("Signature verification failed for RSASSA-PSS-SHAKE.") from err


# ---------------------------------------------------------------------------
# sign_data / verify_signature
# ---------------------------------------------------------------------------


def sign_data(data: bytes, key: SignKey, **kwargs) -> bytes:
    """Sign ``data`` with a signature private key.

    Dispatches on the type of ``key``:

    * Stateful-hash keys (HSS / XMSS / XMSSMT) sign the message bytes directly.
    * PQ signatures (ML-DSA / SLH-DSA / Falcon) honour the ``hash_alg`` and
      ``ctx`` keyword arguments.
    * Composite-sig (hybrid) keys delegate to :meth:`CompositeSigPrivateKey.sign`.
    * :class:`rsa.RSAPrivateKey` with ``use_rsa_pss=True`` uses RSASSA-PSS padding
      (``hash_alg``, ``salt_length`` and ``second_hash_alg`` are forwarded).
    * :class:`ec.EllipticCurvePrivateKey` produces an ECDSA signature; the digest
      defaults to ``sha256`` and may be overridden via ``hash_alg``.
    * Ed25519 / Ed448 keys sign the message directly (no ``hash_alg``).
    * :class:`DSAPrivateKey` produces a DSA signature; the digest defaults to
      ``sha256`` and may be overridden via ``hash_alg``.

    :param data: The message bytes to sign.
    :param key: The signature private key selecting the algorithm.
    :param kwargs: Algorithm-specific options: ``hash_alg``, ``ctx``,
        ``use_rsa_pss``, ``salt_length`` and ``second_hash_alg``.
    :raises NotImplementedError: If ``key`` is not a supported signature key type.
    """
    if isinstance(key, PQHashStatefulSigPrivateKey):
        require_oqs_if_needed(key.name)
        return key.sign(data)
    if isinstance(key, HybridSigPrivateKey):
        return key.sign(data, **kwargs)
    if isinstance(key, PQSignaturePrivateKey):
        require_oqs_if_needed(key.name)
        hash_alg = key.check_hash_alg(kwargs.get("hash_alg"))
        ctx = kwargs.get("ctx", b"")
        return key.sign(data, hash_alg=hash_alg, ctx=ctx)
    if isinstance(key, rsa.RSAPrivateKey) and kwargs.get("use_rsa_pss"):
        return sign_data_rsa_pss(
            private_key=key,
            data=data,
            hash_alg=kwargs.get("hash_alg"),
            salt_length=kwargs.get("salt_length"),
            second_hash_alg=kwargs.get("second_hash_alg"),
        )
    if isinstance(key, ec.EllipticCurvePrivateKey):
        hash_alg = kwargs.get("hash_alg") or "sha256"
        return key.sign(data, ec.ECDSA(hash_name_to_instance(hash_alg)))
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return key.sign(data)
    if isinstance(key, DSAPrivateKey):
        return key.sign(data, kwargs.get("hash_alg") or "sha256")
    raise NotImplementedError(f"{type(key).__name__}: {NOT_IMPLEMENTED_HINT}")


def verify_signature(public_key: VerifyKey, signature: bytes, data: bytes, **kwargs) -> None:
    """Verify ``signature`` over ``data`` with a signature public key.

    The verification counterpart of :func:`sign_data`, dispatching on the type
    of ``public_key``:

    * PQ signatures honour the ``hash_alg``, ``ctx`` and ``use_pre_hash`` options.
    * :class:`ec.EllipticCurvePublicKey` verifies an ECDSA signature; the digest
      defaults to ``sha256`` and may be overridden via ``hash_alg``.
    * Ed25519 / Ed448 keys verify the message directly.
    * :class:`DSAPublicKey` verifies a DSA signature; the digest defaults to
      ``sha256`` and may be overridden via ``hash_alg``.

    :param public_key: The signature public key selecting the algorithm.
    :param signature: The signature bytes to check.
    :param data: The message bytes the signature is over.
    :param kwargs: Algorithm-specific options: ``hash_alg``, ``ctx`` and
        ``use_pre_hash``.
    :raises cryptography.exceptions.InvalidSignature: If the signature does not verify.
    :raises NotImplementedError: If ``public_key`` is not a supported signature key type.
    """
    if isinstance(public_key, PQHashStatefulSigPublicKey):
        require_oqs_if_needed(public_key.name)
        public_key.verify(data=data, signature=signature)
        return
    if isinstance(public_key, HybridSigPublicKey):
        public_key.verify(signature=signature, data=data, **kwargs)
        return
    if isinstance(public_key, PQSignaturePublicKey):
        require_oqs_if_needed(public_key.name)
        hash_alg = public_key.check_hash_alg(kwargs.get("hash_alg"))
        public_key.verify(
            signature=signature,
            data=data,
            hash_alg=hash_alg,
            is_prehashed=kwargs.get("use_pre_hash", False),
            ctx=kwargs.get("ctx", b""),
        )
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        hash_alg = kwargs.get("hash_alg") or "sha256"
        public_key.verify(signature, data, ec.ECDSA(hash_name_to_instance(hash_alg)))
        return
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        public_key.verify(signature, data)
        return
    if isinstance(public_key, DSAPublicKey):
        public_key.verify(signature, data, kwargs.get("hash_alg") or "sha256")
        return
    raise NotImplementedError(f"{type(public_key).__name__}: {NOT_IMPLEMENTED_HINT}")


# ---------------------------------------------------------------------------
# sign_with_alg_id / verify_signature_with_alg_id
# ---------------------------------------------------------------------------


def _resolve_sig_alg_name(alg_id: rfc9480.AlgorithmIdentifier) -> str:
    """Return the registered name for ``alg_id`` (validates first)."""
    _validate_sig_alg_id(alg_id)
    oid = alg_id["algorithm"]
    if oid in PQ_STATEFUL_HASH_SIG_OID_2_NAME:
        return PQ_STATEFUL_HASH_SIG_OID_2_NAME[oid]
    if oid in PQ_SIG_OID_2_NAME:
        return PQ_SIG_OID_2_NAME[oid]
    if oid in PQ_SIG_PRE_HASH_OID_2_NAME:
        return PQ_SIG_PRE_HASH_OID_2_NAME[oid]
    if oid in COMPOSITE_SIG_OID_TO_NAME:
        return COMPOSITE_SIG_OID_TO_NAME[oid]
    if oid in TRAD_SIG_OID_2_NAME:
        return TRAD_SIG_OID_2_NAME[oid]
    raise BadAlg(f"Unsupported signature AlgorithmIdentifier: {may_return_oid_to_name(oid)}.")


def _check_composite_sig_oid(oid: univ.ObjectIdentifier, key: Union[HybridSigPrivateKey, HybridSigPublicKey]) -> bool:
    """Return whether ``oid`` selects RSASSA-PSS for the composite signature key ``key``.

    :raises BadSigAlgID: If ``oid`` is not an OID of the key's composite combination.
    """
    name = COMPOSITE_SIG_OID_TO_NAME.get(oid)
    if name is not None:
        use_pss = name.endswith("-pss")
        try:
            if key.get_oid(use_pss=use_pss) == oid:  # type: ignore[union-attr]
                return use_pss
        except InvalidKeyCombination:
            pass
    raise BadSigAlgID(
        f"The AlgorithmIdentifier {may_return_oid_to_name(oid)} does not belong to the composite signature key."
    )


def _check_pq_sig_oid(
    oid: univ.ObjectIdentifier,
    key: Union[PQSignaturePrivateKey, PQSignaturePublicKey, PQHashStatefulSigPrivateKey, PQHashStatefulSigPublicKey],
) -> Optional[str]:
    """Return the hash algorithm of the pre-hash mode that ``oid`` selects for ``key``, or None for the pure mode.

    :raises BadSigAlgID: If ``oid`` is not an OID of the key's algorithm and parameter set.
    """
    if oid == key.get_oid():
        return None
    # For example "ml-dsa-44-sha512": the name of the key, then the hash algorithm.
    key_name, _, hash_alg = PQ_SIG_PRE_HASH_OID_2_NAME.get(oid, "").rpartition("-")
    if key_name == key.name:
        return hash_alg
    raise BadSigAlgID(f"AlgorithmIdentifier {may_return_oid_to_name(oid)} does not match the {key.name} key.")


def _check_eddsa_oid_matches_key(oid: univ.ObjectIdentifier, key: Any) -> None:
    """Ensure an EdDSA ``alg_id`` OID matches the specific Ed key variant.

    :raises BadSigAlgID: if the OID is not the exact Ed25519/Ed448 OID for ``key``.
    """
    is_ed25519 = isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey))
    expected = rfc9481.id_Ed25519 if is_ed25519 else rfc9481.id_Ed448
    if oid != expected:
        raise BadSigAlgID(
            f"AlgorithmIdentifier {may_return_oid_to_name(oid)} does not match the {type(key).__name__} EdDSA key."
        )


# Runtime ``isinstance`` tuples derived from the SignKey / VerifyKey unions, so the
# accepted key types stay a single source of truth (see ``keyutils_py.types``).
_AllSigPriv = get_args(SignKey)
_AllSigPub = get_args(VerifyKey)


def sign_with_alg_id(key: SignKey, alg_id: rfc9480.AlgorithmIdentifier, data: bytes) -> bytes:
    """Sign ``data`` using the algorithm described by ``alg_id``.

    The OID in ``alg_id`` is validated and matched against ``key``: each key
    family (RSA-PKCS#1-v1.5, RSASSA-PSS, DSA, ECDSA, EdDSA, PQ, stateful-hash and
    composite) only accepts an algorithm identifier from its own family, so a key
    paired with a foreign OID is rejected rather than silently mis-signed. For DSA,
    only ``id-dsa-with-sha256`` is supported.

    :param key: The signature private key. Must match the ``alg_id`` family.
    :param alg_id: The :class:`AlgorithmIdentifier` selecting the algorithm
        (and, for RSASSA-PSS, carrying its parameters).
    :param data: The message bytes to sign.
    :raises BadAlg: If the OID is not a supported signature OID or ``key`` is not a signature private key.
    :raises BadSigAlgID: If ``key`` does not match the algorithm identifier
        (including a RSASSA-PSS ``alg_id`` paired with a non-RSA key).
    :raises BadSigAlgIDParams: If the ``alg_id`` parameters are invalid for the OID.
    """
    name = _resolve_sig_alg_name(alg_id)
    if not isinstance(key, _AllSigPriv):
        raise BadAlg(f"Key is not a signature private key (got {type(key).__name__}).")
    oid = alg_id["algorithm"]
    if isinstance(key, DSAPrivateKey):
        if oid not in DSA_OID_2_NAME:
            raise BadSigAlgID(f"AlgorithmIdentifier {may_return_oid_to_name(oid)} is not a DSA signature OID.")
        hash_alg = DSA_OID_2_NAME[oid].split("-", 1)[1]
        return key.sign(data, hash_alg)
    if oid in DSA_OID_2_NAME:
        raise BadSigAlgID(f"DSA alg_id requires a DSA private key (got {type(key).__name__}).")

    if oid in RSASSA_PSS_OID_2_NAME:
        if not isinstance(key, rsa.RSAPrivateKey):
            raise BadSigAlgID(f"RSASSA-PSS alg_id requires an RSA private key (got {type(key).__name__}).")
        if oid == rfc9481.id_RSASSA_PSS_SHAKE128:
            return sign_data_rsa_pss(key, data, hash_alg="shake128")
        if oid == rfc9481.id_RSASSA_PSS_SHAKE256:
            return sign_data_rsa_pss(key, data, hash_alg="shake256")
        params_field = alg_id["parameters"]
        if isinstance(params_field, rfc4055.RSASSA_PSS_params):
            params = params_field
        else:
            params, _ = try_decode_pyasn1(params_field, rfc4055.RSASSA_PSS_params())
        hash_alg = get_hash_from_oid(params["hashAlgorithm"]["algorithm"]) or "sha256"
        salt_length = int(params["saltLength"]) if params_field.isValue else None
        return sign_data_rsa_pss(key, data, hash_alg=hash_alg, salt_length=salt_length)

    if isinstance(key, HybridSigPrivateKey):
        return key.sign(data, use_pss=_check_composite_sig_oid(oid, key))
    if isinstance(key, rsa.RSAPrivateKey):
        if oid not in RSA_OID_2_NAME:
            raise BadSigAlgID(
                f"AlgorithmIdentifier {may_return_oid_to_name(oid)} is not an RSA PKCS#1 v1.5 "
                "signature OID, but the key is an RSA private key."
            )
        hash_alg = RSA_OID_2_NAME[oid].split("-", 1)[1]
        return key.sign(
            data=data,
            padding=padding.PKCS1v15(),
            algorithm=hash_name_to_instance(hash_alg),
        )
    if isinstance(key, ec.EllipticCurvePrivateKey):
        if oid not in ECDSA_OID_2_NAME:
            raise BadSigAlgID(
                f"AlgorithmIdentifier {may_return_oid_to_name(oid)} is not an ECDSA "
                "signature OID, but the key is an EC private key."
            )
        hash_alg = ECDSA_OID_2_NAME[oid].split("-", 1)[1]
        return key.sign(data, ec.ECDSA(hash_name_to_instance(hash_alg)))
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        _check_eddsa_oid_matches_key(oid, key)
        return key.sign(data)
    pre_hash_alg = _check_pq_sig_oid(oid, key)
    require_oqs_if_needed(name)
    if isinstance(key, PQHashStatefulSigPrivateKey):
        return key.sign(data)
    return key.sign(data, hash_alg=pre_hash_alg)


def verify_signature_with_alg_id(
    public_key: VerifyKey,
    alg_id: rfc9480.AlgorithmIdentifier,
    data: bytes,
    signature: bytes,
) -> None:
    """Verify ``signature`` over ``data`` using the algorithm described by ``alg_id``.

    The verification counterpart of :func:`sign_with_alg_id`: the OID in
    ``alg_id`` is validated and must belong to the same family as ``public_key``.
    RSA-SHA1 (``sha1WithRSAEncryption``), DSA signature OIDs and DSA keys are rejected.

    :param public_key: The signature public key. Must match the ``alg_id`` family.
    :param alg_id: The :class:`AlgorithmIdentifier` selecting the algorithm.
    :param data: The message bytes the signature is over.
    :param signature: The signature bytes to check.
    :raises BadAlg: If the OID is not a supported signature OID, the OID is
        RSA-SHA1 or DSA, or ``public_key`` is a DSA key (DSA is not supported here).
    :raises BadSigAlgID: If ``public_key`` does not match the algorithm identifier
        (including a RSASSA-PSS ``alg_id`` paired with a non-RSA key).
    :raises BadSigAlgIDParams: If the ``alg_id`` parameters are invalid for the OID.
    :raises cryptography.exceptions.InvalidSignature: If the signature does not verify.
    """
    name = _resolve_sig_alg_name(alg_id)
    if not isinstance(public_key, _AllSigPub):
        raise BadAlg(f"Public key is not a signature public key (got {type(public_key).__name__}).")
    oid = alg_id["algorithm"]
    if isinstance(public_key, DSAPublicKey) or oid in DSA_OID_2_NAME:
        raise BadAlg("DSA algorithm is not supported.")

    if oid in RSASSA_PSS_OID_2_NAME:
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise BadSigAlgID(f"RSASSA-PSS alg_id requires an RSA public key (got {type(public_key).__name__}).")
        verify_rsassa_pss_from_alg_id(public_key, data, signature, alg_id)
        return

    if isinstance(public_key, HybridSigPublicKey):
        use_pss = _check_composite_sig_oid(oid, public_key)
        public_key.verify(signature=signature, data=data, use_pss=use_pss)
        return
    if isinstance(public_key, rsa.RSAPublicKey):
        if oid not in RSA_OID_2_NAME:
            raise BadSigAlgID(
                f"AlgorithmIdentifier {may_return_oid_to_name(oid)} is not an RSA PKCS#1 v1.5 "
                "signature OID, but the key is an RSA public key."
            )
        if oid == rfc8017.sha1WithRSAEncryption:
            raise BadAlg("RSA-SHA1 signatures are not accepted for verification.")
        hash_alg = RSA_OID_2_NAME[oid].split("-", 1)[1]
        public_key.verify(
            signature=signature,
            data=data,
            padding=padding.PKCS1v15(),
            algorithm=hash_name_to_instance(hash_alg),
        )
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if oid not in ECDSA_OID_2_NAME:
            raise BadSigAlgID(
                f"AlgorithmIdentifier {may_return_oid_to_name(oid)} is not an ECDSA "
                "signature OID, but the key is an EC public key."
            )
        hash_alg = ECDSA_OID_2_NAME[oid].split("-", 1)[1]
        public_key.verify(signature, data, ec.ECDSA(hash_name_to_instance(hash_alg)))
        return
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        _check_eddsa_oid_matches_key(oid, public_key)
        public_key.verify(signature, data)
        return
    pre_hash_alg = _check_pq_sig_oid(oid, public_key)
    require_oqs_if_needed(name)
    if isinstance(public_key, PQHashStatefulSigPublicKey):
        public_key.verify(data=data, signature=signature)
        return
    # Only PQSignaturePublicKey remains (DSA rejected above; RSA/EC/Ed/hybrid handled).
    public_key.verify(signature=signature, data=data, hash_alg=pre_hash_alg)


def verify_composite_signature_with_keys(
    data: bytes,
    signature: bytes,
    alg_id: rfc9480.AlgorithmIdentifier,
    first_key: VerifyKey,
    second_key: VerifyKey,
) -> None:
    """Verify a Composite ML-DSA signature using two component public keys.

    Supply one ML-DSA and one RSA, ECDSA or EdDSA verification key in either
    order. The exact combination, parameters and padding are checked by
    :func:`verify_signature_with_alg_id`; both component signatures must verify
    (RFC 10073 §3.3). This does not establish trust in either key.

    :raises InvalidKeyCombination: The arguments are not two suitable component keys.
    :raises BadSigAlgID: The keys do not match the composite algorithm identifier.
    :raises BadSigAlgIDParams: The algorithm parameters are invalid.
    :raises InvalidSignature: One or both component signatures are invalid.
    """
    if isinstance(second_key, MLDSAPublicKey):
        first_key, second_key = second_key, first_key
    if not isinstance(first_key, MLDSAPublicKey) or not isinstance(
        second_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)
    ):
        raise InvalidKeyCombination("Expected one ML-DSA and one traditional signature public key.")
    public_key = CompositeSigPublicKey(first_key, second_key)
    verify_signature_with_alg_id(public_key, alg_id, data, signature)


# ---------------------------------------------------------------------------
# compute_encaps / compute_decaps
# ---------------------------------------------------------------------------


def compute_encaps(
    key: Any,
    *,
    other_key: Optional[ECDHPrivateKey] = None,
    key_length: int = 32,
    use_in_cms: bool = False,
) -> Tuple[bytes, bytes]:
    """Encapsulate a fresh shared secret against ``key``.

    Supports PQ KEMs, RSA-KEM, DHKEM, composite-KEM, and the raw hybrid
    KEMs (chempat / xwing). Plain :class:`rsa.RSAPublicKey` is wrapped as
    :class:`RSAEncapKey`; plain ECDH public keys are wrapped as
    :class:`DHKEMPublicKey` (RFC 9180).

    :raises InvalidKeyCombination: if ``other_key`` is given for an RSA-KEM
        or PQ-only KEM, or X-Wing gets one that is no X25519 private key.
    :raises BadAlg: if ``key`` is not a recognised KEM public key.
    :raises ValueError: if an RSA-KEM key is beyond the limits of OpenSSL, or an
        X25519 or X448 result is all zero.
    """
    if isinstance(key, rsa.RSAPublicKey):
        key = RSAEncapKey(key)

    if isinstance(key, RSAEncapKey):
        if other_key is not None:
            raise InvalidKeyCombination("RSA-KEM cannot be encapsulated with an ECDH ephemeral key.")
        return key.encaps(use_oaep=False, ss_length=key_length)
    if isinstance(key, AbstractHybridRawPublicKey):
        return key.encaps(private_key=other_key)
    if isinstance(key, CompositeKEMPublicKey):
        if isinstance(key.trad_key, RSAEncapKey) and other_key is not None:
            raise InvalidKeyCombination("Composite-KEM RSA cannot be encapsulated with ECDH.")
        if isinstance(key.trad_key, RSAEncapKey):
            return key.encaps(use_in_cms=use_in_cms)
        return key.encaps(private_key=other_key, use_in_cms=use_in_cms)
    if isinstance(key, DHKEMPublicKey):
        return key.encaps(private_key=other_key)
    if isinstance(key, (ec.EllipticCurvePublicKey, x25519.X25519PublicKey, x448.X448PublicKey)):
        return DHKEMPublicKey(key).encaps(private_key=other_key)
    if isinstance(key, PQKEMPublicKey):
        if other_key is not None:
            raise InvalidKeyCombination("PQ KEM cannot be encapsulated with an ECDH ephemeral key.")
        require_oqs_if_needed(key.name)
        return key.encaps()
    if isinstance(key, KEMPublicKey):
        return key.encaps()
    raise BadAlg(f"Unsupported KEM public key type: {type(key).__name__}.")


def compute_decaps(
    key: Any,
    ciphertext: bytes,
    *,
    key_length: int = 32,
    use_in_cms: bool = False,
) -> bytes:
    """Decapsulate ``ciphertext``. Symmetric counterpart of :func:`compute_encaps`."""
    if isinstance(key, rsa.RSAPrivateKey):
        key = RSADecapKey(key)
    if isinstance(key, RSADecapKey):
        return key.decaps(ct=ciphertext, use_oaep=False, ss_length=key_length)
    if isinstance(key, CompositeKEMPrivateKey):
        return key.decaps(ct=ciphertext, use_in_cms=use_in_cms)
    if isinstance(key, AbstractHybridRawPrivateKey):
        return key.decaps(ciphertext)
    if isinstance(key, PQKEMPrivateKey):
        require_oqs_if_needed(key.name)
        return key.decaps(ciphertext)
    if isinstance(key, KEMPrivateKey):
        return key.decaps(ciphertext)
    raise BadAlg(f"Unsupported KEM private key type: {type(key).__name__}.")


# ---------------------------------------------------------------------------
# KEM by AlgorithmIdentifier
# ---------------------------------------------------------------------------

_MAX_KEM_KEY_LENGTH = 65535  # kekLength INTEGER (1..65535), RFC 9629 Section 3
_KDF3_HASHES = ("sha1", "sha224", "sha256", "sha384", "sha512")


def kem_alg_id(key: Any) -> rfc9480.AlgorithmIdentifier:
    """Return the KEM ``AlgorithmIdentifier`` of a KEM key, public or private, with absent parameters.

    An RSA key is ``id-kem-rsa`` (RFC 9690), not the OID of its public key. Every other KEM key has its own KEM OID.
    A composite private key has the identifier of its public key, so an RSA half of a size that is not registered is
    refused here, although the ``get_oid`` of the private key rounds the size.

    :raises BadAlg: If ``key`` is an ECDH or DHKEM key, or no KEM key.
    :raises InvalidKeyCombination: If a hybrid key combines algorithms that have no OID.
    """
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey, RSAEncapKey, RSADecapKey)):
        oid = rfc5990.id_kem_rsa
    elif isinstance(key, CompositeKEMPrivateKey):
        oid = key.public_key().get_oid()
    elif isinstance(key, (KEMPublicKey, KEMPrivateKey)) and key.get_oid() in KEM_OID_2_NAME:
        oid = key.get_oid()
    else:
        raise BadAlg(f"{type(key).__name__} is no KEM key with a KEM algorithm OID.")
    alg_id = rfc9480.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    return alg_id


def _decode_kem_parameters(data: Any, asn1_spec: Any, what: str) -> Any:
    """Decode ``data``, received as ``univ.Any`` or already typed (decoded with open types, or built in code)."""
    try:
        der = data.asOctets() if isinstance(data, univ.Any) else encoder.encode(data)
        decoded, rest = try_decode_pyasn1(der, asn1_spec)
    except (BadAsn1Data, PyAsn1Error):
        # the cause holds the text of pyasn1, which can print a received INTEGER
        raise BadAsn1Data(f"{what} cannot be decoded.", overwrite=True) from None
    if rest:
        raise BadAsn1Data(f"{what} has trailing data.", overwrite=True)
    return decoded


def _rsa_kem_hash(params: Any, key_length: int) -> str:
    """Return the hash of the KDF3 of RSA-KEM; if the parameters are absent, SHA-256 (RFC 9690 Section 2.1)."""
    # an incomplete structure has no value either, but it is not absent
    if isinstance(params, univ.Any) and not params.isValue:
        return "sha256"
    params = _decode_kem_parameters(params, rfc5990.RsaKemParameters(), "RsaKemParameters")
    kdf = params["keyDerivationFunction"]
    if kdf["algorithm"] != rfc5990.id_kdf_kdf3:
        raise BadAlg("The key derivation function of RSA-KEM must be KDF3.")
    if params["keyLength"] != key_length:
        raise BadAlg("The keyLength of RsaKemParameters differs from key_length.")
    if not kdf["parameters"].isValue:
        raise BadAlg("KDF3 needs its hash as parameters.")
    hash_alg_id = _decode_kem_parameters(kdf["parameters"], rfc9480.AlgorithmIdentifier(), "The hash of KDF3")
    name = _HASH_OID_2_NAME.get(hash_alg_id["algorithm"])
    hash_params = hash_alg_id["parameters"]
    if name not in _KDF3_HASHES or (hash_params.isValue and not _is_parameters_null(hash_params)):
        raise BadAlg("Unsupported hash of KDF3.")
    return name


def _check_kem_alg_id(key: Any, alg_id: rfc9480.AlgorithmIdentifier, key_length: int) -> str:
    """Check ``alg_id`` against ``key`` before the key is used; return the KDF3 hash of RSA-KEM, else ``""``."""
    expected = kem_alg_id(key)["algorithm"]
    if not 1 <= key_length <= _MAX_KEM_KEY_LENGTH:
        raise ValueError(f"key_length must be 1 to {_MAX_KEM_KEY_LENGTH}.")
    if not alg_id["algorithm"].isValue:
        raise BadAlg("The KEM AlgorithmIdentifier has no OID.")
    if alg_id["algorithm"] != expected:
        # the received OID is not printed: an arc of it can be too long for str()
        raise InvalidKeyCombination(f"The key takes the KEM algorithm {expected}.")
    if expected == rfc5990.id_kem_rsa:
        return _rsa_kem_hash(alg_id["parameters"], key_length)
    if alg_id["parameters"].isValue:
        raise BadAlg("The parameters of the KEM AlgorithmIdentifier must be absent.")
    return ""


def _check_other_key(public_key: Any, other_key: Any) -> None:
    """Refuse an ``other_key`` that is no ECDH private key of the curve of the traditional half of a hybrid key."""
    trad_key = getattr(public_key, "trad_key", None)
    if not isinstance(trad_key, (DHKEMPublicKey, x25519.X25519PublicKey)):
        return  # no ECDH half: the encapsulation refuses every other_key
    if not isinstance(other_key, ECDHPrivateKey) or (
        DHKEMPublicKey(other_key.public_key()).get_trad_name != DHKEMPublicKey(trad_key).get_trad_name
    ):
        raise InvalidKeyCombination("other_key is no ECDH private key of the curve of the traditional half.")


def encaps_with_alg_id(
    public_key: Any,
    alg_id: rfc9480.AlgorithmIdentifier,
    *,
    key_length: int = 32,
    other_key: Optional[ECDHPrivateKey] = None,
) -> Tuple[bytes, bytes]:
    """Encapsulate against ``public_key`` with the KEM of ``alg_id``; return ``(shared_secret, ciphertext)``.

    ``alg_id`` must name the KEM of the key (see :func:`kem_alg_id`) and have no parameters. RSA-KEM
    (``id-kem-rsa``) also takes ``RsaKemParameters`` that name KDF3, its hash (SHA-1 included, so that a test can
    send it) and a ``keyLength`` equal to ``key_length``; without them it is KDF3 over SHA-256.

    :param public_key: A KEM public key; an RSA public key is RSA-KEM.
    :param alg_id: The KEM ``AlgorithmIdentifier``.
    :param key_length: Length of the RSA-KEM shared secret, 1 to 65535; the other KEMs have a fixed length.
    :param other_key: Ephemeral ECDH private key of a hybrid KEM.
    :raises BadAlg: If ``public_key`` is no KEM key, ``alg_id`` has no OID, or its parameters are refused.
    :raises BadAsn1Data: If ``RsaKemParameters`` cannot be decoded or have trailing data.
    :raises InvalidKeyCombination: If ``alg_id`` is not the KEM of the key, the key is a private key, or ``other_key``
        is given for a KEM that takes none or does not fit the traditional half of the key.
    :raises InvalidKeyData: If the KEM cannot encapsulate to the key: an all-zero
        X25519 or X448 result, or an RSA modulus or exponent beyond the limits of OpenSSL.
    :raises ValueError: If ``key_length`` is out of range.
    """
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key = RSAEncapKey(public_key)
    hash_alg = _check_kem_alg_id(public_key, alg_id, key_length)
    if not isinstance(public_key, KEMPublicKey):
        raise InvalidKeyCombination("Encapsulation needs a public key.")
    if other_key is not None:
        if isinstance(public_key, RSAEncapKey):
            raise InvalidKeyCombination("RSA-KEM cannot be encapsulated with an ECDH ephemeral key.")
        _check_other_key(public_key, other_key)
    try:
        if isinstance(public_key, RSAEncapKey):
            return public_key.encaps(use_oaep=False, hash_alg=hash_alg, ss_length=key_length)
        return compute_encaps(public_key, other_key=other_key)
    except (ValueError, RuntimeError) as err:
        # cryptography raises ValueError, liboqs RuntimeError
        raise InvalidKeyData("KEM encapsulation failed.") from err


def decaps_with_alg_id(
    private_key: Any,
    alg_id: rfc9480.AlgorithmIdentifier,
    ciphertext: bytes,
    *,
    key_length: int = 32,
    allow_sha1: bool = False,
) -> bytes:
    """Decapsulate ``ciphertext`` with the KEM of ``alg_id``; return the shared secret.

    The counterpart of :func:`encaps_with_alg_id`, with the same rules for ``alg_id`` and ``key_length``. The
    identifier is checked before the private key is used, and the length of the ciphertext before it is decapsulated.
    A KEM with implicit rejection (ML-KEM) returns another secret for a changed ciphertext instead of failing.

    :param allow_sha1: Accept KDF3 over SHA-1 in ``RsaKemParameters``.
    :raises BadAlg: As :func:`encaps_with_alg_id`, and for SHA-1 without ``allow_sha1``.
    :raises BadAsn1Data: If ``RsaKemParameters`` cannot be decoded or have trailing data.
    :raises InvalidKeyCombination: If ``alg_id`` is not the KEM of the key or the key is a public key.
    :raises ValueError: If ``key_length`` is out of range, or the decapsulation fails. Every failed decapsulation
        has the same message and no cause.
    """
    if isinstance(private_key, rsa.RSAPrivateKey):
        private_key = RSADecapKey(private_key)
    hash_alg = _check_kem_alg_id(private_key, alg_id, key_length)
    if hash_alg == "sha1" and not allow_sha1:
        raise BadAlg("KDF3 over SHA-1 needs `allow_sha1=True`.")
    if not isinstance(private_key, KEMPrivateKey):
        raise InvalidKeyCombination("Decapsulation needs a private key.")
    try:
        if isinstance(private_key, RSADecapKey):
            # checks length and range itself; ct_length is an RSA-OAEP encryption, which a short modulus cannot do
            return private_key.decaps(ciphertext, use_oaep=False, hash_alg=hash_alg, ss_length=key_length)
        if len(ciphertext) == private_key.ct_length:
            return compute_decaps(private_key, ciphertext)
    except (ValueError, RuntimeError, OverflowError, IndexError):
        # each KEM library reports a ciphertext it cannot open in its own way; Classic McEliece raises RuntimeError
        pass
    raise ValueError("KEM decapsulation failed.")


# ---------------------------------------------------------------------------
# RSA-OAEP helpers
# ---------------------------------------------------------------------------


def get_rsa_oaep_padding(param: rfc4055.RSAES_OAEP_params) -> padding.OAEP:
    """Return a :class:`padding.OAEP` instance configured from an ASN.1 ``RSAES_OAEP_params``.

    :param param: Decoded ``RSAES_OAEP_params`` structure.
    :raises BadAsn1Data: If the MGF1 parameter encoding is malformed.
    :raises NotImplementedError: If ``pSourceFunc`` is present (unsupported).
    """
    hash_name = get_hash_from_oid(param["hashFunc"]["algorithm"])
    if hash_name is None:
        raise BadAsn1Data("Unknown hash OID in RSAES_OAEP_params hashFunc")
    hash_fun = hash_name_to_instance(hash_name)
    raw_mgf_params = param["maskGenFunc"]["parameters"]
    oid, rest = try_decode_pyasn1(raw_mgf_params, univ.ObjectIdentifier())
    if rest != b"":
        raise BadAsn1Data("MGF1 parameters")
    mgf_hash_name = get_hash_from_oid(oid)
    if mgf_hash_name is None:
        raise BadAsn1Data("Unknown hash OID in RSAES_OAEP_params maskGenFunc")
    mgf_hash = hash_name_to_instance(mgf_hash_name)
    if param["pSourceFunc"].isValue:
        raise NotImplementedError("pSourceFunc is not supported")
    return padding.OAEP(mgf=padding.MGF1(algorithm=mgf_hash), algorithm=hash_fun, label=None)


def _resolve_rsa_key_transport_padding(alg_id: rfc9480.AlgorithmIdentifier) -> padding.AsymmetricPadding:
    """Return the cryptography padding instance described by an RSA key-transport ``alg_id``.

    :param alg_id: Key-encryption ``AlgorithmIdentifier``.
    :raises BadAlg: If the OID is not ``rsaEncryption`` or ``id-RSAES-OAEP``.
    :raises BadAsn1Data: If the ``RSAES_OAEP_params`` cannot be decoded.
    :raises ValueError: If the ``rsaEncryption`` parameters field is not absent/NULL.
    """
    oid = alg_id["algorithm"]

    if oid == rfc9481.rsaEncryption:
        params = alg_id["parameters"]
        params_absent = (
            not params.isValue
            or isinstance(params, univ.Null)
            or (hasattr(params, "asOctets") and params.asOctets() == b"\x05\x00")
        )
        if not params_absent:
            raise ValueError(
                "The `parameters` field must be absent or NULL for `rsaEncryption` key transport. "
                f"Got: {params.prettyPrint()}"
            )
        return padding.PKCS1v15()

    if oid == rfc4055.id_RSAES_OAEP:
        param, rest = try_decode_pyasn1(alg_id["parameters"], rfc4055.RSAES_OAEP_params())
        if rest != b"":
            raise BadAsn1Data("RSAES_OAEP_params")
        return get_rsa_oaep_padding(param)

    raise BadAlg(f"Unsupported key-transport OID: {oid}. Only `rsaEncryption` and `id-RSAES-OAEP` are allowed.")


def decrypt_data_with_public_key_alg_id(
    private_key: rsa.RSAPrivateKey,
    alg_id: rfc9480.AlgorithmIdentifier,
    ciphertext: bytes,
) -> bytes:
    """Decrypt *ciphertext* using the RSA key-transport algorithm specified by *alg_id*.

    Supported OIDs:

    * ``rsaEncryption`` (1.2.840.113549.1.1.1) — PKCS#1 v1.5 padding.
      The ``parameters`` field must be absent or NULL.
    * ``id-RSAES-OAEP`` (1.2.840.113549.1.1.7) — RSA-OAEP padding.
      The ``parameters`` field must be a DER-encoded ``RSAES_OAEP_params``.

    :param private_key: Recipient RSA private key.
    :param alg_id: Key-encryption ``AlgorithmIdentifier``.
    :param ciphertext: Encrypted bytes to decrypt.
    :raises BadAlg: If the OID is not ``rsaEncryption`` or ``id-RSAES-OAEP``.
    :raises BadAsn1Data: If the ``RSAES_OAEP_params`` cannot be decoded.
    :raises ValueError: If the ``rsaEncryption`` parameters field is not absent/NULL.
    """
    return private_key.decrypt(ciphertext, _resolve_rsa_key_transport_padding(alg_id))


def encrypt_data_with_public_key_alg_id(
    public_key: rsa.RSAPublicKey,
    alg_id: rfc9480.AlgorithmIdentifier,
    data: bytes,
) -> bytes:
    """Encrypt *data* using the RSA key-transport algorithm specified by *alg_id*.

    Inverse of :func:`decrypt_data_with_public_key_alg_id`. Supported OIDs:

    * ``rsaEncryption`` (1.2.840.113549.1.1.1) — PKCS#1 v1.5 padding.
      The ``parameters`` field must be absent or NULL.
    * ``id-RSAES-OAEP`` (1.2.840.113549.1.1.7) — RSA-OAEP padding.
      The ``parameters`` field must be a DER-encoded ``RSAES_OAEP_params``.

    :param public_key: Recipient RSA public key.
    :param alg_id: Key-encryption ``AlgorithmIdentifier``.
    :param data: Plaintext to encrypt (typically a content-encryption key).
    :raises BadAlg: If the OID is not ``rsaEncryption`` or ``id-RSAES-OAEP``.
    :raises BadAsn1Data: If the ``RSAES_OAEP_params`` cannot be decoded.
    :raises ValueError: If the ``rsaEncryption`` parameters field is not absent/NULL.
    """
    return public_key.encrypt(data, _resolve_rsa_key_transport_padding(alg_id))


# ---------------------------------------------------------------------------
# compute_ecdh
# ---------------------------------------------------------------------------


def _compute_ecdh_with_cofactor(
    private_key: ec.EllipticCurvePrivateKey,
    public_key: ec.EllipticCurvePublicKey,
    cofactor: int,
) -> bytes:
    """Compute ECDH with explicit cofactor multiplication (Z = h * d * Q)."""
    if private_key.curve.name != public_key.curve.name:
        raise ValueError(
            f"Private and public keys are on different curves: {private_key.curve.name} vs {public_key.curve.name}."
        )
    try:
        from tinyec import registry  # pylint: disable=import-outside-toplevel
        from tinyec.ec import Inf, Point  # pylint: disable=import-outside-toplevel
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "tinyec is required for cofactor multiplication. Install it with `pip install tinyec`."
        ) from exc

    curve = registry.get_curve(private_key.curve.name.lower())
    public_numbers = public_key.public_numbers()
    bob_point = Point(curve, public_numbers.x, public_numbers.y)
    alice_value = private_key.private_numbers().private_value
    tmp = alice_value * bob_point
    if isinstance(tmp, Inf):
        raise ValueError("Computed point is at infinity. Invalid key agreement.")
    result = cofactor * tmp
    if isinstance(result, Inf):
        raise ValueError("Computed point with cofactor is at infinity. Invalid key agreement.")
    x = result.x
    return x.to_bytes((x.bit_length() + 7) // 8, byteorder="big")


def _public_key_from_cert(cert: rfc9480.CMPCertificate) -> Any:
    """Extract and decode the public key from a :class:`CMPCertificate`."""
    spki = cert["tbsCertificate"]["subjectPublicKeyInfo"]
    # cryptography warns about (and will drop) DSA keys, so an id-dsa key never reaches it.
    if TradKeyFactory.is_trad_oid(spki["algorithm"]["algorithm"]):
        return TradKeyFactory.load_public_key_from_spki(spki)
    return serialization.load_der_public_key(encode_to_der(spki))


def compute_ecdh(
    private_key: ECDHPrivateKey,
    public_key: Union[ECDHPublicKey, rfc9480.CMPCertificate],
    *,
    use_cofactor: bool = False,
) -> bytes:
    """Derive an ECDH shared secret. ``public_key`` may be a key or a CMPCertificate."""
    if isinstance(public_key, rfc9480.CMPCertificate):
        extracted = _public_key_from_cert(public_key)
        if not isinstance(extracted, (ec.EllipticCurvePublicKey, x25519.X25519PublicKey, x448.X448PublicKey)):
            raise ValueError(f"Certificate does not carry an ECDH public key (got {type(extracted).__name__}).")
        public_key = extracted

    if use_cofactor and isinstance(private_key, (x25519.X25519PrivateKey, x448.X448PrivateKey)):
        raise NotImplementedError("Cofactor multiplication is not supported for X25519 / X448 keys.")

    if isinstance(private_key, ec.EllipticCurvePrivateKey) and isinstance(public_key, ec.EllipticCurvePublicKey):
        if not use_cofactor:
            return private_key.exchange(ec.ECDH(), public_key)
        cofactor = CURVE_2_COFACTORS.get(private_key.curve.name)
        if cofactor is None:
            raise ValueError(
                f"Unsupported curve for cofactor: {private_key.curve.name}. See `keyutils_py.oids.CURVE_2_COFACTORS`."
            )
        if cofactor == 1:
            logger.debug("Cofactor is 1; no cofactor multiplication applied.")
            return private_key.exchange(ec.ECDH(), public_key)
        if cofactor < 1:
            raise ValueError(f"Invalid cofactor value: {cofactor}.")
        return _compute_ecdh_with_cofactor(private_key, public_key, cofactor)

    if isinstance(private_key, x25519.X25519PrivateKey) and isinstance(public_key, x25519.X25519PublicKey):
        return private_key.exchange(public_key)
    if isinstance(private_key, x448.X448PrivateKey) and isinstance(public_key, x448.X448PublicKey):
        return private_key.exchange(public_key)

    raise ValueError(
        f"Incompatible ECDH key types: private_key={type(private_key).__name__}, "
        f"public_key={type(public_key).__name__}."
    )


__all__ = [
    "sign_data",
    "verify_signature",
    "sign_with_alg_id",
    "verify_signature_with_alg_id",
    "sign_data_rsa_pss",
    "verify_rsassa_pss_from_alg_id",
    "verify_rsassa_pss_shake",
    "compute_encaps",
    "compute_decaps",
    "compute_ecdh",
    "encrypt_data_with_public_key_alg_id",
    "decrypt_data_with_public_key_alg_id",
    "get_rsa_oaep_padding",
]

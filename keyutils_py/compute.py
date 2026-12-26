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
* :func:`compute_ecdh` — accepts a :class:`CMPCertificate` or an ECDH
  public key. Supports cofactor multiplication for EC curves.
"""

from __future__ import annotations

import logging
from typing import Any, Optional, Tuple, Union, get_args

from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, x448, x25519
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc8017, rfc9480, rfc9481

from keyutils_py.data_objects import FixedSHAKE128, FixedSHAKE256
from keyutils_py.exceptions import (
    BadAlg,
    BadAsn1Data,
    BadDataFormat,
    BadSigAlgID,
    InvalidKeyCombination,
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
    COMPOSITE_SIG_OID_TO_NAME,
    CURVE_2_COFACTORS,
    DSA_OID_2_NAME,
    ECDSA_OID_2_NAME,
    PQ_SIG_PRE_HASH_OID_2_NAME,
    RSA_OID_2_NAME,
    RSASSA_PSS_OID_2_NAME,
    SigAlgInfo,
    _is_parameters_null,
    _read_rsassa_pss_parameters,
    get_sig_alg_info,
    hash_name_to_instance,
    may_return_oid_to_name,
    sha_alg_name_to_oid,
)
from keyutils_py.types import (
    DSAPrivateKey,
    DSAPublicKey,
    ECDHPrivateKey,
    ECDHPublicKey,
    RSAPrivateKey,
    RSAPublicKey,
    SignKey,
    VerifyKey,
)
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


def _validate_sig_alg_id(alg_id: rfc9480.AlgorithmIdentifier) -> SigAlgInfo:
    """Return the :class:`SigAlgInfo` of a valid ``alg_id``; called by :func:`keyutils.validate_sig_alg_id`."""
    if get_sig_alg_info(alg_id["algorithm"]).oid == rfc8017.rsaEncryption:
        raise BadAlg("rsaEncryption is not supported as a signature algorithm: it names no hash.")
    return get_sig_alg_info(alg_id, strict=True)


# ---------------------------------------------------------------------------
# RSA-PSS sign / verify
# ---------------------------------------------------------------------------


def _get_pss_padding(hash_algorithm: hashes.HashAlgorithm, salt_length: Optional[int]) -> padding.PSS:
    """Return the padding with MGF1 over ``hash_algorithm``; ``None`` is a salt as long as the digest, 0 is no salt."""
    return padding.PSS(
        mgf=padding.MGF1(hash_algorithm),
        salt_length=hash_algorithm.digest_size if salt_length is None else salt_length,
    )


def sign_data_rsa_pss(
    private_key: rsa.RSAPrivateKey,
    data: bytes,
    hash_alg: Optional[str] = None,
    salt_length: Optional[int] = None,
    second_hash_alg: Optional[str] = None,
) -> bytes:
    """Sign ``data`` with RSASSA-PSS (SHA-* via cryptography, SHAKE via PyCryptodome).

    :param hash_alg: The hash of the message and of MGF1, ``sha256`` by default.
    :param salt_length: The salt length in bytes: ``None`` is the digest size of ``hash_alg``, 0 is no salt.
    :param second_hash_alg: Another hash for the message, for negative tests: ``hash_alg`` then only gives the MGF1
        hash and the default salt length. Ignored with SHAKE.
    """
    if hash_alg in {"shake128", "shake256"}:
        return _sign_data_rsa_pss_shake(private_key, data, hash_alg, salt_length)

    hash_alg = hash_alg or "sha256"
    hash_algorithm = hash_name_to_instance(hash_alg)
    second_hash_algorithm = hash_name_to_instance(second_hash_alg) if second_hash_alg else hash_algorithm
    return private_key.sign(
        data=data, padding=_get_pss_padding(hash_algorithm, salt_length), algorithm=second_hash_algorithm
    )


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
    """Verify an RSASSA-PSS signature using the parameters carried in ``alg_id``.

    :raises BadAlg: If the OID is not an RSASSA-PSS OID, or ``alg_id`` has no OID.
    :raises BadSigAlgIDParams: If the parameters of ``id-RSASSA-PSS`` are invalid.
    :raises cryptography.exceptions.InvalidSignature: If the signature does not verify.
    """
    oid = get_sig_alg_info(alg_id["algorithm"]).oid
    if oid in (rfc9481.id_RSASSA_PSS_SHAKE128, rfc9481.id_RSASSA_PSS_SHAKE256):
        verify_rsassa_pss_shake(public_key, data, signature, alg_id)
        return

    if oid != rfc9481.id_RSASSA_PSS:
        raise BadAlg(f"Unsupported RSASSA-PSS OID: {oid}.")

    hash_alg, _, salt_length = _read_rsassa_pss_parameters(alg_id["parameters"])
    hash_algorithm = hash_name_to_instance(hash_alg)
    public_key.verify(
        signature=signature,
        data=data,
        padding=padding.PSS(
            mgf=padding.MGF1(algorithm=hash_algorithm),
            salt_length=salt_length,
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


_PSS_SHAKE_NAME_2_OID = {
    "shake128": rfc9481.id_RSASSA_PSS_SHAKE128,
    "shake256": rfc9481.id_RSASSA_PSS_SHAKE256,
}


def _verify_rsa_pss(
    public_key: RSAPublicKey, data: bytes, signature: bytes, hash_alg: str, salt_length: Optional[int]
) -> None:
    """Verify what :func:`sign_data_rsa_pss` makes with the same ``hash_alg`` and ``salt_length``."""
    if hash_alg in _PSS_SHAKE_NAME_2_OID:
        alg_id = rfc9480.AlgorithmIdentifier()
        alg_id["algorithm"] = _PSS_SHAKE_NAME_2_OID[hash_alg]
        verify_rsassa_pss_shake(public_key, data, signature, alg_id, salt_length)
        return
    hash_algorithm = hash_name_to_instance(hash_alg)
    public_key.verify(signature, data, _get_pss_padding(hash_algorithm, salt_length), hash_algorithm)


# ---------------------------------------------------------------------------
# sign_data / verify_signature
# ---------------------------------------------------------------------------


def _refuse_options(key: Any, **options: Any) -> None:
    """Raise ``TypeError`` for the ``options`` that are set: ``key`` would use another hash or padding than they say."""
    names = [name for name, value in options.items() if value is not None and value is not False]
    if names:
        raise TypeError(f"{type(key).__name__} does not take the option(s): {', '.join(names)}.")


def sign_data(
    data: bytes,
    key: SignKey,
    *,
    hash_alg: Optional[str] = None,
    ctx: bytes = b"",
    use_rsa_pss: bool = False,
    salt_length: Optional[int] = None,
    second_hash_alg: Optional[str] = None,
    use_pss: bool = False,
) -> bytes:
    """Sign ``data`` with a signature private key.

    Dispatches on the type of ``key``:

    * Stateful-hash keys (HSS / XMSS / XMSSMT) sign the message bytes directly.
    * ML-DSA and SLH-DSA keys honour ``ctx``, and ``hash_alg`` for the pre-hash mode: ``sha512`` for ML-DSA, the
      hash of the parameter set for SLH-DSA. Another hash name is ignored: the signature is a pure one.
    * Falcon keys ignore ``hash_alg`` and refuse a ``ctx``.
    * Composite-sig (hybrid) keys honour ``ctx`` and ``use_pss``; the other options raise ``TypeError``.
    * RSA keys sign PKCS#1 v1.5 with ``hash_alg``, or RSASSA-PSS with ``use_rsa_pss=True``: see
      :func:`sign_data_rsa_pss` for ``hash_alg`` (SHAKE128 and SHAKE256 too), ``salt_length`` and
      ``second_hash_alg``, which PKCS#1 v1.5 ignores. ``use_pss`` without ``use_rsa_pss`` raises ``TypeError``.
    * EC keys (ECDSA) and :class:`DSAPrivateKey` honour ``hash_alg``.
    * Ed25519 / Ed448 keys sign the message directly.

    An option that is not named for a key family is ignored. :func:`verify_signature` verifies the signature with
    the same options, except for ``second_hash_alg``.

    :param data: The message bytes to sign.
    :param key: The signature private key selecting the algorithm.
    :param hash_alg: The hash name. The default is ``sha256`` for RSA, EC and DSA keys, and no pre-hash for PQ keys.
    :param ctx: The context string of ML-DSA, SLH-DSA and composite signatures.
    :param use_rsa_pss: Sign with RSASSA-PSS instead of PKCS#1 v1.5 (RSA keys).
    :param salt_length: The RSASSA-PSS salt length in bytes: ``None`` is the digest size, 0 is no salt.
    :param second_hash_alg: The RSASSA-PSS message hash if it differs from the MGF1 hash ``hash_alg``. This is for
        negative tests: :func:`verify_signature` refuses the signature. Ignored with SHAKE and PKCS#1 v1.5.
    :param use_pss: Sign with the RSASSA-PSS variant of the combination (composite keys with an RSA half).
    :raises TypeError: If the key would use another hash or padding than an option says, see above.
    :raises NotImplementedError: If ``key`` is not a supported signature key type.
    """
    if isinstance(key, PQHashStatefulSigPrivateKey):
        require_oqs_if_needed(key.name)
        return key.sign(data)
    if isinstance(key, HybridSigPrivateKey):
        _refuse_options(
            key, hash_alg=hash_alg, use_rsa_pss=use_rsa_pss, salt_length=salt_length, second_hash_alg=second_hash_alg
        )
        return key.sign(data, ctx=ctx, use_pss=use_pss)
    if isinstance(key, PQSignaturePrivateKey):
        require_oqs_if_needed(key.name)
        return key.sign(data, hash_alg=key.check_hash_alg(hash_alg), ctx=ctx)
    if isinstance(key, RSAPrivateKey):
        if use_rsa_pss:
            return sign_data_rsa_pss(key, data, hash_alg, salt_length, second_hash_alg)
        _refuse_options(key, use_pss=use_pss)
        return key.sign(data, padding.PKCS1v15(), hash_name_to_instance(hash_alg or "sha256"))
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hash_name_to_instance(hash_alg or "sha256")))
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return key.sign(data)
    if isinstance(key, DSAPrivateKey):
        return key.sign(data, hash_alg or "sha256")
    raise NotImplementedError(f"{type(key).__name__}: {NOT_IMPLEMENTED_HINT}")


def verify_signature(
    public_key: VerifyKey,
    signature: bytes,
    data: bytes,
    *,
    hash_alg: Optional[str] = None,
    ctx: bytes = b"",
    use_rsa_pss: bool = False,
    salt_length: Optional[int] = None,
    use_pss: bool = False,
    use_pre_hash: bool = False,
) -> None:
    """Verify ``signature`` over ``data`` with a signature public key.

    The verification counterpart of :func:`sign_data`: it dispatches on the type of ``public_key``, and the options
    have the same meaning, the same defaults and the same ``TypeError`` for each key family. There is no
    ``second_hash_alg``: an RSASSA-PSS signature with two different hashes raises ``InvalidSignature``. SHA-1 is
    accepted if ``hash_alg`` names it, unlike ``sha1WithRSAEncryption`` in :func:`verify_signature_with_alg_id`.

    :param public_key: The signature public key selecting the algorithm.
    :param signature: The signature bytes to check.
    :param data: The message bytes the signature is over.
    :param hash_alg: The hash name. The default is ``sha256`` for RSA, EC and DSA keys, and no pre-hash for PQ keys.
    :param ctx: The context string of ML-DSA, SLH-DSA and composite signatures.
    :param use_rsa_pss: Verify RSASSA-PSS instead of PKCS#1 v1.5 (RSA keys).
    :param salt_length: The RSASSA-PSS salt length in bytes: ``None`` is the digest size, 0 is no salt.
    :param use_pss: Verify the RSASSA-PSS variant of the combination (composite keys with an RSA half).
    :param use_pre_hash: ``data`` is already hashed with ``hash_alg`` (ML-DSA and SLH-DSA).
    :raises cryptography.exceptions.InvalidSignature: If the signature does not verify.
    :raises TypeError: If the key would use another hash or padding than an option says, see :func:`sign_data`.
    :raises NotImplementedError: If ``public_key`` is not a supported signature key type.
    """
    if isinstance(public_key, PQHashStatefulSigPublicKey):
        require_oqs_if_needed(public_key.name)
        public_key.verify(data=data, signature=signature)
        return
    if isinstance(public_key, HybridSigPublicKey):
        _refuse_options(
            public_key, hash_alg=hash_alg, use_rsa_pss=use_rsa_pss, salt_length=salt_length, use_pre_hash=use_pre_hash
        )
        public_key.verify(signature=signature, data=data, ctx=ctx, use_pss=use_pss)
        return
    if isinstance(public_key, PQSignaturePublicKey):
        require_oqs_if_needed(public_key.name)
        public_key.verify(
            signature=signature,
            data=data,
            hash_alg=public_key.check_hash_alg(hash_alg),
            is_prehashed=use_pre_hash,
            ctx=ctx,
        )
        return
    if isinstance(public_key, RSAPublicKey):
        if use_rsa_pss:
            _verify_rsa_pss(public_key, data, signature, hash_alg or "sha256", salt_length)
            return
        _refuse_options(public_key, use_pss=use_pss)
        public_key.verify(signature, data, padding.PKCS1v15(), hash_name_to_instance(hash_alg or "sha256"))
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hash_name_to_instance(hash_alg or "sha256")))
        return
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        public_key.verify(signature, data)
        return
    if isinstance(public_key, DSAPublicKey):
        public_key.verify(signature, data, hash_alg or "sha256")
        return
    raise NotImplementedError(f"{type(public_key).__name__}: {NOT_IMPLEMENTED_HINT}")


# ---------------------------------------------------------------------------
# sign_with_alg_id / verify_signature_with_alg_id
# ---------------------------------------------------------------------------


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
    info = _validate_sig_alg_id(alg_id)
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
        return sign_data_rsa_pss(key, data, hash_alg=info.hash_alg, salt_length=info.salt_length)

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
    require_oqs_if_needed(info.name)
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
    info = _validate_sig_alg_id(alg_id)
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
    require_oqs_if_needed(info.name)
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
        or PQ-only KEM.
    :raises BadAlg: if ``key`` is not a recognised KEM public key.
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
# RSA-OAEP helpers
# ---------------------------------------------------------------------------


# The hash functions of RFC 4055 Section 2.1. `get_hash_from_oid` also maps SHAKE and signature OIDs to a name.
_OAEP_HASH_OID_2_NAME = {sha_alg_name_to_oid(name): name for name in ("sha1", "sha224", "sha256", "sha384", "sha512")}
_MAX_OAEP_LABEL_LENGTH = 4096  # a limit of this package, for received parameters


def _decode_oaep_part(data: Any, asn1_spec: Any, what: str) -> Any:
    """Decode ``data``, the DER in a ``univ.Any`` or an already decoded object, against ``asn1_spec``."""
    try:
        der = data.asOctets() if isinstance(data, univ.Any) else encode_to_der(data)
        decoded, rest = try_decode_pyasn1(der, asn1_spec)
    except (BadAsn1Data, PyAsn1Error):
        raise BadAsn1Data(f"{what} must be present and valid DER of the right type.", overwrite=True) from None
    if rest:
        raise BadAsn1Data(f"{what} must not have trailing data.", overwrite=True)
    return decoded


def _read_oaep_hash(alg_id: Any, what: str) -> hashes.HashAlgorithm:
    """Return the hash that ``alg_id`` names; its parameters are NULL or absent (RFC 4055 Section 2.1)."""
    name = _OAEP_HASH_OID_2_NAME.get(alg_id["algorithm"])
    if name is None:
        raise BadAsn1Data(f"{what} must be SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512.", overwrite=True)
    if alg_id["parameters"].isValue and not _is_parameters_null(alg_id["parameters"]):
        raise BadAsn1Data(f"{what} must have NULL or absent parameters.", overwrite=True)
    return hash_name_to_instance(name)


def get_rsa_oaep_padding(param: rfc4055.RSAES_OAEP_params) -> padding.OAEP:
    """Return a :class:`padding.OAEP` instance configured from an ASN.1 ``RSAES_OAEP_params``.

    The form is that of RFC 4055 Section 4.1: the parameter of ``id-mgf1`` is the ``AlgorithmIdentifier`` of a hash, and
    an absent field has its DEFAULT, which is SHA-1, MGF1 with SHA-1 and the empty label.

    :param param: ``RSAES_OAEP_params`` structure, decoded or as the ``univ.Any`` of an ``AlgorithmIdentifier``.
    :raises BadAsn1Data: If ``param`` is absent, malformed or has trailing data, a hash is not SHA-1, SHA-224, SHA-256,
        SHA-384 or SHA-512, the mask generation function is not MGF1, or the label is not given by ``id-pSpecified``
        or is longer than 4096 octets.
    """
    param = _decode_oaep_part(param, rfc4055.RSAES_OAEP_params(), "RSAES_OAEP_params")
    hash_func, mask_gen, p_source = param["hashFunc"], param["maskGenFunc"], param["pSourceFunc"]
    hash_alg = mgf_hash = hash_name_to_instance("sha1")
    label = b""

    if hash_func.isValue:
        hash_alg = _read_oaep_hash(hash_func, "The OAEP hash")
    if mask_gen.isValue:
        if mask_gen["algorithm"] != rfc4055.id_mgf1:
            raise BadAsn1Data("The OAEP mask generation function must be id-mgf1.", overwrite=True)
        mgf_alg_id = _decode_oaep_part(
            mask_gen["parameters"], rfc9480.AlgorithmIdentifier(), "The hash AlgorithmIdentifier of id-mgf1"
        )
        mgf_hash = _read_oaep_hash(mgf_alg_id, "The MGF1 hash")
    if p_source.isValue:
        if p_source["algorithm"] != rfc4055.id_pSpecified:
            raise BadAsn1Data("The source of the OAEP label must be id-pSpecified.", overwrite=True)
        label = _decode_oaep_part(p_source["parameters"], univ.OctetString(), "The OAEP label").asOctets()
        if len(label) > _MAX_OAEP_LABEL_LENGTH:
            raise BadAsn1Data(f"The OAEP label is longer than {_MAX_OAEP_LABEL_LENGTH} octets.", overwrite=True)
    return padding.OAEP(mgf=padding.MGF1(algorithm=mgf_hash), algorithm=hash_alg, label=label or None)


def _resolve_rsa_key_transport_padding(alg_id: rfc9480.AlgorithmIdentifier) -> padding.AsymmetricPadding:
    """Return the cryptography padding instance described by an RSA key-transport ``alg_id``.

    :param alg_id: Key-encryption ``AlgorithmIdentifier``.
    :raises BadAlg: If the OID is not ``rsaEncryption`` or ``id-RSAES-OAEP``.
    :raises BadAsn1Data: If :func:`get_rsa_oaep_padding` refuses the ``RSAES_OAEP_params``.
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
        return get_rsa_oaep_padding(alg_id["parameters"])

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
      The ``parameters`` field must be the ``RSAES_OAEP_params`` of RFC 4055 Section 4.1.

    :param private_key: Recipient RSA private key.
    :param alg_id: Key-encryption ``AlgorithmIdentifier``.
    :param ciphertext: Encrypted bytes to decrypt.
    :raises BadAlg: If the OID is not ``rsaEncryption`` or ``id-RSAES-OAEP``.
    :raises BadAsn1Data: If :func:`get_rsa_oaep_padding` refuses the ``RSAES_OAEP_params``.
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
      The ``parameters`` field must be the ``RSAES_OAEP_params`` of RFC 4055 Section 4.1.

    :param public_key: Recipient RSA public key.
    :param alg_id: Key-encryption ``AlgorithmIdentifier``.
    :param data: Plaintext to encrypt (typically a content-encryption key).
    :raises BadAlg: If the OID is not ``rsaEncryption`` or ``id-RSAES-OAEP``.
    :raises BadAsn1Data: If :func:`get_rsa_oaep_padding` refuses the ``RSAES_OAEP_params``.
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

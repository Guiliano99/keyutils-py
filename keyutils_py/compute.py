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
* :func:`check_consistency_sig_alg_id_and_key` — whether a signature
  :class:`AlgorithmIdentifier` fits a key.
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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, x448, x25519
from pyasn1.codec.der import encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5990, rfc8017, rfc9480, rfc9481

from keyutils_py._hash_table import get_hash_info
from keyutils_py.data_objects import FixedSHAKE128, FixedSHAKE256
from keyutils_py.exceptions import (
    BadAlg,
    BadAsn1Data,
    BadDataFormat,
    BadSigAlgID,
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
    _OAEP_HASH_NAMES,
    CURVE_2_COFACTORS,
    DSA_OID_2_NAME,
    ECDSA_OID_2_NAME,
    KEM_OID_2_NAME,
    RSA_OID_2_NAME,
    RSA_SHA2_OID_2_NAME,
    SigAlgInfo,
    _is_parameters_null,
    _read_rsassa_pss_parameters,
    get_sig_alg_info,
    hash_name_to_instance,
)
from keyutils_py.types import (
    DSAPrivateKey,
    DSAPublicKey,
    ECDHPrivateKey,
    ECDHPublicKey,
    Ed448PrivateKey,
    Ed448PublicKey,
    Ed25519PrivateKey,
    Ed25519PublicKey,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    PrivateKey,
    PublicKey,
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


def _validate_sig_alg_id(alg_id: rfc9480.AlgorithmIdentifier, *, received: bool = False) -> SigAlgInfo:
    """Return the :class:`SigAlgInfo` of a valid ``alg_id``; called by :func:`keyutils.validate_sig_alg_id`.

    ``received`` is for a verifier: with SHA-2 it "MUST accept the parameters being absent" for PKCS#1 v1.5 (RFC 4055
    Section 5).
    """
    oid = get_sig_alg_info(alg_id["algorithm"]).oid
    if oid == rfc8017.rsaEncryption:
        raise BadAlg("rsaEncryption is not supported as a signature algorithm: it names no hash.")
    return get_sig_alg_info(alg_id, strict=not (received and oid in RSA_SHA2_OID_2_NAME))


# ---------------------------------------------------------------------------
# RSA-PSS sign / verify
# ---------------------------------------------------------------------------


def _hash_name(hash_alg: Optional[str]) -> Optional[str]:
    """Return ``hash_alg`` as the hash table has it, in small letters. ``None`` stays, and so does a hash object.

    :raises ValueError: If the name is not in the hash table.
    """
    return get_hash_info(hash_alg).name if isinstance(hash_alg, str) else hash_alg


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
    :raises ValueError: If a hash name is not known.
    """
    hash_alg, second_hash_alg = _hash_name(hash_alg), _hash_name(second_hash_alg)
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

    SHA-1 is not refused here; :func:`verify_signature_with_alg_id` refuses it without ``allow_sha1=True``.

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
    _verify_rsa_pss_sha(public_key, data, signature, hash_name_to_instance(hash_alg), salt_length)


def _verify_rsa_pss_sha(
    public_key: RSAPublicKey,
    data: bytes,
    signature: bytes,
    hash_algorithm: hashes.HashAlgorithm,
    salt_length: Optional[int],
) -> None:
    """Verify RSASSA-PSS via ``cryptography``, with MGF1 over ``hash_algorithm``."""
    pss_padding = _get_pss_padding(hash_algorithm, salt_length)
    try:
        public_key.verify(signature, data, pss_padding, hash_algorithm)
    except ValueError as err:
        # The key is too small for the digest: RFC 8017 Section 9.1.2 step 3 says "inconsistent".
        raise InvalidSignature("The RSA key is too small for this RSASSA-PSS signature.") from err


def verify_rsassa_pss_shake(
    public_key: rsa.RSAPublicKey,
    data: bytes,
    signature: bytes,
    alg_id: rfc9480.AlgorithmIdentifier,
    salt_length: Optional[int] = None,
) -> None:
    """Verify RSASSA-PSS-SHAKE128 / SHAKE256 via PyCryptodome (RFC 9481 Section 3.1).

    :raises cryptography.exceptions.InvalidSignature: If the signature does not verify, or PyCryptodome refuses the key.
    """
    if alg_id["parameters"].isValue:
        raise BadDataFormat("RSASSA-PSS-SHAKE: `parameters` must be absent.")

    if alg_id["algorithm"] == rfc9481.id_RSASSA_PSS_SHAKE128:
        hash_for_verifying = FixedSHAKE128.new(data)
    elif alg_id["algorithm"] == rfc9481.id_RSASSA_PSS_SHAKE256:
        hash_for_verifying = FixedSHAKE256.new(data)
    else:
        raise BadAlg(f"Unsupported SHAKE-PSS OID: {alg_id['algorithm']}.")

    n, e = public_key.public_numbers().n, public_key.public_numbers().e
    if salt_length is None:
        salt_length = hash_for_verifying.digest_size

    try:
        # construct() refuses some keys that `cryptography` loads, for example with more than 16384 bits
        verifier = pss.new(RSA.construct((n, e)), salt_bytes=salt_length)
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
    _verify_rsa_pss_sha(public_key, data, signature, hash_name_to_instance(hash_alg), salt_length)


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
      hash of the parameter set for SLH-DSA. Another known hash is ignored: the signature is a pure one.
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
    :param hash_alg: The hash name, in any case. The default is ``sha256`` for RSA, EC and DSA keys, and no pre-hash for
        PQ keys.
    :param ctx: The context string of ML-DSA, SLH-DSA and composite signatures.
    :param use_rsa_pss: Sign with RSASSA-PSS instead of PKCS#1 v1.5 (RSA keys).
    :param salt_length: The RSASSA-PSS salt length in bytes: ``None`` is the digest size, 0 is no salt.
    :param second_hash_alg: The RSASSA-PSS message hash if it differs from the MGF1 hash ``hash_alg``. This is for
        negative tests: :func:`verify_signature` refuses the signature. Ignored with SHAKE and PKCS#1 v1.5.
    :param use_pss: Sign with the RSASSA-PSS variant of the combination (composite keys with an RSA half).
    :raises TypeError: If the key would use another hash or padding than an option says, see above.
    :raises ValueError: If ``hash_alg`` is not a known hash name, also if the key ignores it. Stateful-hash keys do not
        look at it.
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
    hash_alg = _hash_name(hash_alg)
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
    :raises ValueError: If ``hash_alg`` is not a known hash name, see :func:`sign_data`.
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
    hash_alg = _hash_name(hash_alg)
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


# The key classes of the traditional signature algorithms, by ``SigAlgInfo.key_name``.
_TRAD_SIG_KEY_TYPES = {
    "rsa": (RSAPrivateKey, RSAPublicKey),
    "dsa": (DSAPrivateKey, DSAPublicKey),
    "ecdsa": (EllipticCurvePrivateKey, EllipticCurvePublicKey),
    "ed25519": (Ed25519PrivateKey, Ed25519PublicKey),
    "ed448": (Ed448PrivateKey, Ed448PublicKey),
}


def _check_key_matches(info: SigAlgInfo, key: object) -> None:
    """Raise unless the private or public ``key`` may be used with the signature algorithm ``info``.

    :raises BadSigAlgID: If ``key`` does not match, also when it is not a signature key.
    """
    if isinstance(key, (HybridSigPrivateKey, HybridSigPublicKey)):
        try:
            matches = info.family == "composite" and key.get_oid(use_pss=info.pss) == info.oid  # type: ignore[call-arg]
        except (InvalidKeyCombination, ValueError):  # the combination of the key has no OID
            matches = False
    elif isinstance(
        key, (PQSignaturePrivateKey, PQSignaturePublicKey, PQHashStatefulSigPrivateKey, PQHashStatefulSigPublicKey)
    ):
        matches = key.get_oid() == info.oid or (info.pre_hash and info.key_name == key.name)
    else:
        matches = isinstance(key, _TRAD_SIG_KEY_TYPES.get(info.key_name or "", ()))
    if not matches:
        raise BadSigAlgID(f"The AlgorithmIdentifier {info.name} does not match the {type(key).__name__}.")


def check_consistency_sig_alg_id_and_key(
    alg_id: rfc9480.AlgorithmIdentifier, key: Union[PrivateKey, PublicKey]
) -> None:
    """Check that a signature ``AlgorithmIdentifier`` fits ``key``, without signing or verifying.

    :func:`sign_with_alg_id` and :func:`verify_signature_with_alg_id` match the key by the same rule:

    * An RSA key fits the PKCS#1 v1.5 and the RSASSA-PSS identifiers (RFC 4055 Section 1.2).
    * An EC key on any curve fits every ECDSA identifier, a DSA key every DSA identifier.
    * An EdDSA, ML-DSA, SLH-DSA or Falcon key fits the OID of its parameter set and the pre-hash OIDs of that set.
    * A stateful-hash or composite key fits its own OID; a composite key with an RSA half may have two, one with
      RSASSA-PSS and one with PKCS#1 v1.5.

    The check passes in some cases in which the other two functions refuse the algorithm: ``rsaEncryption`` fits an
    RSA key, but it names no hash, so neither function takes it. :func:`verify_signature_with_alg_id` refuses
    DSA, and SHA-1 without ``allow_sha1``.

    The parameters of ``alg_id`` are not looked at; :func:`keyutils_py.validate_sig_alg_id` checks them.
    liboqs is not needed.

    :param alg_id: The signature algorithm identifier.
    :param key: The private or the public key.
    :raises BadSigAlgID: If ``key`` does not fit ``alg_id`` or is not a signature key, or if ``alg_id`` has no OID or
        an OID that is not a signature OID.
    """
    try:
        info = get_sig_alg_info(alg_id["algorithm"])
    except BadAlg as err:
        raise BadSigAlgID(f"The AlgorithmIdentifier does not match the {type(key).__name__}: {err}") from err
    _check_key_matches(info, key)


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
    _check_key_matches(info, key)
    oid = alg_id["algorithm"]
    if isinstance(key, DSAPrivateKey):
        hash_alg = DSA_OID_2_NAME[oid].split("-", 1)[1]
        return key.sign(data, hash_alg)
    if isinstance(key, HybridSigPrivateKey):
        return key.sign(data, use_pss=info.pss)
    if isinstance(key, rsa.RSAPrivateKey):
        if info.pss:
            return sign_data_rsa_pss(key, data, hash_alg=info.hash_alg, salt_length=info.salt_length)
        hash_alg = RSA_OID_2_NAME[oid].split("-", 1)[1]
        return key.sign(
            data=data,
            padding=padding.PKCS1v15(),
            algorithm=hash_name_to_instance(hash_alg),
        )
    if isinstance(key, ec.EllipticCurvePrivateKey):
        hash_alg = ECDSA_OID_2_NAME[oid].split("-", 1)[1]
        return key.sign(data, ec.ECDSA(hash_name_to_instance(hash_alg)))
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return key.sign(data)
    require_oqs_if_needed(info.name)
    if isinstance(key, PQHashStatefulSigPrivateKey):
        return key.sign(data)
    return key.sign(data, hash_alg=info.hash_alg)


def verify_signature_with_alg_id(
    public_key: VerifyKey,
    alg_id: rfc9480.AlgorithmIdentifier,
    data: bytes,
    signature: bytes,
    *,
    allow_sha1: bool = False,
) -> None:
    """Verify ``signature`` over ``data`` using the algorithm described by ``alg_id``.

    The verification counterpart of :func:`sign_with_alg_id`: the OID in
    ``alg_id`` is validated and must belong to the same family as ``public_key``.
    DSA signature OIDs and DSA keys are rejected. SHA-1 as the hash or the MGF1 hash is refused
    unless the caller passes ``allow_sha1=True``: ``sha1WithRSAEncryption``, and RSASSA-PSS that
    names SHA-1 or omits a hash field, whose DEFAULT is SHA-1 (RFC 4055 Section 3.1). RSASSA-PSS with
    SHA-1 for only one of the two hashes stays refused with ``BadSigAlgIDParams``. The refusal
    comes before ``signature`` is checked. :func:`sign_with_alg_id` does not refuse SHA-1.

    A PKCS#1 v1.5 identifier with SHA-2 may have NULL or absent parameters (RFC 4055 Section 5, RFC 5754 Section
    3.2). With SHA-1 and SHA-3 it must have NULL (RFC 3279 Section 2.2.1, RFC 9688 Section 3.1), and a sender must
    always write NULL: :func:`sign_with_alg_id` and :func:`keyutils_py.validate_sig_alg_id` accept nothing else.

    :param public_key: The signature public key. Must match the ``alg_id`` family.
    :param alg_id: The :class:`AlgorithmIdentifier` selecting the algorithm.
    :param data: The message bytes the signature is over.
    :param signature: The signature bytes to check.
    :param allow_sha1: Accept a signature over SHA-1.
    :raises BadAlg: If the OID is not a supported signature OID, the OID or ``public_key``
        is DSA (not supported here), and for SHA-1 without ``allow_sha1``.
    :raises BadSigAlgID: If ``public_key`` does not match the algorithm identifier
        (including a RSASSA-PSS ``alg_id`` paired with a non-RSA key).
    :raises BadSigAlgIDParams: If the ``alg_id`` parameters are invalid for the OID.
    :raises cryptography.exceptions.InvalidSignature: If the signature does not verify.
    """
    info = _validate_sig_alg_id(alg_id, received=True)
    if not isinstance(public_key, _AllSigPub):
        raise BadAlg(f"Public key is not a signature public key (got {type(public_key).__name__}).")
    oid = alg_id["algorithm"]
    if isinstance(public_key, DSAPublicKey) or oid in DSA_OID_2_NAME:
        raise BadAlg("DSA algorithm is not supported.")
    _check_key_matches(info, public_key)
    if "sha1" in (info.hash_alg, info.mgf1_hash_alg) and not allow_sha1:
        raise BadAlg("A signature over SHA-1 needs `allow_sha1=True`.")

    if isinstance(public_key, HybridSigPublicKey):
        public_key.verify(signature=signature, data=data, use_pss=info.pss)
        return
    if isinstance(public_key, rsa.RSAPublicKey):
        if info.pss:
            verify_rsassa_pss_from_alg_id(public_key, data, signature, alg_id)
            return
        hash_alg = RSA_OID_2_NAME[oid].split("-", 1)[1]
        public_key.verify(
            signature=signature,
            data=data,
            padding=padding.PKCS1v15(),
            algorithm=hash_name_to_instance(hash_alg),
        )
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        hash_alg = ECDSA_OID_2_NAME[oid].split("-", 1)[1]
        public_key.verify(signature, data, ec.ECDSA(hash_name_to_instance(hash_alg)))
        return
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        public_key.verify(signature, data)
        return
    require_oqs_if_needed(info.name)
    if isinstance(public_key, PQHashStatefulSigPublicKey):
        public_key.verify(data=data, signature=signature)
        return
    # Only PQSignaturePublicKey remains (DSA rejected above; RSA/EC/Ed/hybrid handled).
    public_key.verify(signature=signature, data=data, hash_alg=info.hash_alg)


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
            # checks the length and the range of the ciphertext itself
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
    name = _HASH_OID_2_NAME.get(alg_id["algorithm"])
    if name not in _OAEP_HASH_NAMES:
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
    """Derive an ECDH shared secret. ``public_key`` may be a key or a CMPCertificate.

    The shared secret is logged in hex at the level INFO, so that a key agreement with an implementation under test can
    be debugged.
    """
    if isinstance(public_key, rfc9480.CMPCertificate):
        extracted = _public_key_from_cert(public_key)
        if not isinstance(extracted, (ec.EllipticCurvePublicKey, x25519.X25519PublicKey, x448.X448PublicKey)):
            raise ValueError(f"Certificate does not carry an ECDH public key (got {type(extracted).__name__}).")
        public_key = extracted

    shared_secret = _exchange_ecdh(private_key, public_key, use_cofactor)
    logger.info("ECDH shared secret: %s", shared_secret.hex())
    return shared_secret


def _exchange_ecdh(private_key: ECDHPrivateKey, public_key: ECDHPublicKey, use_cofactor: bool) -> bytes:
    """Return the shared secret of two keys of the same curve, for :func:`compute_ecdh`."""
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
    "check_consistency_sig_alg_id_and_key",
    "verify_composite_signature_with_keys",
    "sign_data_rsa_pss",
    "verify_rsassa_pss_from_alg_id",
    "verify_rsassa_pss_shake",
    "compute_encaps",
    "compute_decaps",
    "kem_alg_id",
    "encaps_with_alg_id",
    "decaps_with_alg_id",
    "compute_ecdh",
    "encrypt_data_with_public_key_alg_id",
    "decrypt_data_with_public_key_alg_id",
    "get_rsa_oaep_padding",
]

# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Composite Signature Implementation (draft-ietf-lamps-pq-composite-sigs)."""

from typing import Callable, List, Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280

from keyutils_py.exceptions import InvalidKeyCombination
from keyutils_py.keys.abstract_wrapper_keys import (
    AbstractCompositePrivateKey,
    AbstractCompositePublicKey,
)
from keyutils_py.keys.sig_keys import MLDSAPrivateKey, MLDSAPublicKey
from keyutils_py.oids import (
    COMPOSITE_SIG_INNER_HASH_OID_2_NAME,
    COMPOSITE_SIG_LABELS,
    COMPOSITE_SIG_NAME_TO_OID,
    COMPOSITE_SIG_PREHASH_OID_2_HASH,
    hash_name_to_instance,
)
from keyutils_py.types import HybridSigPrivateKey, HybridSigPublicKey, HybridSigTradPriv, HybridSigTradPub

PREFIX = b"CompositeAlgorithmSignatures2025"

__all__ = [
    "CompositeSigPublicKey",
    "CompositeSigPrivateKey",
]


def _compute_hash(alg_name: str, data: bytes) -> bytes:
    digest = hashes.Hash(hash_name_to_instance(alg_name))
    digest.update(data)
    return digest.finalize()


def _compute_prehash(oid: univ.ObjectIdentifier, data: bytes) -> bytes:
    hash_alg = COMPOSITE_SIG_PREHASH_OID_2_HASH[oid]
    return _compute_hash(alg_name=hash_alg, data=data)


def _get_label(oid: univ.ObjectIdentifier) -> bytes:
    label = COMPOSITE_SIG_LABELS.get(oid)
    if label is None:
        raise InvalidKeyCombination(f"No label defined for OID: {oid}")
    return label


def _get_inner_hash(oid: univ.ObjectIdentifier) -> hashes.HashAlgorithm:
    """Return the hash of the RSA or ECDSA half; EdDSA combinations have none."""
    hash_alg = COMPOSITE_SIG_INNER_HASH_OID_2_NAME.get(oid)
    if hash_alg is None:
        raise InvalidKeyCombination(f"Unsupported OID for composite signature: {oid}")
    return hash_name_to_instance(hash_alg)


def _get_rsa_padding(use_pss: bool, hash_alg: hashes.HashAlgorithm) -> padding.AsymmetricPadding:
    """Return the RSASSA-PSS padding for ``hash_alg``, or the PKCS#1 v1.5 padding."""
    if use_pss:
        return padding.PSS(mgf=padding.MGF1(algorithm=hash_alg), salt_length=padding.PSS.DIGEST_LENGTH)
    return padding.PKCS1v15()


class _CompositeSigKey[KeyT: Union[MLDSAPublicKey, MLDSAPrivateKey]]:
    """The name, the OID and the signature input, which the public and the private key derive in the same way.

    It is the first base class of both keys, so that its methods come before those of the hybrid base classes. What it
    uses of them is only annotated: a method, even an abstract one, would hide theirs.
    """

    _name = "composite-sig"
    _pq_key: KeyT
    _use_pss: bool
    _get_trad_key_name: Callable[..., str]

    def _get_name(self, use_pss: bool = False) -> str:
        return f"{self._name}-{self._pq_key.name}-{self._get_trad_key_name(use_pss=use_pss)}"

    @property
    def name(self) -> str:
        """Return the canonical composite signature name (PKCS#1 v1.5 form)."""
        return self._get_name(use_pss=False)

    def get_oid(self, use_pss: Optional[bool] = None) -> univ.ObjectIdentifier:
        """Return the OID for this composite signature combination.

        :param use_pss: When the traditional key is RSA, select the RSA-PSS (true) or the PKCS#1 v1.5 (false)
            variant. ``None`` is the variant that the key was generated or loaded for.
        :raises InvalidKeyCombination: If the combination has no registered OID.
        """
        _name = self._get_name(use_pss=self._use_pss if use_pss is None else use_pss)
        oid = COMPOSITE_SIG_NAME_TO_OID.get(_name)
        if oid is None:
            raise InvalidKeyCombination(f"Unsupported composite signature combination: {_name}")
        return oid

    @staticmethod
    def prepare_sig_input(domain_oid: univ.ObjectIdentifier, data: bytes, ctx: bytes) -> tuple:
        """Build the prehashed input message ``M'`` and label per the composite-sig draft.

        :param domain_oid: OID of the composite signature combination.
        :param data: Application message.
        :param ctx: User-supplied context string (max 255 bytes).
        :raises InvalidSignature: If ``ctx`` exceeds 255 bytes.
        """
        if len(ctx) > 255:
            raise InvalidSignature("Context length exceeds 255 bytes")
        label = _get_label(domain_oid)
        length_bytes = len(ctx).to_bytes(1, "little", signed=False)
        m_prime = PREFIX + label + length_bytes + ctx
        m_prime += _compute_prehash(oid=domain_oid, data=data)
        return m_prime, label

    def _prepare_input(self, data: bytes, ctx: bytes, use_pss: bool) -> tuple:
        return self.prepare_sig_input(self.get_oid(use_pss=use_pss), data, ctx)


class CompositeSigPublicKey(
    _CompositeSigKey[MLDSAPublicKey],
    AbstractCompositePublicKey[MLDSAPublicKey, HybridSigTradPub],
    HybridSigPublicKey[MLDSAPublicKey],
):
    """Composite Signature public key."""

    def __init__(self, pq_key: MLDSAPublicKey, trad_key: HybridSigTradPub, *, use_pss: bool = True) -> None:
        """Initialise the composite public key.

        :param pq_key: ML-DSA public key half.
        :param trad_key: Traditional public key half.
        :param use_pss: Whether the OID of a key with an RSA half is the one for RSA-PSS or for PKCS#1 v1.5. The key
            data does not tell. Ignored for every other traditional key.
        """
        super().__init__(pq_key, trad_key)
        self._use_pss = use_pss

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the composite signature algorithm names; an RSA-PSS name ends with ``-pss``."""
        return list(COMPOSITE_SIG_NAME_TO_OID)

    def _verify_trad(self, data: bytes, signature: bytes, use_pss: bool) -> None:
        oid = self.get_oid(use_pss=use_pss)

        if isinstance(self._trad_key, rsa.RSAPublicKey):
            hash_alg = _get_inner_hash(oid)
            self._trad_key.verify(
                signature=signature, data=data, padding=_get_rsa_padding(use_pss, hash_alg), algorithm=hash_alg
            )
        elif isinstance(self._trad_key, ec.EllipticCurvePublicKey):
            self._trad_key.verify(signature, data, ec.ECDSA(_get_inner_hash(oid)))
        elif isinstance(self._trad_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            self._trad_key.verify(signature, data)
        else:
            raise InvalidKeyCombination(
                f"Unsupported traditional key type for verification. Got: {type(self._trad_key)}"
            )

    def verify(
        self,
        data: bytes,
        signature: bytes,
        ctx: bytes = b"",
        use_pss: bool = False,
    ) -> None:
        """Verify a composite signature over ``data``.

        :param data: Original message that was signed.
        :param signature: Concatenated ML-DSA + traditional signature bytes.
        :param ctx: User-supplied context string (max 255 bytes).
        :param use_pss: Match the RSA-PSS / PKCS#1 v1.5 variant the signer used.
        :raises cryptography.exceptions.InvalidSignature: If either component fails to verify.
        """
        mldsa_sig = signature[: self.pq_key.sig_size]
        trad_sig = signature[self.pq_key.sig_size :]
        m_prime, label = self._prepare_input(data=data, ctx=ctx, use_pss=use_pss)
        self.pq_key.verify(data=m_prime, signature=mldsa_sig, ctx=label)
        self._verify_trad(data=m_prime, signature=trad_sig, use_pss=use_pss)

    def to_spki(
        self,
        use_pss: Optional[bool] = None,
    ) -> rfc5280.SubjectPublicKeyInfo:
        """Serialise this key into a ``SubjectPublicKeyInfo`` structure.

        :param use_pss: Optional override forwarded to :meth:`get_oid`.
        """
        alg_id = rfc5280.SubjectPublicKeyInfo()
        alg_id["algorithm"]["algorithm"] = self.get_oid(use_pss=use_pss)
        alg_id["subjectPublicKey"] = univ.BitString.fromOctetString(self.public_bytes_raw())
        return alg_id


class CompositeSigPrivateKey(
    _CompositeSigKey[MLDSAPrivateKey],
    AbstractCompositePrivateKey[MLDSAPrivateKey, HybridSigTradPriv],
    HybridSigPrivateKey[MLDSAPrivateKey],
):
    """Composite Signature private key."""

    def __init__(self, pq_key: MLDSAPrivateKey, trad_key: HybridSigTradPriv, *, use_pss: bool = True) -> None:
        """Initialise the composite private key.

        :param pq_key: ML-DSA private key half.
        :param trad_key: Traditional private key half.
        :param use_pss: As for :class:`CompositeSigPublicKey`. It does not change the default of :meth:`sign`.
        """
        super().__init__(pq_key, trad_key)
        self._use_pss = use_pss

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the composite signature algorithm names; an RSA-PSS name ends with ``-pss``."""
        return CompositeSigPublicKey.supported_algorithms()

    def public_key(self) -> CompositeSigPublicKey:
        """Return the matching composite public key."""
        return CompositeSigPublicKey(
            self._pq_key.public_key(),
            self._trad_key.public_key(),
            use_pss=self._use_pss,
        )

    def _get_trad_key_name(self, use_pss: bool = False) -> str:
        if isinstance(self._trad_key, rsa.RSAPrivateKey):
            key_size = self._get_rsa_size(self._trad_key.key_size)
            suffix = "-pss" if use_pss else ""
            return f"rsa{key_size}{suffix}"
        if isinstance(self._trad_key, ec.EllipticCurvePrivateKey):
            return f"ecdsa-{self._trad_key.curve.name}"
        if isinstance(self._trad_key, ed25519.Ed25519PrivateKey):
            return "ed25519"
        if isinstance(self._trad_key, ed448.Ed448PrivateKey):
            return "ed448"
        raise InvalidKeyCombination(f"Unsupported traditional key type: {type(self._trad_key)}")

    def _sign_trad(self, data: bytes, use_pss: bool) -> bytes:
        oid = self.get_oid(use_pss=use_pss)

        if isinstance(self._trad_key, rsa.RSAPrivateKey):
            hash_alg = _get_inner_hash(oid)
            return self._trad_key.sign(data=data, padding=_get_rsa_padding(use_pss, hash_alg), algorithm=hash_alg)
        if isinstance(self._trad_key, ec.EllipticCurvePrivateKey):
            return self._trad_key.sign(data, ec.ECDSA(_get_inner_hash(oid)))
        if isinstance(self._trad_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            return self._trad_key.sign(data)
        raise InvalidKeyCombination(f"Unsupported traditional key type for signing. Got: {type(self._trad_key)}")

    def sign(
        self,
        data: bytes,
        ctx: bytes = b"",
        use_pss: bool = False,
    ) -> bytes:
        """Produce a composite signature over ``data``.

        :param data: Message to sign.
        :param ctx: User-supplied context string (max 255 bytes).
        :param use_pss: When true and the traditional key is RSA, sign with
            RSA-PSS; otherwise PKCS#1 v1.5.
        :raises ValueError: If ``ctx`` exceeds 255 bytes.
        """
        if len(ctx) > 255:
            raise ValueError("Context length exceeds 255 bytes")
        m_prime, label = self._prepare_input(data=data, ctx=ctx, use_pss=use_pss)
        mldsa_sig = self._pq_key.sign(data=m_prime, ctx=label)
        trad_sig = self._sign_trad(data=m_prime, use_pss=use_pss)
        return mldsa_sig + trad_sig

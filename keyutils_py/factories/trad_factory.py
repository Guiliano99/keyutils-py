# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Factory for generating traditional (RSA/DSA/EC/EdDSA/DH) private keys."""

from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, ClassVar, Dict, List, Optional, Tuple

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc5280, rfc5480, rfc5958, rfc9481

from keyutils_py.exceptions import BadAlg, BadAsn1Data, InvalidKeyData, MismatchingKey
from keyutils_py.factories.abstract_factory import AbstractKeyFactory
from keyutils_py.keys.trad_kem_keys import RSADecapKey, RSAEncapKey
from keyutils_py.oids import (
    DSA_OID_2_NAME,
    dh_key_agreement,
    get_curve_instance,
    id_rsa_kem_spki,
    may_return_oid_to_name,
)
from keyutils_py.types import (
    DHPrivateKey,
    DHPublicKey,
    DSAPrivateKey,
    DSAPublicKey,
    PrivateKey,
    PublicKey,
    TradPrivateKey,
)
from keyutils_py.utils import encode_to_der


@dataclass(frozen=True)
class _TradAlgorithm:
    """One algorithm whose keys are loaded by :class:`TradKeyFactory`.

    :param name: Name of the algorithm.
    :param load_public_key: Loads the DER bytes of a ``SubjectPublicKeyInfo``.
    :param load_private_key: Loads the DER bytes of an unencrypted ``OneAsymmetricKey``.
    :param signature_oids: Signature algorithm OIDs that identify a key of this algorithm when generating by
        ``AlgorithmIdentifier``.
    :param from_alg_id: Whether :meth:`TradKeyFactory.trad_algorithm_name` gives the name for these OIDs. It is
        ``False`` for DH, which is not generated from an ``AlgorithmIdentifier``, for RSA-KEM, and for the keys
        of ``cryptography``, whose identifiers :func:`keyutils_py.keyutils.generate_key_based_on_alg_id` reads itself.
    :param compare_public_key: Whether the factory compares the public key in a ``OneAsymmetricKey`` with the private
        key. ``load_private_key`` then gets a structure without it: ``cryptography`` does not tell a public key that
        does not match from a malformed key. The DSA and DH classes compare it themselves.
    """

    name: str
    load_public_key: Callable[[bytes], Any]
    load_private_key: Callable[[bytes], Any]
    signature_oids: Tuple[univ.ObjectIdentifier, ...] = ()
    from_alg_id: bool = True
    compare_public_key: bool = False


def _cryptography_key(name: str) -> _TradAlgorithm:
    """Return the entry of an algorithm whose keys are those of the ``cryptography`` library."""
    return _TradAlgorithm(
        name,
        serialization.load_der_public_key,
        partial(serialization.load_der_private_key, password=None),
        from_alg_id=False,
        compare_public_key=True,
    )


class TradKeyFactory(AbstractKeyFactory):
    """Factory for traditional (RSA, DSA, ECDSA, EdDSA, X25519, X448, DH) private keys.

    DSA, DH and RSA-KEM keys are ``keyutils_py`` classes, the others are the keys of ``cryptography``.
    """

    # Public key algorithm OID -> the algorithm it names; DH has two (X9.42 and PKCS #3).
    _TRAD_ALGORITHMS: ClassVar[Dict[univ.ObjectIdentifier, _TradAlgorithm]] = {
        rfc5480.id_dsa: _TradAlgorithm("dsa", DSAPublicKey.load, DSAPrivateKey.load, tuple(DSA_OID_2_NAME)),
        rfc3279.dhpublicnumber: _TradAlgorithm("dh", DHPublicKey.load, DHPrivateKey.load, from_alg_id=False),
        dh_key_agreement: _TradAlgorithm("dh", DHPublicKey.load, DHPrivateKey.load, from_alg_id=False),
        rfc9481.rsaEncryption: _cryptography_key("rsa"),
        rfc9481.id_RSASSA_PSS: _cryptography_key("rsa"),
        id_rsa_kem_spki: _TradAlgorithm(
            "rsa-kem", RSAEncapKey.from_spki, RSADecapKey.from_pkcs8, from_alg_id=False, compare_public_key=True
        ),
        rfc5480.id_ecPublicKey: _cryptography_key("ecdsa"),
        rfc9481.id_Ed25519: _cryptography_key("ed25519"),
        rfc9481.id_Ed448: _cryptography_key("ed448"),
        rfc9481.id_X25519: _cryptography_key("x25519"),
        rfc9481.id_X448: _cryptography_key("x448"),
    }

    @staticmethod
    def is_trad_oid(oid: univ.ObjectIdentifier) -> bool:
        """Return ``True`` for the key OIDs that this factory loads."""
        return oid in TradKeyFactory._TRAD_ALGORITHMS

    @staticmethod
    def trad_algorithm_name(oid: univ.ObjectIdentifier) -> Optional[str]:
        """Return the name of the algorithm to generate for ``oid``, or ``None``, see ``from_alg_id``.

        ``oid`` is either the public key algorithm OID or one of the algorithm's signature OIDs; the name can be
        passed to :meth:`generate_trad_key`.
        """
        for key_oid, algorithm in TradKeyFactory._TRAD_ALGORITHMS.items():
            if algorithm.from_alg_id and (oid == key_oid or oid in algorithm.signature_oids):
                return algorithm.name
        return None

    @staticmethod
    def supported_algorithms() -> List[str]:
        """Return the list of traditional algorithm names this factory can generate."""
        return ["rsa", "dsa", "ecdsa", "ecdh", "ec", "ecc", "ed25519", "ed448", "x25519", "x448", "dh"]

    @staticmethod
    def get_supported_keys() -> List[str]:
        """Return the supported algorithm names (alias of :meth:`supported_algorithms`)."""
        return TradKeyFactory.supported_algorithms()

    @staticmethod
    def generate_key_by_name(algorithm: str, **params) -> TradPrivateKey:  # type: ignore[override]
        """Generate a traditional private key by algorithm name.

        :param algorithm: One of the names returned by :meth:`supported_algorithms`.
        :param params: Algorithm-specific keyword parameters (e.g. ``length``,
            ``curve``) forwarded to :meth:`generate_trad_key`.
        """
        return TradKeyFactory.generate_trad_key(algorithm, **params)

    @staticmethod
    def load_public_key_from_spki(spki: rfc5280.SubjectPublicKeyInfo) -> PublicKey:
        """Load a traditional public key from a ``SubjectPublicKeyInfo``.

        The parameters of ``id-RSASSA-PSS`` and ``id-rsa-kem-spki`` are not kept.

        :param spki: The ``SubjectPublicKeyInfo`` to decode.
        :raises InvalidKeyData: If the key is malformed or inconsistent.
        :raises BadAlg: If the parameters name something that is not supported, e.g. a curve.
        :raises NotImplementedError: For an algorithm that is not traditional or not known.
        """
        oid = spki["algorithm"]["algorithm"]
        TradKeyFactory._require_trad_oid(oid)
        # The loaders read DER, so take off the tag that the field of another structure has, such as a CertTemplate.
        untagged = rfc5280.SubjectPublicKeyInfo()
        untagged["algorithm"] = spki["algorithm"]
        untagged["subjectPublicKey"] = spki["subjectPublicKey"]
        return TradKeyFactory._load(TradKeyFactory._TRAD_ALGORITHMS[oid].load_public_key, untagged, "public", oid)

    @staticmethod
    def _load(load: Callable[[bytes], Any], structure: univ.Sequence, kind: str, oid: univ.ObjectIdentifier) -> Any:
        """Call ``load`` with the DER bytes of ``structure`` and raise the errors of this package."""
        try:
            return load(encode_to_der(structure))
        except UnsupportedAlgorithm as err:
            raise BadAlg(f"The {may_return_oid_to_name(oid)} {kind} key is not supported: {err}") from err
        except (ValueError, BadAsn1Data) as err:
            raise InvalidKeyData(f"The {may_return_oid_to_name(oid)} {kind} key is malformed: {err}") from err

    @staticmethod
    def validate_alg_id(alg_id: rfc5280.AlgorithmIdentifier) -> None:
        """Check that ``alg_id`` names an algorithm that loads through this factory.

        :param alg_id: Algorithm identifier to validate.
        :raises NotImplementedError: For any other algorithm.
        """
        TradKeyFactory._require_trad_oid(alg_id["algorithm"])

    @staticmethod
    def _require_trad_oid(oid: univ.ObjectIdentifier) -> None:
        if not TradKeyFactory.is_trad_oid(oid):
            raise NotImplementedError(
                f"Loading traditional keys of the algorithm {oid} is not implemented in this package."
            )

    @classmethod
    def _load_private_key_from_pkcs8(
        cls,
        alg_id: rfc5280.AlgorithmIdentifier,
        private_key_bytes: bytes,
        public_key_bytes: Optional[bytes] = None,
    ) -> PrivateKey:
        oid = alg_id["algorithm"]
        algorithm = cls._TRAD_ALGORITHMS[oid]
        compare = algorithm.compare_public_key and public_key_bytes is not None
        # The loaders parse the whole PKCS#8 structure, so rebuild it from the parts.
        one_asym_key = rfc5958.OneAsymmetricKey()
        one_asym_key["version"] = 0 if compare or public_key_bytes is None else 1
        one_asym_key["privateKeyAlgorithm"] = alg_id
        one_asym_key["privateKey"] = private_key_bytes
        AbstractKeyFactory._set_public_key_in_one_asym_key(one_asym_key, None if compare else public_key_bytes)
        private_key = cls._load(algorithm.load_private_key, one_asym_key, "private", oid)
        if compare:
            spki = rfc5280.SubjectPublicKeyInfo()
            spki["algorithm"] = alg_id
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(public_key_bytes)
            if cls.load_public_key_from_spki(spki) != private_key.public_key():
                raise MismatchingKey("The public key does not match the private key.")
        return private_key

    # ------------------------------------------------------------------
    # Key generation
    # ------------------------------------------------------------------

    @staticmethod
    def generate_ec_key(algorithm: str, curve: Optional[str] = None) -> TradPrivateKey:
        """Generate an elliptic-curve private key for the given algorithm."""
        if algorithm in ["ecdh", "ecdsa", "ecc", "ec"]:
            if curve is None:
                curve = "secp256r1"
            return ec.generate_private_key(curve=get_curve_instance(curve_name=curve))
        if algorithm == "ed25519":
            return ed25519.Ed25519PrivateKey.generate()
        if algorithm == "ed448":
            return ed448.Ed448PrivateKey.generate()
        if algorithm == "x25519":
            return x25519.X25519PrivateKey.generate()
        if algorithm == "x448":
            return x448.X448PrivateKey.generate()
        raise ValueError(f"Unsupported EC/EdDSA algorithm: {algorithm!r}")

    @staticmethod
    def generate_dh_key(
        p: Optional[int] = None,
        g: int = 2,
        secret_scalar: Optional[int] = None,
        length: int = 2048,
    ) -> DHPrivateKey:
        """Generate a Diffie-Hellman private key.

        Without ``p``, ``length`` selects the RFC 7919 group of that size (``g`` must be 2).
        """
        return DHPrivateKey.generate(key_size=length, p=p, g=g, secret_scalar=secret_scalar)

    @staticmethod
    def generate_rsa_key(length: int = 2048, public_exponent: int = 65537) -> rsa.RSAPrivateKey:
        """Generate an RSA key with the requested modulus size and public exponent."""
        return rsa.generate_private_key(public_exponent=public_exponent, key_size=length)

    @staticmethod
    def generate_trad_key(algorithm: str = "rsa", **params) -> TradPrivateKey:
        """Generate a traditional private key.

        Supported: ``rsa``, ``dsa``, ``ecdsa``, ``ecdh``, ``ec``, ``ecc``, ``ed25519``,
        ``ed448``, ``x25519``, ``x448``, ``dh``.
        """
        algorithm = algorithm.lower()

        if algorithm == "bad_rsa_key":
            from cryptography.hazmat.bindings._rust import (
                openssl as rust_openssl,  # pylint: disable=import-outside-toplevel
            )

            return rust_openssl.rsa.generate_private_key(65537, 512)  # type: ignore[return-value]

        if algorithm == "rsa":
            length, exponent = params.get("length"), params.get("public_exponent")
            return TradKeyFactory.generate_rsa_key(
                length=2048 if length is None else int(length), public_exponent=65537 if exponent is None else exponent
            )

        if algorithm == "dsa":
            return DSAPrivateKey.generate(key_size=int(params.get("length", 2048)), domain=params.get("domain"))

        if algorithm in {"ed25519", "ed448", "x25519", "x448", "ecdh", "ecdsa", "ecc", "ec"}:
            curve = params.get("curve", "secp256r1")
            return TradKeyFactory.generate_ec_key(algorithm, curve)

        if algorithm == "dh":
            return TradKeyFactory.generate_dh_key(
                p=params.get("p"),
                g=params.get("g", 2),
                secret_scalar=params.get("secret_scalar"),
                length=int(params.get("length", 2048)),
            )

        raise ValueError(f"Unsupported traditional algorithm: {algorithm!r}")

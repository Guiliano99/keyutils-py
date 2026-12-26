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
from typing import ClassVar, Dict, List, Optional, Tuple, Type

from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc5280, rfc5480, rfc5958

from keyutils_py.factories.abstract_factory import AbstractKeyFactory
from keyutils_py.oids import DSA_OID_2_NAME, dh_key_agreement, get_curve_instance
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
    """One algorithm whose keys are the ``keyutils_py`` wrapper classes.

    :param name: Algorithm name accepted by :meth:`TradKeyFactory.generate_trad_key`.
    :param public_key_class: Public key class, with a ``load(der)`` classmethod.
    :param private_key_class: Private key class, with a ``load(der)`` classmethod.
    :param signature_oids: Signature algorithm OIDs that identify a key of this algorithm when generating by
        ``AlgorithmIdentifier``.
    :param from_alg_id: Whether a key is generated from an ``AlgorithmIdentifier`` of this algorithm.
    """

    name: str
    public_key_class: Type
    private_key_class: Type
    signature_oids: Tuple[univ.ObjectIdentifier, ...] = ()
    from_alg_id: bool = True


class TradKeyFactory(AbstractKeyFactory):
    """Factory for traditional (RSA, DSA, ECDSA, EdDSA, X25519, X448, DH) private keys.

    Keys of the algorithms in ``_TRAD_ALGORITHMS`` (DSA and DH) are the ``keyutils_py`` wrapper classes and
    load through this factory; the other traditional keys are not loaded here.
    """

    # Public key algorithm OID -> the algorithm it names; DH has two (X9.42 and PKCS #3).
    _TRAD_ALGORITHMS: ClassVar[Dict[univ.ObjectIdentifier, _TradAlgorithm]] = {
        rfc5480.id_dsa: _TradAlgorithm("dsa", DSAPublicKey, DSAPrivateKey, tuple(DSA_OID_2_NAME)),
        rfc3279.dhpublicnumber: _TradAlgorithm("dh", DHPublicKey, DHPrivateKey, from_alg_id=False),
        dh_key_agreement: _TradAlgorithm("dh", DHPublicKey, DHPrivateKey, from_alg_id=False),
    }

    @staticmethod
    def is_trad_oid(oid: univ.ObjectIdentifier) -> bool:
        """Return ``True`` for key OIDs this factory loads, ``id-dsa`` and the two DH OIDs."""
        return oid in TradKeyFactory._TRAD_ALGORITHMS

    @staticmethod
    def trad_algorithm_name(oid: univ.ObjectIdentifier) -> Optional[str]:
        """Return the name of the wrapped algorithm to generate for ``oid``, or ``None``.

        ``oid`` is either the public key algorithm OID or one of the algorithm's signature OIDs; the name can be
        passed to :meth:`generate_trad_key`. DH keys are not generated from an ``AlgorithmIdentifier``, so the
        DH OIDs give ``None``.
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
        """Load a DSA or DH public key from a ``SubjectPublicKeyInfo``.

        :param spki: The ``SubjectPublicKeyInfo`` to decode.
        :raises InvalidKeyData: If the key is malformed or inconsistent.
        :raises NotImplementedError: For any other algorithm; RSA, EC, EdDSA, X25519 and X448 keys are not
            loaded here, use ``cryptography`` directly.
        """
        oid = spki["algorithm"]["algorithm"]
        TradKeyFactory._require_trad_oid(oid)
        public_key_class = TradKeyFactory._TRAD_ALGORITHMS[oid].public_key_class
        # The loaders read DER, so take off the tag that the field of another structure has, such as a CertTemplate.
        untagged = rfc5280.SubjectPublicKeyInfo()
        untagged["algorithm"] = spki["algorithm"]
        untagged["subjectPublicKey"] = spki["subjectPublicKey"]
        return public_key_class.load(encode_to_der(untagged))

    @staticmethod
    def validate_alg_id(alg_id: rfc5280.AlgorithmIdentifier) -> None:
        """Check that ``alg_id`` names an algorithm that loads through this factory (DSA or DH).

        :param alg_id: Algorithm identifier to validate.
        :raises NotImplementedError: For any other algorithm.
        """
        TradKeyFactory._require_trad_oid(alg_id["algorithm"])

    @staticmethod
    def _require_trad_oid(oid: univ.ObjectIdentifier) -> None:
        if not TradKeyFactory.is_trad_oid(oid):
            raise NotImplementedError(
                f"Loading keys of the algorithm {oid} is not implemented in this package: "
                "only DSA and DH keys are loaded, not RSA, EC, EdDSA, X25519 or X448 keys. "
                "Use the cryptography library directly."
            )

    @classmethod
    def _load_private_key_from_pkcs8(
        cls,
        alg_id: rfc5280.AlgorithmIdentifier,
        private_key_bytes: bytes,
        public_key_bytes: Optional[bytes] = None,
    ) -> PrivateKey:
        # The wrapper parses the whole PKCS#8 structure, so rebuild it from the parts.
        one_asym_key = rfc5958.OneAsymmetricKey()
        one_asym_key["version"] = 0 if public_key_bytes is None else 1
        one_asym_key["privateKeyAlgorithm"] = alg_id
        one_asym_key["privateKey"] = private_key_bytes
        AbstractKeyFactory._set_public_key_in_one_asym_key(one_asym_key, public_key_bytes)
        private_key_class = cls._TRAD_ALGORITHMS[alg_id["algorithm"]].private_key_class
        return private_key_class.load(encode_to_der(one_asym_key))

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

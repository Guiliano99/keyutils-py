# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

# pylint: disable=redefined-builtin

"""Abstract public/private key wrapper classes.

Copy of ``cmp-test-suite/pq_logic/keys/abstract_wrapper_keys.py`` with
imports rewired to :mod:`keyutils_py.oids`.
"""

import base64
import textwrap
from abc import ABC, abstractmethod
from typing import Any, List, Optional, Tuple, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey, Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pyasn1.type import tag, univ
from pyasn1_alt_modules import rfc5280, rfc5958

from keyutils_py.oids import PQ_NAME_2_OID
from keyutils_py.utils import encode_to_der, try_decode_pyasn1

ECSignKey = Union[ec.EllipticCurvePrivateKey, Ed25519PrivateKey, Ed448PrivateKey]
ECVerifyKey = Union[ec.EllipticCurvePublicKey, Ed25519PublicKey, Ed448PublicKey]

ECDHPublicKey = Union[ec.EllipticCurvePublicKey, x25519.X25519PublicKey, x448.X448PublicKey]
ECDHPrivateKey = Union[ec.EllipticCurvePrivateKey, x25519.X25519PrivateKey, x448.X448PrivateKey]

HybridKEMTradPub = Union["TradKEMPublicKey", ECDHPublicKey]
HybridKEMTradPriv = Union["TradKEMPrivateKey", ECDHPrivateKey]
HybridSigTradPub = Union[rsa.RSAPublicKey, ECVerifyKey]
HybridSigTradPriv = Union[rsa.RSAPrivateKey, ECSignKey]

HybridTradPubComp = Union[HybridKEMTradPub, HybridSigTradPub]
HybridTradPrivComp = Union[HybridKEMTradPriv, HybridSigTradPriv]


class BaseKey(ABC):
    """Abstract base class shared by all key types."""

    _name: str

    @property
    def name(self) -> str:
        """Return the canonical lowercase algorithm name."""
        return self._name.lower()

    @abstractmethod
    def get_oid(self) -> univ.ObjectIdentifier:
        """Return the Object Identifier of the key."""

    @property
    @abstractmethod
    def key_size(self) -> int:
        """Return the size of the key in bytes."""

    def _get_header_name(self) -> bytes:
        return b"BASE"


class WrapperPublicKey(BaseKey):
    """Abstract public key with ``cryptography``-style serialisation helpers."""

    _public_key_bytes: bytes

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is the same key type with identical raw public bytes."""
        if type(other) is not type(self):
            return False
        assert isinstance(other, WrapperPublicKey)
        return self._public_key_bytes == other._public_key_bytes

    @abstractmethod
    def _export_public_key(self) -> bytes:
        """Return the public key as raw bytes (no ASN.1 wrapping)."""

    @abstractmethod
    def _get_subject_public_key(self) -> bytes:
        """Return the bytes that go inside ``SubjectPublicKeyInfo.subjectPublicKey``."""

    def _to_spki(self) -> bytes:
        spki = rfc5280.SubjectPublicKeyInfo()
        spki["algorithm"]["algorithm"] = self.get_oid()
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(self._get_subject_public_key())
        return encode_to_der(spki)

    def public_bytes(
        self,
        encoding: Optional[Encoding] = None,
        format: PublicFormat = PublicFormat.SubjectPublicKeyInfo,
    ) -> bytes:
        """Serialise the public key.

        :param encoding: Output encoding (``Raw``, ``DER`` or ``PEM``). Defaults to ``Raw`` for the ``Raw`` format
            and ``DER`` otherwise.
        :param format: Output format (``Raw`` or ``SubjectPublicKeyInfo``).
        :raises ValueError: For unsupported encoding / format combinations.
        """
        if encoding is None:
            encoding = Encoding.Raw if format == PublicFormat.Raw else Encoding.DER

        if encoding == Encoding.Raw and format == PublicFormat.Raw:
            return self._export_public_key()

        if encoding == Encoding.DER:
            if format == PublicFormat.SubjectPublicKeyInfo:
                return self._to_spki()
            raise ValueError(f"Unsupported format for DER encoding: {format}")

        if encoding == Encoding.PEM:
            if format != PublicFormat.SubjectPublicKeyInfo:
                raise ValueError(f"Unsupported format for PEM encoding: {format}")
            data = self._to_spki()
            b64 = "\n".join(textwrap.wrap(base64.b64encode(data).decode("ascii"), width=64))
            header = (
                self._get_header_name().decode("ascii")
                if isinstance(self._get_header_name(), bytes)
                else self._get_header_name()
            )
            return f"-----BEGIN {header} PUBLIC KEY-----\n{b64}\n-----END {header} PUBLIC KEY-----\n".encode("ascii")

        raise ValueError(f"Unsupported encoding: {encoding}")


class WrapperPrivateKey(BaseKey):
    """Abstract private key with ``cryptography``-style serialisation helpers."""

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is the same concrete type with an equal public key."""
        if type(other) is not type(self):
            return False
        assert isinstance(other, WrapperPrivateKey)
        return self.public_key() == other.public_key()

    @abstractmethod
    def public_key(self) -> WrapperPublicKey:
        """Return the matching public key."""

    @abstractmethod
    def _export_private_key(self) -> bytes:
        """Return the bytes that go inside ``OneAsymmetricKey.privateKey``."""

    def _to_one_asym_key(self) -> bytes:
        one_asym_key = rfc5958.OneAsymmetricKey()
        one_asym_key["version"] = 0
        one_asym_key["privateKeyAlgorithm"]["algorithm"] = self.get_oid()
        one_asym_key["privateKey"] = univ.OctetString(self._export_private_key())
        return encode_to_der(one_asym_key)

    def private_bytes(
        self,
        encoding: Encoding = Encoding.PEM,
        format: PrivateFormat = PrivateFormat.PKCS8,
        encryption_algorithm: Union[NoEncryption, BestAvailableEncryption] = NoEncryption(),
    ) -> bytes:
        """Serialise the private key as PKCS#8 (DER or PEM, optionally encrypted).

        :param encoding: Output encoding (``DER`` or ``PEM``).
        :param format: Output format; only ``PKCS8`` is supported.
        :param encryption_algorithm: Optional PEM encryption (``BestAvailableEncryption``).
        :raises ValueError: For unsupported format or encryption combinations.
        :raises NotImplementedError: For unsupported encoding values.
        """
        if format != PrivateFormat.PKCS8:
            raise ValueError("Only PKCS8 format is supported.")

        # Fail closed: an unknown encryption type must never fall through to plaintext output.
        if not isinstance(encryption_algorithm, (NoEncryption, BestAvailableEncryption)):
            raise ValueError(f"Unsupported encryption for {type(self).__name__}: {encryption_algorithm!r}")

        if not isinstance(encryption_algorithm, serialization.NoEncryption) and encoding == Encoding.DER:
            raise ValueError("Encryption is not supported for DER encoding, only for PEM.")

        if encoding == Encoding.DER:
            return self._to_one_asym_key()

        if encoding == Encoding.PEM and isinstance(encryption_algorithm, serialization.BestAvailableEncryption):
            from keyutils_py.keys.key_pyasn1_utils import encrypt_private_key_pkcs8_pem

            return encrypt_private_key_pkcs8_pem(
                private_key_der=self._to_one_asym_key(),
                password=encryption_algorithm.password,
            )

        if encoding == Encoding.PEM:
            data = self._to_one_asym_key()
            header = self._get_header_name()
            if isinstance(header, bytes):
                header = header.decode("ascii")
            b64 = "\n".join(textwrap.wrap(base64.b64encode(data).decode("ascii"), width=64))
            return (f"-----BEGIN {header} PRIVATE KEY-----\n{b64}\n-----END {header} PRIVATE KEY-----\n").encode(
                "ascii"
            )

        raise NotImplementedError(f"The encoding is not supported. Encoding: {encoding} .Format: {format}.")


class KEMPublicKey(WrapperPublicKey, ABC):
    """Abstract base class for KEM public keys."""

    @abstractmethod
    def encaps(self) -> Tuple[bytes, bytes]:
        """Encapsulate a shared secret. Returns ``(shared_secret, ciphertext)``."""

    @property
    def ct_length(self) -> int:
        """Return the length of the ciphertext."""
        return len(self.encaps()[1])


class KEMPrivateKey(WrapperPrivateKey, ABC):
    """Abstract base class for KEM private keys."""

    @abstractmethod
    def decaps(self, ct: bytes) -> bytes:
        """Decapsulate the ciphertext to recover the shared secret."""

    @abstractmethod
    def public_key(self) -> KEMPublicKey:
        """Return the matching KEM public key."""

    @property
    def ct_length(self) -> int:
        """Return the length of the ciphertext."""
        return self.public_key().ct_length


class AlgorithmFamily(ABC):
    """Base of the key classes that name the algorithms of their family.

    The list of the class is the one place that names the family: the name check of the class and the
    factories read it. The private class returns the list of its public class.
    """

    @classmethod
    @abstractmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the algorithm names of this key family, as a new list.

        The names do not depend on liboqs: a listed name can still raise ``MissingOQSDependencyError``.
        """


class PQPublicKey(WrapperPublicKey, AlgorithmFamily, ABC):
    """Post-quantum public key base class."""

    _other_name: str
    _public_key_bytes: bytes

    def __init__(self, alg_name: str, public_key: bytes) -> None:
        """Initialise the PQ public key.

        :param alg_name: Canonical algorithm name (e.g. ``ml-kem-768``).
        :param public_key: Raw public-key bytes.
        """
        self._public_key_bytes = public_key
        self._name, self._other_name = self._check_name(alg_name)
        self._initialize_key()

    def __eq__(self, other: Any) -> bool:
        """Return True if ``other`` is the same type and algorithm with identical raw bytes.

        The bytes are not enough: for example, all SLH-DSA parameter sets of one security level share a key size.
        """
        if type(other) is not type(self):
            return False
        return self.name == other.name and self._public_key_bytes == other._public_key_bytes

    @abstractmethod
    def _initialize_key(self) -> None:
        """Initialise any backend state held by the concrete subclass."""

    def _get_header_name(self) -> bytes:
        return b"PQ"

    def public_bytes_raw(self) -> bytes:
        """Return the raw PQ public-key bytes."""
        return self._public_key_bytes

    def _export_public_key(self) -> bytes:
        return self._public_key_bytes

    def get_oid(self) -> univ.ObjectIdentifier:
        """Return the PQ algorithm OID derived from the key name."""
        return PQ_NAME_2_OID[self.name]

    @abstractmethod
    def _check_name(self, name: str) -> Tuple[str, str]:
        """Validate ``name`` and return ``(canonical_name, backend_name)``."""

    @classmethod
    def from_public_bytes(cls, data: bytes, name: str) -> "PQPublicKey":
        """Build a PQ public key from raw bytes.

        :param data: Raw public-key bytes.
        :param name: Canonical algorithm name.
        :raises ValueError: If ``data`` does not match the expected key size.
        """
        key = cls(name, data)  # type: ignore[call-arg]
        if len(data) != key.key_size:
            raise ValueError(f"Invalid key size. Expected {key.key_size}, but got: {len(data)}")
        return key

    def _get_subject_public_key(self) -> bytes:
        return self._public_key_bytes

    @property
    def key_size(self) -> int:
        """Return the raw public-key length in bytes."""
        return len(self.public_bytes_raw())


class PQPrivateKey(WrapperPrivateKey, AlgorithmFamily, ABC):
    """Post-quantum private key base class."""

    _other_name: str
    _seed: Optional[bytes]
    _private_key_bytes: bytes
    _public_key_bytes: bytes

    def __init__(
        self,
        alg_name: str,
        private_bytes: Optional[bytes] = None,
        public_key: Optional[bytes] = None,
        seed: Optional[bytes] = None,
    ) -> None:
        """Initialise the PQ private key.

        :param alg_name: Canonical algorithm name (e.g. ``ml-dsa-65``).
        :param private_bytes: Raw private-key bytes (optional if ``seed`` is given).
        :param public_key: Raw public-key bytes paired with ``private_bytes``.
        :param seed: Optional seed used to derive both halves deterministically.
        """
        self._name, self._other_name = self._check_name(alg_name)
        self._private_key_bytes = private_bytes  # type: ignore[assignment]
        self._public_key_bytes = public_key  # type: ignore[assignment]
        self._seed = seed
        self._initialize_key()

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is the same type and algorithm with identical expanded private bytes.

        The public key is not enough: it leaves out, for example, the implicit rejection secret of ML-KEM
        and the state of a stateful key, so a key that has signed differs from its older copy.
        """
        if type(other) is not type(self):
            return False
        assert isinstance(other, PQPrivateKey)
        return self.name == other.name and self.private_bytes_raw() == other.private_bytes_raw()

    @property
    def name(self) -> str:
        """Return the canonical algorithm name."""
        return self._name

    def _initialize_key(self) -> None:
        if self._private_key_bytes is not None and self._public_key_bytes is not None:
            return
        if self._seed is not None:
            self._private_key_bytes, self._public_key_bytes, self._seed = self._from_seed(self._name, self._seed)
            return
        raise NotImplementedError("The private key cannot be initialised without a seed or private key.")

    @staticmethod
    def _from_seed(alg_name: str, seed: bytes) -> Tuple[bytes, bytes, bytes]:
        raise NotImplementedError("The method `_from_seed` is not implemented.")

    @classmethod
    def from_seed(cls, alg_name: str, seed: bytes) -> "PQPrivateKey":
        """Build a PQ private key by expanding ``seed``.

        :param alg_name: Canonical algorithm name.
        :param seed: Algorithm-specific seed bytes.
        """
        private_key, public_key, seed_out = cls._from_seed(alg_name, seed)
        return cls(alg_name, private_key, public_key, seed_out)  # type: ignore[call-arg]

    @abstractmethod
    def _check_name(self, name: str) -> Tuple[str, str]:
        """Validate ``name`` and return ``(canonical_name, backend_name)``."""

    def get_oid(self) -> univ.ObjectIdentifier:
        """Return the PQ algorithm OID derived from the key name."""
        return PQ_NAME_2_OID[self.name]

    def _to_one_asym_key(self) -> bytes:
        one_asym_key = rfc5958.OneAsymmetricKey()
        # MUST be version 1; otherwise liboqs generates a wrong key.
        one_asym_key["version"] = 1
        one_asym_key["privateKeyAlgorithm"]["algorithm"] = self.get_oid()
        one_asym_key["privateKey"] = univ.OctetString(self._export_private_key())
        public_key_asn1 = univ.BitString(hexValue=self.public_key().public_bytes_raw().hex()).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1)
        )
        one_asym_key["publicKey"] = public_key_asn1
        return encode_to_der(one_asym_key)

    def private_bytes_raw(self) -> bytes:
        """Return the raw PQ private-key bytes."""
        return self._private_key_bytes

    def _export_private_key(self) -> bytes:
        return self._seed or self._private_key_bytes

    @abstractmethod
    def public_key(self) -> PQPublicKey:
        """Return the matching public key."""


class TradKEMPublicKey[KeyT: Union[ECDHPublicKey, rsa.RSAPublicKey] = Union[ECDHPublicKey, rsa.RSAPublicKey]](
    KEMPublicKey, ABC
):
    """Abstract class for traditional KEM public keys."""

    _public_key: KeyT

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` wraps an identical traditional public key."""
        if not isinstance(other, TradKEMPublicKey):
            return False
        return self._public_key == other._public_key

    @property
    @abstractmethod
    def get_trad_name(self) -> str:
        """Return the name of the traditional algorithm."""

    @abstractmethod
    def encode(self) -> bytes:
        """Encode the public key as raw bytes."""


class TradKEMPrivateKey(KEMPrivateKey, ABC):
    """Abstract class for traditional KEM private keys."""

    @abstractmethod
    def decaps(self, ct: bytes) -> bytes:
        """Decapsulate the ciphertext to recover the shared secret."""

    @abstractmethod
    def encode(self) -> bytes:
        """Encode the private key as raw bytes."""

    @abstractmethod
    def public_key(self) -> TradKEMPublicKey:
        """Return the matching public key."""

    @property
    def ct_length(self) -> int:
        """Return the ciphertext length in bytes (delegated to the public key)."""
        return self.public_key().ct_length

    @property
    @abstractmethod
    def key_size(self) -> int:
        """Return the size of the key in bytes."""

    def get_oid(self) -> univ.ObjectIdentifier:
        """Return the OID of the underlying traditional KEM (delegated to the public key)."""
        return self.public_key().get_oid()

    @property
    def get_trad_name(self) -> str:
        """Return the canonical traditional name (delegated to the public key)."""
        return self.public_key().get_trad_name


class HybridPublicKey[PQT: PQPublicKey = PQPublicKey, TradT: HybridTradPubComp = HybridTradPubComp](
    WrapperPublicKey, AlgorithmFamily, ABC
):
    """Abstract class for hybrid public keys."""

    _pq_key: PQT
    _trad_key: TradT

    def __init__(self, pq_key: PQT, trad_key: TradT) -> None:
        """Initialise the hybrid public key.

        :param pq_key: Post-quantum public key half.
        :param trad_key: Traditional public key half.
        """
        self._pq_key = pq_key
        self._trad_key = trad_key

    def __eq__(self, other: Any) -> bool:
        """Return True if ``other`` is the same concrete type and hybrid name with identical halves."""
        if type(other) is not type(self):
            return False
        if other.name != self.name:
            return False
        return self._pq_key == other.pq_key and self._trad_key == other.trad_key

    @property
    def pq_key(self) -> PQT:
        """Return the post-quantum public key half."""
        return self._pq_key

    @property
    def trad_key(self) -> TradT:
        """Return the traditional public key half."""
        return self._trad_key


class HybridPrivateKey[PQT: PQPrivateKey = PQPrivateKey, TradT: HybridTradPrivComp = HybridTradPrivComp](
    WrapperPrivateKey, AlgorithmFamily, ABC
):
    """Abstract class for hybrid private keys."""

    _pq_key: PQT
    _trad_key: TradT

    def __init__(self, pq_key: PQT, trad_key: TradT) -> None:
        """Initialise the hybrid private key.

        :param pq_key: Post-quantum private key half.
        :param trad_key: Traditional private key half.
        """
        self._pq_key = pq_key
        self._trad_key = trad_key

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is the same concrete type and hybrid name with equal halves.

        The traditional halves are compared by their public keys, as ``cryptography`` private keys have no ``__eq__``.
        """
        if type(other) is not type(self):
            return False
        assert isinstance(other, HybridPrivateKey)
        return (
            self.name == other.name
            and self._pq_key == other.pq_key
            and self._trad_key.public_key() == other.trad_key.public_key()
        )

    @property
    def pq_key(self) -> PQT:
        """Return the post-quantum private key half."""
        return self._pq_key

    @property
    def trad_key(self) -> TradT:
        """Return the traditional private key half."""
        return self._trad_key

    @abstractmethod
    def public_key(self) -> HybridPublicKey:
        """Return the matching public key."""


class HybridSigPublicKey[PQT: PQPublicKey = PQPublicKey](HybridPublicKey[PQT, HybridSigTradPub], ABC):
    """A public key for a hybrid signature scheme."""

    _name: str = "hybrid-sig"

    @abstractmethod
    def verify(self, data: bytes, signature: bytes, ctx: bytes = b"", use_pss: bool = False) -> None:
        """Verify the signature, or raise ``InvalidSignature``.

        :param ctx: Context string that was signed with ``data``.
        :param use_pss: Whether an RSA half signed with RSASSA-PSS.
        """

    def _get_trad_key_name(self) -> str:
        if isinstance(self._trad_key, ec.EllipticCurvePublicKey):
            return "ecdsa-" + self._trad_key.curve.name
        if isinstance(self._trad_key, ed25519.Ed25519PublicKey):
            return "ed25519"
        if isinstance(self._trad_key, ed448.Ed448PublicKey):
            return "ed448"
        if isinstance(self._trad_key, rsa.RSAPublicKey):
            return f"rsa-{self._trad_key.key_size}"
        raise ValueError("Unsupported key type: " + str(type(self._trad_key)))

    @property
    def name(self) -> str:
        """Return the canonical hybrid signature name."""
        return f"{self._name}-{self._pq_key.name}-{self._get_trad_key_name()}"


class HybridSigPrivateKey[PQT: PQPrivateKey = PQPrivateKey](HybridPrivateKey[PQT, HybridSigTradPriv], ABC):
    """A private key for a hybrid signature scheme."""

    _name: str = "hybrid-sig"

    @abstractmethod
    def sign(self, data: bytes, ctx: bytes = b"", use_pss: bool = False) -> bytes:
        """Sign the message.

        :param ctx: Context string to sign with ``data``.
        :param use_pss: Whether an RSA half signs with RSASSA-PSS.
        """

    def _get_trad_key_name(self) -> str:
        if isinstance(self._trad_key, ec.EllipticCurvePrivateKey):
            return "ecdsa-" + self._trad_key.curve.name
        if isinstance(self._trad_key, ed25519.Ed25519PrivateKey):
            return "ed25519"
        if isinstance(self._trad_key, ed448.Ed448PrivateKey):
            return "ed448"
        if isinstance(self._trad_key, rsa.RSAPrivateKey):
            return f"rsa-{self._trad_key.key_size}"
        raise ValueError("Unsupported key type: " + str(type(self._trad_key)))

    @property
    def name(self) -> str:
        """Return the canonical hybrid signature name."""
        return f"{self._name}-{self._pq_key.name}-{self._get_trad_key_name()}"


class HybridKEMPublicKey[PQT: PQPublicKey = PQPublicKey, TradT: HybridKEMTradPub = HybridKEMTradPub](
    HybridPublicKey[PQT, TradT], KEMPublicKey, ABC
):
    """Abstract class for hybrid KEM public keys."""

    @abstractmethod
    def get_oid(self) -> univ.ObjectIdentifier:
        """Return the OID for the hybrid KEM algorithm."""

    @abstractmethod
    def encaps(self, private_key: Optional[ECDHPrivateKey] = None) -> Tuple[bytes, bytes]:
        """Encapsulate a shared secret. Returns ``(shared_secret, ciphertext)``."""

    @property
    def ct_length(self) -> int:
        """Return the hybrid KEM ciphertext length in bytes."""
        return len(self.encaps()[1])


class HybridKEMPrivateKey[PQT: PQPrivateKey = PQPrivateKey, TradT: HybridKEMTradPriv = HybridKEMTradPriv](
    HybridPrivateKey[PQT, TradT], KEMPrivateKey, ABC
):
    """Abstract class for hybrid KEM private keys."""

    @abstractmethod
    def decaps(self, ct: bytes) -> bytes:
        """Decapsulate the ciphertext to recover the shared secret."""

    @abstractmethod
    def public_key(self) -> HybridKEMPublicKey:
        """Return the matching public key."""

    @property
    def ct_length(self) -> int:
        """Return the hybrid KEM ciphertext length in bytes (delegated to the public key)."""
        return self.public_key().ct_length

    def _get_trad_key_name(self) -> str:
        if isinstance(self._trad_key, TradKEMPrivateKey):
            return self._trad_key.get_trad_name
        if isinstance(self._trad_key, ec.EllipticCurvePrivateKey):
            return f"ecdh-{self._trad_key.curve.name.lower()}"
        if isinstance(self._trad_key, x25519.X25519PrivateKey):
            return "x25519"
        if isinstance(self._trad_key, x448.X448PrivateKey):
            return "x448"
        raise ValueError(f"Unsupported Hybrid KEM key type: {type(self._trad_key).__name__}")


class AbstractCompositePublicKey[PQT: PQPublicKey = PQPublicKey, TradT: HybridTradPubComp = HybridTradPubComp](
    HybridPublicKey[PQT, TradT], ABC
):
    """Abstract class for Composite public keys."""

    def _get_subject_public_key(self) -> bytes:
        return self._export_public_key()

    def _get_trad_key_name(self, use_pss: bool = False) -> str:
        trad_key = self._trad_key
        if isinstance(trad_key, ec.EllipticCurvePublicKey):
            trad_name = f"ecdsa-{trad_key.curve.name}"
        elif isinstance(trad_key, rsa.RSAPublicKey):
            trad_name = f"rsa{trad_key.key_size}"
            if use_pss:
                trad_name += "-pss"
        elif isinstance(trad_key, ed25519.Ed25519PublicKey):
            trad_name = "ed25519"
        elif isinstance(trad_key, ed448.Ed448PublicKey):
            trad_name = "ed448"
        else:
            raise ValueError(f"Unsupported key type: {type(trad_key).__name__}")
        return trad_name

    def encode_trad_part(self) -> bytes:
        """Return the on-the-wire encoded traditional public key half."""
        if isinstance(self._trad_key, TradKEMPublicKey):
            return self._trad_key.encode()
        if isinstance(self._trad_key, (x25519.X25519PublicKey, x448.X448PublicKey)):
            return self._trad_key.public_bytes_raw()
        if isinstance(self._trad_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            return self._trad_key.public_bytes_raw()
        if isinstance(self._trad_key, rsa.RSAPublicKey):
            return self._trad_key.public_bytes(Encoding.DER, PublicFormat.PKCS1)
        return self._trad_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def _export_public_key(self) -> bytes:
        """Return the raw composite public-key bytes (concatenation of the PQ half and the traditional half)."""
        return self._pq_key.public_bytes_raw() + self.encode_trad_part()

    def public_bytes_raw(self) -> bytes:
        """Return the raw composite public-key bytes (concatenation of the PQ half and the traditional half)."""
        return self._export_public_key()

    def to_spki(self) -> rfc5280.SubjectPublicKeyInfo:
        """Serialise this composite public key into a ``SubjectPublicKeyInfo`` structure."""
        data = self._export_public_key()
        spki = rfc5280.SubjectPublicKeyInfo()
        spki["algorithm"]["algorithm"] = self.get_oid()
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(data)
        return spki

    def public_bytes(
        self,
        encoding: Optional[Encoding] = None,
        format: PublicFormat = PublicFormat.SubjectPublicKeyInfo,
    ) -> bytes:
        """Serialise the composite public key.

        :param encoding: Output encoding (``Raw``, ``DER`` or ``PEM``). Defaults to ``Raw`` for the ``Raw`` format
            and ``DER`` otherwise.
        :param format: Output format. ``DER`` + ``Raw`` returns the bare
            concatenated halves; otherwise falls back to the SPKI helpers.
        """
        if encoding == Encoding.DER and format == PublicFormat.Raw:
            return self._export_public_key()
        return super().public_bytes(encoding, format)

    @property
    def key_size(self) -> int:
        """Return the encoded composite public-key size in bytes."""
        return len(self._export_public_key())


class AbstractCompositePrivateKey[PQT: PQPrivateKey = PQPrivateKey, TradT: HybridTradPrivComp = HybridTradPrivComp](
    HybridPrivateKey[PQT, TradT], ABC
):
    """Abstract class for Composite private keys."""

    @abstractmethod
    def public_key(self) -> "AbstractCompositePublicKey":
        """Return the corresponding public key."""

    def _export_trad_private_key(self) -> bytes:
        if isinstance(self._trad_key, (X25519PrivateKey, X448PrivateKey, Ed25519PrivateKey, Ed448PrivateKey)):
            return self._trad_key.private_bytes_raw()
        if isinstance(self._trad_key, EllipticCurvePrivateKey):
            return self._trad_key.private_bytes(
                encoding=Encoding.DER,
                format=PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        if isinstance(self._trad_key, RSAPrivateKey):
            der = self._trad_key.private_bytes(
                encoding=Encoding.DER,
                format=PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            decoded = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())[0]
            return decoded["privateKey"].asOctets()
        return self._trad_key.encode()

    def _export_private_key(self) -> bytes:
        if hasattr(self._pq_key, "private_numbers"):
            return self._pq_key.private_numbers() + self._export_trad_private_key()  # type: ignore[operator]
        return self._pq_key.private_bytes_raw() + self._export_trad_private_key()

    @property
    def key_size(self) -> int:
        """Return the encoded composite private-key size in bytes."""
        return len(self._export_private_key())

    @classmethod
    def _get_rsa_size(cls, value: int) -> int:
        """Return the registered RSA size nearest to ``value``.

        This is intended: a private key with an RSA half of another size still gets an OID, so that negative tests can
        send it. The public key and the loaders use the exact size and refuse it.
        """
        predefined_values = [2048, 3072, 4096]
        return min(predefined_values, key=lambda x: abs(x - value))

    def _get_trad_key_name(self) -> str:
        if isinstance(self.trad_key, rsa.RSAPrivateKey):
            return f"rsa{self._get_rsa_size(self.trad_key.key_size)}"
        if isinstance(self.trad_key, ec.EllipticCurvePrivateKey):
            _curve = self.trad_key.curve.name
            if "kem" in self.name:
                return f"ecdh-{_curve}"
            return f"ecdsa-{_curve}"
        if isinstance(self.trad_key, ed25519.Ed25519PrivateKey):
            return "ed25519"
        if isinstance(self.trad_key, ed448.Ed448PrivateKey):
            return "ed448"
        if isinstance(self.trad_key, x25519.X25519PrivateKey):
            return "x25519"
        if isinstance(self.trad_key, x448.X448PrivateKey):
            return "x448"
        raise ValueError("Unsupported key type: " + str(type(self.trad_key)))


class AbstractHybridRawPublicKey[PQT: PQPublicKey = PQPublicKey, TradT: HybridKEMTradPub = HybridKEMTradPub](
    HybridKEMPublicKey[PQT, TradT], ABC
):
    """Abstract class for a raw hybrid public key (XWing / Chempat)."""

    @abstractmethod
    def public_bytes_raw(self) -> bytes:
        """Return the public key as raw bytes."""

    def _get_subject_public_key(self) -> bytes:
        return self.public_bytes_raw()

    def _export_public_key(self) -> bytes:
        return self.public_bytes_raw()


class AbstractHybridRawPrivateKey[PQT: PQPrivateKey = PQPrivateKey, TradT: HybridKEMTradPriv = HybridKEMTradPriv](
    HybridKEMPrivateKey[PQT, TradT], ABC
):
    """Abstract class for a raw hybrid private key (XWing / Chempat)."""

    def _encode_trad_part(self) -> bytes:
        if isinstance(self._trad_key, TradKEMPrivateKey):
            return self._trad_key.encode()
        if isinstance(self._trad_key, (x25519.X25519PrivateKey, x448.X448PrivateKey)):
            return self._trad_key.private_bytes_raw()
        private_numbers = self._trad_key.private_numbers()
        return private_numbers.private_value.to_bytes(self._trad_key.key_size, byteorder="big")

    def private_bytes_raw(self) -> bytes:
        """Return the concatenated raw PQ + traditional private-key bytes."""
        return self._pq_key.private_bytes_raw() + self._encode_trad_part()

    def _export_private_key(self) -> bytes:
        return self.private_bytes_raw()


__all__ = [
    "ECDHPrivateKey",
    "ECDHPublicKey",
    "ECSignKey",
    "ECVerifyKey",
    "HybridKEMTradPub",
    "HybridKEMTradPriv",
    "HybridSigTradPub",
    "HybridSigTradPriv",
    "HybridTradPubComp",
    "HybridTradPrivComp",
    "BaseKey",
    "WrapperPublicKey",
    "WrapperPrivateKey",
    "KEMPublicKey",
    "KEMPrivateKey",
    "PQPublicKey",
    "PQPrivateKey",
    "TradKEMPublicKey",
    "TradKEMPrivateKey",
    "HybridPublicKey",
    "HybridPrivateKey",
    "HybridSigPublicKey",
    "HybridSigPrivateKey",
    "HybridKEMPublicKey",
    "HybridKEMPrivateKey",
    "AbstractCompositePublicKey",
    "AbstractCompositePrivateKey",
    "AbstractHybridRawPublicKey",
    "AbstractHybridRawPrivateKey",
]

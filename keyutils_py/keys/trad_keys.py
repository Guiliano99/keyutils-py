# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
# pylint: disable=redefined-builtin  # ``format`` is cryptography's parameter name

"""Traditional keys that ``cryptography`` no longer provides: DSA and finite-field DH.

DSA
---

``cryptography`` deprecated DSA and announced its removal; ``docs/adr/0004-dsa-backed-by-pycryptodome.md``
records why this package keeps DSA by wrapping pycryptodome (also a dependency
for RSASSA-PSS-SHAKE) instead of dropping it. The wrapper exposes
the attribute surface the ``cryptography`` key classes expose, so code that
dispatches on ``dsa.DSAPrivateKey`` / ``dsa.DSAPublicKey`` can dispatch on
:class:`DSAPrivateKey` / :class:`DSAPublicKey` instead:

* ``sign(data, hash_alg)`` / ``verify(signature, data, hash_alg)`` keep
  ``cryptography``'s positional order and produce / consume DER-encoded
  ``Dss-Sig-Value`` signatures (byte-compatible with ``cryptography``);
* ``private_bytes`` / ``public_bytes`` take ``cryptography``'s ``Encoding`` /
  ``PrivateFormat`` / ``PublicFormat`` enums;
* a failed verification raises :class:`cryptography.exceptions.InvalidSignature`;
* loading reads ``SubjectPublicKeyInfo`` and PKCS#8 (PEM or DER) with ``pyasn1`` and
  reports every malformed input as :class:`~keyutils_py.exceptions.InvalidKeyData`.

Hash algorithms are named by string (``"sha256"``) like everywhere else in the
package; a ``cryptography`` :class:`~cryptography.hazmat.primitives.hashes.HashAlgorithm`
instance is also accepted so callers written against the old class keep working.

Finite-field Diffie-Hellman
---------------------------

``cryptography`` 50 deprecated FFDH (its ``dh`` types and loading FFDH keys), and
pycryptodome has no FFDH key class, so the keys are plain integers here: ``p``,
``g``, the optional subgroup order ``q``, the private value ``x`` and the public
value ``y = g^x mod p``. SubjectPublicKeyInfo and PKCS #8 are coded with pyasn1:
``dhpublicnumber`` (RFC 3279 Section 2.3.3) when ``q`` is known, PKCS #3
``dhKeyAgreement`` otherwise, as OpenSSL writes DHX and DH keys. The
serialisation methods take ``cryptography``'s ``Encoding`` / ``PrivateFormat`` /
``PublicFormat`` enums, which are not deprecated. See
``docs/adr/0007-ffdh-keys-without-cryptography.md`` for what is checked.
"""

from __future__ import annotations

import base64
import secrets
import textwrap
from typing import Any, Optional, Tuple, Union

from Crypto.Hash import SHA1, SHA224, SHA256, SHA384, SHA512
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    KeySerializationEncryption,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, univ
from pyasn1_alt_modules import rfc3279, rfc5280, rfc5958

from keyutils_py.asn1utils import encode_to_der, try_decode_pyasn1
from keyutils_py.exceptions import BadAsn1Data, InvalidKeyData
from keyutils_py.keys.key_pyasn1_utils import (
    encrypt_private_key_pkcs8,
    encrypt_private_key_pkcs8_pem,
    load_encrypted_private_key,
)
from keyutils_py.oids import dh_key_agreement

__all__ = ["DHPrivateKey", "DHPublicKey", "DSAPrivateKey", "DSAPublicKey"]

HashAlg = Union[str, hashes.HashAlgorithm]

MAX_DSA_KEY_BITS = 4096
"""Largest ``p`` (and any other component) accepted when loading or wrapping a key."""

# ArithmeticError: pycryptodome divides by q while checking the key, so q = 0 raises ZeroDivisionError.
_PARSE_ERRORS = (BadAsn1Data, PyAsn1Error, ValueError, TypeError, IndexError, ArithmeticError)

_BYTES_LIKE = (bytes, bytearray, memoryview)

_DSA_Q_BITS = (160, 224, 256)

# Below this the discrete logarithm modulo p is within reach, so signatures could be forged.
_MIN_VERIFY_P_BITS = 1024

# The hashes FIPS 186-4 approves for DSA.
_PYCRYPTODOME_HASHES = {
    "sha1": SHA1,
    "sha224": SHA224,
    "sha256": SHA256,
    "sha384": SHA384,
    "sha512": SHA512,
}


def _hash_name(hash_alg: HashAlg) -> str:
    """Return the lower-case hash name; anything but a string or a ``cryptography`` hash is a ValueError."""
    name = hash_alg.name if isinstance(hash_alg, hashes.HashAlgorithm) else hash_alg
    if not isinstance(name, str):
        raise ValueError(f"Unsupported hash algorithm for DSA: {hash_alg!r}")
    return name.lower()


def _to_pycryptodome_hash(hash_alg: HashAlg, data: bytes) -> Any:
    """Return a pycryptodome hash object over ``data`` for ``hash_alg``.

    :param hash_alg: Hash name (``"sha256"``) or a ``cryptography`` hash instance
        (``hashes.SHA256()``); an instance is reduced to its ``name``.
    :param data: The bytes to hash.
    :raises ValueError: If the hash is not one DSA may use (SHA-1 / SHA-2 family).
    :raises TypeError: If ``data`` is not bytes-like (pycryptodome would hash ``None`` as an empty message).
    """
    name = _hash_name(hash_alg)
    if name not in _PYCRYPTODOME_HASHES:
        raise ValueError(f"Unsupported hash algorithm for DSA: {name!r}")
    if not isinstance(data, _BYTES_LIKE):
        raise TypeError("The data must be bytes-like.")
    return _PYCRYPTODOME_HASHES[name].new(data)


def _pem_with_newline(pem: bytes) -> bytes:
    # pycryptodome omits the trailing newline that ``cryptography`` always emits.
    return pem if pem.endswith(b"\n") else pem + b"\n"


# ponytail: pyasn1 accepts non-minimal INTEGERs and long-form lengths, so one key can arrive in several byte forms
# that cryptography refuses.
def _to_der(data: bytes, label: str) -> bytes:
    """Return DER bytes for DER input or for PEM input whose BEGIN and END lines carry ``label``."""
    stripped = data.strip()
    if not stripped.startswith(b"-----BEGIN"):
        return data
    lines = stripped.splitlines()
    if lines[0].strip() != f"-----BEGIN {label}-----".encode("ascii") or lines[-1].strip() != (
        f"-----END {label}-----".encode("ascii")
    ):
        raise InvalidKeyData(f"Expected a PEM block labelled {label}.")
    return base64.b64decode(b"".join(line.strip() for line in lines[1:-1]), validate=True)


def _as_bytes(data: Any) -> bytes:
    """Return ``data`` as bytes; bytes(int) would allocate that many zero bytes, so only buffers are accepted."""
    if not isinstance(data, _BYTES_LIKE):
        raise InvalidKeyData("DSA key data must be bytes.")
    return bytes(data)


def _decode(data: Any, spec: Any) -> Any:
    obj, rest = try_decode_pyasn1(data, spec)
    if rest:
        raise InvalidKeyData(f"Trailing data after {type(spec).__name__}.")
    return obj


def _domain(alg_id: rfc5280.AlgorithmIdentifier) -> tuple[int, int, int]:
    """Return ``(p, q, g)`` from an ``id-dsa`` AlgorithmIdentifier."""
    if alg_id["algorithm"] != rfc3279.id_dsa:
        raise InvalidKeyData(f"Not a DSA key, the algorithm is {alg_id['algorithm']}.")
    # ponytail: RFC 3279 2.3.2 lets a certificate inherit the parameters from its issuer; not supported here.
    if not alg_id["parameters"].isValue:
        raise InvalidKeyData("DSA domain parameters are absent.")
    params = _decode(alg_id["parameters"], rfc3279.Dss_Parms())
    return int(params["p"]), int(params["q"]), int(params["g"])


def _check_size(*numbers: int) -> None:
    """Refuse a component above ``MAX_DSA_KEY_BITS``; call it before any primality test."""
    if max(n.bit_length() for n in numbers) > MAX_DSA_KEY_BITS:
        raise InvalidKeyData(f"A DSA key component is larger than {MAX_DSA_KEY_BITS} bits.")


def _check_key(key: DSA.DsaKey) -> None:
    """Refuse a key that is too large or whose public value is outside the order-q subgroup."""
    p, q, g, y = (int(n) for n in (key.p, key.q, key.g, key.y))
    _check_size(p, q, g, y)
    # y = 1, y = p - 1 or y outside the order-q subgroup allows forged signatures. DSA.construct refuses them
    # too, but a caller can pass a DsaKey that was built with consistency_check=False.
    if not 1 < y < p - 1 or pow(y, q, p) != 1:
        raise InvalidKeyData("The DSA public value is not in the subgroup of order q.")


def _construct(p: int, q: int, g: int, y: int | None = None, x: int | None = None) -> DSA.DsaKey:
    """Build a checked pycryptodome key; ``y`` is computed from ``x`` if it is not given."""
    # Before any primality test: DSA.construct runs Miller-Rabin on p and q, which is very slow for huge numbers.
    _check_size(*(n for n in (p, q, g, y, x) if n is not None))
    if y is None:
        if x is None:
            raise ValueError("Either the public value y or the private value x is required.")
        y = pow(g, x, p)
    return DSA.construct((y, g, p, q) if x is None else (y, g, p, q, x), consistency_check=True)


class DSAPublicKey:
    """DSA public key backed by pycryptodome, mirroring ``dsa.DSAPublicKey``."""

    def __init__(self, key: DSA.DsaKey) -> None:
        """Wrap a pycryptodome public ``DsaKey``.

        :raises ValueError: If ``key`` carries a private component.
        :raises InvalidKeyData: If a component is larger than 4096 bits or the public value is not in the order-q
            subgroup; ``verify`` would accept forged signatures for such a key.
        """
        if key.has_private():
            raise ValueError("DSAPublicKey requires a public pycryptodome key; use DSAPrivateKey.")
        _check_key(key)
        self._key = key

    @classmethod
    def load(cls, data: bytes) -> DSAPublicKey:
        """Load a public key from PEM or DER ``SubjectPublicKeyInfo`` bytes.

        Expect ``id-dsa`` with explicit ``Dss-Parms`` and a DER INTEGER ``y`` in
        ``subjectPublicKey``. Decode before calling pycryptodome so component
        sizes can be bounded before primality testing. ``DSA.construct`` performs
        the backend consistency checks; the wrapper also checks subgroup membership.

        :raises InvalidKeyData: If the data is malformed, not DSA, or inconsistent.
        """
        data = _as_bytes(data)
        try:
            spki = _decode(_to_der(data, "PUBLIC KEY"), rfc5280.SubjectPublicKeyInfo())
            p, q, g = _domain(spki["algorithm"])
            y = _decode(spki["subjectPublicKey"].asOctets(), rfc3279.DSAPublicKey())
            return cls(_construct(p, q, g, y=int(y)))
        except _PARSE_ERRORS as err:
            raise InvalidKeyData(f"Invalid DSA public key: {err}") from err

    @property
    def key_size(self) -> int:
        """Bit length of the prime modulus ``p`` (as ``cryptography`` reports it)."""
        return int(self._key.p).bit_length()

    # ponytail: the integers are exposed directly instead of cryptography's
    # DSAPublicNumbers / DSAParameterNumbers; nothing in the package reads those.
    @property
    def p(self) -> int:
        """Prime modulus."""
        return int(self._key.p)

    @property
    def q(self) -> int:
        """Sub-group order."""
        return int(self._key.q)

    @property
    def g(self) -> int:
        """Generator."""
        return int(self._key.g)

    @property
    def y(self) -> int:
        """Public value ``g^x mod p``."""
        return int(self._key.y)

    def verify(self, signature: bytes, data: bytes, hash_alg: HashAlg = "sha256") -> None:
        """Verify a DER-encoded ``Dss-Sig-Value`` ``signature`` over ``data``.

        SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 are accepted, for any loaded key whose p has 1024 to 4096 bits
        and whose q has 160, 224 or 256 bits; the (L, N) pairs of FIPS 186 are not enforced, so legacy keys verify.

        :raises InvalidSignature: If the signature does not verify, p has fewer than 1024 bits or q has another size.
        :raises ValueError: If ``hash_alg`` is not usable with DSA.
        :raises TypeError: If ``signature`` or ``data`` is not bytes-like.
        """
        if not isinstance(signature, _BYTES_LIKE):
            raise TypeError("The signature must be bytes-like.")
        digest = _to_pycryptodome_hash(hash_alg, data)
        # A weak p (the upper limit is the load-time cap) or a toy q lets signatures be forged without the private key.
        # FIPS 186-4 section 4.2 lists only N = 160, 224 and 256, and OpenSSL refuses other q ("bad q value").
        if self.key_size < _MIN_VERIFY_P_BITS:
            raise InvalidSignature(f"The DSA modulus has {self.key_size} bits, fewer than {_MIN_VERIFY_P_BITS}.")
        if self.q.bit_length() not in _DSA_Q_BITS:
            raise InvalidSignature(f"The DSA subgroup order has an unsupported size of {self.q.bit_length()} bits.")
        try:
            # ponytail: verification is the same in both modes; the deterministic scheme skips pycryptodome's
            # FIPS 186-3 (L, N) gate so loaded legacy keys up to 4096 bits verify.
            DSS.new(self._key, "deterministic-rfc6979", encoding="der").verify(digest, bytes(signature))
        except ValueError as err:
            raise InvalidSignature(str(err)) from err

    def public_bytes(
        self,
        encoding: Encoding = Encoding.PEM,
        format: PublicFormat = PublicFormat.SubjectPublicKeyInfo,
    ) -> bytes:
        """Serialise as ``SubjectPublicKeyInfo`` (DER or PEM).

        :raises ValueError: For unsupported encoding / format combinations.
        """
        if format != PublicFormat.SubjectPublicKeyInfo:
            raise ValueError(f"Unsupported format for DSA public key: {format}")
        if encoding == Encoding.DER:
            return self._key.export_key(format="DER")
        if encoding == Encoding.PEM:
            return _pem_with_newline(self._key.export_key(format="PEM"))
        raise ValueError(f"Unsupported encoding: {encoding}")

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is a DSA public key with the same numbers."""
        if not isinstance(other, DSAPublicKey):
            return NotImplemented
        return (self.p, self.q, self.g, self.y) == (other.p, other.q, other.g, other.y)

    def __hash__(self) -> int:
        """Hash on the public numbers."""
        return hash((self.p, self.q, self.g, self.y))


class DSAPrivateKey:
    """DSA private key backed by pycryptodome, mirroring ``dsa.DSAPrivateKey``."""

    def __init__(self, key: DSA.DsaKey) -> None:
        """Wrap a pycryptodome private ``DsaKey``.

        :raises ValueError: If ``key`` has no private component.
        :raises InvalidKeyData: If a component is larger than 4096 bits, the public value is not in the order-q
            subgroup, or the private value is not in ``1..q-1`` or does not belong to the public value.
        """
        if not key.has_private():
            raise ValueError("DSAPrivateKey requires a private pycryptodome key; use DSAPublicKey.")
        _check_key(key)
        # DSA.construct checks x and y = g^x only when asked to; load() asks, a wrapped key may not have been checked.
        if not 0 < int(key.x) < int(key.q) or pow(int(key.g), int(key.x), int(key.p)) != int(key.y):
            raise InvalidKeyData("The DSA private value does not match the public value.")
        self._key = key

    @classmethod
    def generate(cls, key_size: int = 2048, *, domain: tuple[int, int, int] | None = None) -> DSAPrivateKey:
        """Generate a fresh key.

        :param key_size: Modulus length in bits, 2048 or 3072. pycryptodome pairs them with
            N = 224 / 256 (``cryptography`` generated 2048-bit keys with N = 256).
        :param domain: Optional existing ``(p, q, g)`` domain to reuse.
        :raises ValueError: For any other size or an unsupported domain.
        """
        if key_size not in (2048, 3072):
            raise ValueError(f"DSA key generation supports 2048 and 3072 bits, got {key_size}.")
        return cls(DSA.generate(key_size, domain=domain))

    @classmethod
    def load(cls, data: bytes, password: str | bytes | None = None) -> DSAPrivateKey:
        """Load a private key from PKCS#8 bytes, PEM or DER.

        Without ``password`` the data is a plain PKCS#8 ``PRIVATE KEY``; with one it is an
        ``EncryptedPrivateKeyInfo`` (PEM ``ENCRYPTED PRIVATE KEY`` or DER, PBES2) that is decrypted first.
        ``TraditionalOpenSSL`` is write-only.

        :raises InvalidKeyData: If the data is malformed, not DSA, inconsistent, encrypted without a
            password, or the password is wrong.
        """
        # ponytail: encrypted keys use the package's PBES2 reader (key_pyasn1_utils); no TraditionalOpenSSL or SSH
        data = _as_bytes(data)
        try:
            if password is not None:
                return load_encrypted_private_key(_to_der(data, "ENCRYPTED PRIVATE KEY"), password, cls._from_der)
            der = _to_der(data, "PRIVATE KEY")
            return cls._from_der(der)
        except _PARSE_ERRORS as err:
            raise InvalidKeyData(f"Invalid DSA private key: {err}") from err

    @classmethod
    def _from_der(cls, der: bytes) -> DSAPrivateKey:
        """Parse an unencrypted DER-encoded ``OneAsymmetricKey``."""
        try:
            oak = _decode(der, rfc5958.OneAsymmetricKey())
            p, q, g = _domain(oak["privateKeyAlgorithm"])
            # RFC 5958 section 2: a DSA private key is a DER INTEGER, the optional public key too.
            x = _decode(oak["privateKey"].asOctets(), univ.Integer())
            key = _construct(p, q, g, x=int(x))
            if oak["publicKey"].isValue:
                y = _decode(oak["publicKey"].asOctets(), rfc3279.DSAPublicKey())
                if int(y) != int(key.y):
                    raise InvalidKeyData("The DSA public key does not match the private key.")
            return cls(key)
        except _PARSE_ERRORS as err:
            raise InvalidKeyData(f"Invalid DSA private key: {err}") from err

    @property
    def key_size(self) -> int:
        """Bit length of the prime modulus ``p`` (as ``cryptography`` reports it)."""
        return int(self._key.p).bit_length()

    @property
    def x(self) -> int:
        """Private value."""
        return int(self._key.x)

    def public_key(self) -> DSAPublicKey:
        """Return the matching public key."""
        return DSAPublicKey(self._key.public_key())

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is a DSA private key with the same numbers."""
        if not isinstance(other, DSAPrivateKey):
            return NotImplemented
        return (self.public_key(), self.x) == (other.public_key(), other.x)

    def __hash__(self) -> int:
        """Hash on the public key; the private value is not hashed, as an int hash reveals ``x`` modulo 2**61 - 1."""
        return hash(self.public_key())

    def sign(self, data: bytes, hash_alg: HashAlg = "sha256") -> bytes:
        """Sign ``data`` and return a DER-encoded ``Dss-Sig-Value``.

        Signing is limited to SHA-256 and to keys of at least 2048 bits; pycryptodome
        also refuses a key whose (L, N) pair FIPS 186-3 does not list (for example 4096
        bits). :meth:`DSAPublicKey.verify` still accepts the other FIPS 186-4 hashes and
        any loaded key with a 1024- to 4096-bit p and a 160-, 224- or 256-bit q, so signatures from other
        implementations can be checked.

        :raises ValueError: If ``hash_alg`` is not SHA-256 or the key cannot sign.
        :raises TypeError: If ``data`` is not bytes-like.
        """
        name = _hash_name(hash_alg)
        if name != "sha256":
            raise ValueError(f"DSA signing supports only sha256, got {name!r}")
        if self.key_size < 2048:
            raise ValueError("DSA signing needs a key of at least 2048 bits.")
        digest = _to_pycryptodome_hash(hash_alg, data)
        return DSS.new(self._key, "fips-186-3", encoding="der").sign(digest)

    def private_bytes(
        self,
        encoding: Encoding = Encoding.PEM,
        format: PrivateFormat = PrivateFormat.PKCS8,
        encryption_algorithm: KeySerializationEncryption = NoEncryption(),
    ) -> bytes:
        """Serialise the private key (PKCS#8 or ``TraditionalOpenSSL``, DER or PEM).

        Encryption (``BestAvailableEncryption``) is supported for PKCS#8 PEM only
        and uses the package's PBES2 writer, matching every other key type.

        :raises ValueError: For unsupported format / encoding / encryption combinations.
        """
        if format not in (PrivateFormat.PKCS8, PrivateFormat.TraditionalOpenSSL):
            raise ValueError(f"Unsupported format for DSA private key: {format}")
        pkcs8 = format == PrivateFormat.PKCS8
        # Fail closed: an unknown encryption type must never fall through to plaintext output.
        if not isinstance(encryption_algorithm, (NoEncryption, BestAvailableEncryption)):
            raise ValueError(f"Unsupported encryption for DSA private key: {encryption_algorithm!r}")
        encrypted = not isinstance(encryption_algorithm, NoEncryption)
        if encrypted and not (encoding == Encoding.PEM and pkcs8):
            raise ValueError("Encryption is only supported for PKCS8 PEM encoding.")

        if encoding == Encoding.DER:
            return self._key.export_key(format="DER", pkcs8=pkcs8)
        if encoding == Encoding.PEM:
            if isinstance(encryption_algorithm, BestAvailableEncryption):
                return encrypt_private_key_pkcs8_pem(
                    private_key_der=self._key.export_key(format="DER", pkcs8=True),
                    password=encryption_algorithm.password,
                )
            return _pem_with_newline(self._key.export_key(format="PEM", pkcs8=pkcs8))
        raise ValueError(f"Unsupported encoding: {encoding}")


# Largest modulus accepted, checked before any arithmetic (the largest RFC 7919 group).
_MAX_P_BITS = 8192


# ponytail: PKCS #3 DHParameter defined here, pyasn1-alt-modules has no PKCS #3 module; use its class if one appears.
class DHParameter(univ.Sequence):
    """PKCS #3 ``DHParameter``: prime, base and the optional private value length."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("prime", univ.Integer()),
        namedtype.NamedType("base", univ.Integer()),
        namedtype.OptionalNamedType("privateValueLength", univ.Integer()),
    )


# Smallest explicit modulus generate() accepts, the floor of cryptography's DH parameters.
_MIN_EXPLICIT_P_BITS = 512

# RFC 7919 Appendix A: the ffdhe groups by bit length; g = 2 and q = (p - 1) // 2 for each.
_RFC7919_PRIMES = {
    2048: int(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
        "886B423861285C97FFFFFFFFFFFFFFFF",
        16,
    ),
    3072: int(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
        "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
        "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
        "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF",
        16,
    ),
    4096: int(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
        "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
        "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
        "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB"
        "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832"
        "A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF"
        "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E655F6AFFFFFFFFFFFFFFFF",
        16,
    ),
    6144: int(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
        "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
        "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
        "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB"
        "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832"
        "A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF"
        "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA6"
        "3BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477"
        "A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4"
        "763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538C"
        "D72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B04"
        "5B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CD0E40E65FFFFFFFFFFFFFFFF",
        16,
    ),
    8192: int(
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
        "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
        "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
        "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB"
        "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832"
        "A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF"
        "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA6"
        "3BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477"
        "A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4"
        "763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538C"
        "D72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B04"
        "5B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CCFF46AAA36AD004CF600C838"
        "1E425A31D951AE64FDB23FCEC9509D43687FEB69EDD1CC5E0B8CC3BDF64B10EF86B63142A3AB8829555B2F747C932665"
        "CB2C0F1CC01BD70229388839D2AF05E454504AC78B7582822846C0BA35C35F5C59160CC046FD8251541FC68C9C86B022"
        "BB7099876A460E7451A8A93109703FEE1C217E6C3826E52C51AA691E0E423CFC99E9E31650C1217B624816CDAD9A95F9"
        "D5B8019488D9C0A0A1FE3075A577E23183F81D4A3F2FA4571EFC8CE0BA8A4FE8B6855DFE72B0A66EDED2FBABFBE58A30"
        "FAFABE1C5D71A87E2F741EF8C1FE86FEA6BBFDE530677F0D97D11D49F7A8443D0822E506A9F4614E011E2A94838FF88C"
        "D68C8BB7C5C6424CFFFFFFFFFFFFFFFF",
        16,
    ),
}


def _check_domain(p: int, g: int, q: Optional[int]) -> None:
    """Refuse an oversized ``p`` first, then out-of-range ``g`` and ``q``.

    ponytail: p and q are not tested for primality, and p has no minimum size.
    """
    if p.bit_length() > _MAX_P_BITS:
        raise InvalidKeyData(f"DH modulus p has {p.bit_length()} bits; at most {_MAX_P_BITS} are accepted.")
    if p % 2 == 0:
        raise InvalidKeyData("DH modulus p must be odd.")
    if not 1 < g < p - 1:
        raise InvalidKeyData("DH generator g must satisfy 1 < g < p - 1.")
    if q is not None and (not 1 < q <= (p - 1) // 2 or (p - 1) % q):
        raise InvalidKeyData("DH subgroup order q must divide p - 1 and satisfy 1 < q <= (p - 1) / 2.")


def _require_bytes(data: object) -> None:
    """Raise InvalidKeyData unless ``data`` is ``bytes``."""
    if not isinstance(data, bytes):
        raise InvalidKeyData(f"DH key data must be bytes, not {type(data).__name__}.")


def _pem(label: str, der: bytes) -> bytes:
    """Armour ``der`` as PEM with 64-character lines, as OpenSSL writes it."""
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode("ascii"), 64))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode("ascii")


def _decode_int(data: bytes, spec: univ.Integer) -> int:
    """Decode a DER INTEGER of type ``spec`` with nothing after it."""
    value, rest = try_decode_pyasn1(data, spec)
    if rest:
        raise InvalidKeyData("Trailing data after the DH INTEGER.")
    return int(value)


def _alg_id(p: int, g: int, q: Optional[int]) -> rfc5280.AlgorithmIdentifier:
    """Return ``dhpublicnumber`` with DomainParameters if ``q`` is known, else ``dhKeyAgreement``."""
    alg_id = rfc5280.AlgorithmIdentifier()
    if q is None:
        params = DHParameter()
        params["prime"] = p
        params["base"] = g
        alg_id["algorithm"] = dh_key_agreement
    else:
        params = rfc3279.DomainParameters()
        params["p"] = p
        params["g"] = g
        params["q"] = q
        alg_id["algorithm"] = rfc3279.dhpublicnumber
    alg_id["parameters"] = univ.Any(encode_to_der(params))
    return alg_id


def _parse_alg_id(alg_id: rfc5280.AlgorithmIdentifier) -> Tuple[int, int, Optional[int]]:
    """Return ``(p, g, q)`` of a DH AlgorithmIdentifier; ``q`` is None for PKCS #3.

    ponytail: j, validationParms and privateValueLength are read but not used.
    """
    oid = alg_id["algorithm"]
    if not alg_id["parameters"].isValue:
        raise InvalidKeyData("DH AlgorithmIdentifier without parameters.")
    if oid == rfc3279.dhpublicnumber:
        params, _ = try_decode_pyasn1(alg_id["parameters"], rfc3279.DomainParameters())  # Any holds one TLV: no rest
        return int(params["p"]), int(params["g"]), int(params["q"])
    if oid == dh_key_agreement:
        params, _ = try_decode_pyasn1(alg_id["parameters"], DHParameter())  # Any holds one TLV: no rest
        return int(params["prime"]), int(params["base"]), None
    raise InvalidKeyData(f"Not a DH key algorithm: {oid}.")


class DHPublicKey:
    """Finite-field DH public key: ``p``, ``g``, optional ``q`` and ``y``.

    The subgroup check ``y^q mod p == 1`` only holds against a ``q`` that is trusted: a key read from
    untrusted data carries its own ``q``, which can be forged. Key-agreement code must compare ``(p, g, q)``
    with its own domain parameters before it uses ``y``.
    """

    def __init__(self, p: int, g: int, y: int, q: Optional[int] = None) -> None:
        """Check and hold the public numbers.

        :raises InvalidKeyData: If ``p`` has more than 8192 bits, a value is out of
            range, or ``q`` is known and ``g^q mod p != 1`` or ``y^q mod p != 1``.
        """
        _check_domain(p, g, q)
        if q is not None and pow(g, q, p) != 1:
            raise InvalidKeyData("DH generator g does not have order q.")
        if not 1 < y < p - 1:
            raise InvalidKeyData("DH public value y must satisfy 1 < y < p - 1.")
        if q is not None and pow(y, q, p) != 1:
            raise InvalidKeyData("DH public value y is not in the subgroup of order q.")
        self._p, self._g, self._q, self._y = p, g, q, y

    @classmethod
    def load(cls, data: bytes) -> DHPublicKey:
        """Load a PEM or DER SubjectPublicKeyInfo (``dhpublicnumber`` or ``dhKeyAgreement``).

        ``q`` comes from the data and is not trusted: compare ``(p, g, q)`` with the expected domain parameters.

        :raises InvalidKeyData: For malformed input, input that is not ``bytes``, or another key type.
        """
        _require_bytes(data)
        # ponytail: pyasn1 also accepts non-minimal (BER) encodings, as every loader in this package does.
        try:
            spki, rest = try_decode_pyasn1(_to_der(data, "PUBLIC KEY"), rfc5280.SubjectPublicKeyInfo())
            if rest:
                raise InvalidKeyData("Trailing data after SubjectPublicKeyInfo.")
            p, g, q = _parse_alg_id(spki["algorithm"])
            y = _decode_int(spki["subjectPublicKey"].asOctets(), rfc3279.DHPublicKey())
        except (ValueError, OverflowError, BadAsn1Data, PyAsn1Error) as err:
            raise InvalidKeyData(f"Malformed DH public key: {err}") from err
        return cls(p, g, y, q)

    @property
    def key_size(self) -> int:
        """Bit length of ``p``."""
        return self._p.bit_length()

    @property
    def p(self) -> int:
        """Prime modulus."""
        return self._p

    @property
    def g(self) -> int:
        """Generator."""
        return self._g

    @property
    def q(self) -> Optional[int]:
        """Subgroup order, or None for a PKCS #3 key."""
        return self._q

    @property
    def y(self) -> int:
        """Public value ``g^x mod p``."""
        return self._y

    def public_bytes(
        self,
        encoding: Encoding = Encoding.PEM,
        format: PublicFormat = PublicFormat.SubjectPublicKeyInfo,
    ) -> bytes:
        """Serialise as SubjectPublicKeyInfo (DER or PEM).

        :raises ValueError: For another format or encoding.
        """
        if format != PublicFormat.SubjectPublicKeyInfo:
            raise ValueError(f"Unsupported format for a DH public key: {format}")
        spki = rfc5280.SubjectPublicKeyInfo()
        spki["algorithm"] = _alg_id(self._p, self._g, self._q)
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(encode_to_der(rfc3279.DHPublicKey(self._y)))
        der = encode_to_der(spki)
        if encoding == Encoding.DER:
            return der
        if encoding == Encoding.PEM:
            return _pem("PUBLIC KEY", der)
        raise ValueError(f"Unsupported encoding: {encoding}")

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is a DH public key with the same p, g, q and y."""
        if not isinstance(other, DHPublicKey):
            return NotImplemented
        return (self.p, self.g, self.q, self.y) == (other.p, other.g, other.q, other.y)

    def __hash__(self) -> int:
        """Hash on p, g, q and y."""
        return hash((self.p, self.g, self.q, self.y))


class DHPrivateKey:
    """Finite-field DH private key: ``p``, ``g``, optional ``q``, ``x`` and ``y = g^x mod p``."""

    def __init__(self, p: int, g: int, x: int, q: Optional[int] = None, y: Optional[int] = None) -> None:
        """Check the numbers and derive the public key.

        :param y: The public value if the encoding carries one; it must equal ``g^x mod p``.
        :raises InvalidKeyData: If ``p`` has more than 8192 bits, a value is out of range,
            or ``q`` is known and ``g^q mod p != 1``.
        """
        _check_domain(p, g, q)
        if not 0 < x < p - 1 or (q is not None and x >= q):
            raise InvalidKeyData("DH private value x is out of range.")
        public_y = pow(g, x, p)
        if y is not None and y != public_y:
            raise InvalidKeyData("DH public value does not match the private value.")
        self._x = x
        self._public_key = DHPublicKey(p, g, public_y, q)

    @classmethod
    def generate(
        cls,
        key_size: int = 2048,
        p: Optional[int] = None,
        g: int = 2,
        secret_scalar: Optional[int] = None,
        *,
        q: Optional[int] = None,
    ) -> DHPrivateKey:
        """Generate a key from explicit ``p`` and ``g``, or from the RFC 7919 group of ``key_size`` bits.

        ponytail: the exponent is drawn over the full range, RFC 7919 Section 5.2 allows shorter ones.

        :param key_size: 2048, 3072, 4096, 6144 or 8192; only used without ``p``.
        :param secret_scalar: The private value to use; requires ``p``.
        :param q: Subgroup order for an explicit domain; requires ``p``.
        :raises ValueError: For ``secret_scalar`` or ``q`` without ``p``, an explicit ``p`` below 512 bits, or a size or
            ``g`` that no RFC 7919 group has.
        :raises InvalidKeyData: If the numbers are out of range.
        """
        if p is None:
            if secret_scalar is not None:
                raise ValueError("`p` must be provided when using `secret_scalar`.")
            if q is not None:
                raise ValueError("`p` must be provided when using `q`.")
            if key_size not in _RFC7919_PRIMES or g != 2:
                raise ValueError(
                    "Without p, key_size must be 2048, 3072, 4096, 6144 or 8192 and g must be 2 (RFC 7919)."
                )
            p = _RFC7919_PRIMES[key_size]
            q = (p - 1) // 2
        elif p.bit_length() < _MIN_EXPLICIT_P_BITS:
            raise ValueError(f"An explicit p must have at least {_MIN_EXPLICIT_P_BITS} bits.")
        # ponytail: the primality of an explicit p is not checked, as for a loaded key.
        _check_domain(p, g, q)  # refuses an oversized p before randbelow draws a number of its size
        if secret_scalar is not None:
            x = secret_scalar
        elif q is not None:
            x = 1 + secrets.randbelow(q - 1)  # 1 <= x <= q - 1
        else:
            x = 2 + secrets.randbelow(p - 3)  # 2 <= x <= p - 2
        return cls(p, g, x, q=q)

    @classmethod
    def load(cls, data: bytes, password: str | bytes | None = None) -> DHPrivateKey:
        """Load a PEM or DER PKCS #8 key; with ``password``, an encrypted one (PBES2).

        Without ``password`` the PEM label must be ``PRIVATE KEY``, with it ``ENCRYPTED PRIVATE KEY``, so an
        encrypted file needs its password and a password with a plain file is an error. ``p``, ``g`` and ``q``
        come from the data: compare them with the expected domain parameters.

        :raises InvalidKeyData: For malformed input, ``data`` that is not ``bytes``, a password that is
            neither ``str`` nor ``bytes``, another key type or a wrong password.
        """
        _require_bytes(data)
        if password is not None and not isinstance(password, (str, bytes)):
            raise InvalidKeyData(f"The password must be str or bytes, not {type(password).__name__}.")
        try:
            if password is not None:
                return load_encrypted_private_key(_to_der(data, "ENCRYPTED PRIVATE KEY"), password, cls._from_der)
            der = _to_der(data, "PRIVATE KEY")
        except (ValueError, OverflowError, BadAsn1Data, PyAsn1Error) as err:
            raise InvalidKeyData(f"Malformed DH private key: {err}") from err
        return cls._from_der(der)

    @classmethod
    def _from_der(cls, der: bytes) -> DHPrivateKey:
        """Parse an unencrypted DER-encoded ``OneAsymmetricKey``."""
        try:
            one_asym_key, rest = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
            if rest:
                raise InvalidKeyData("Trailing data after OneAsymmetricKey.")
            version = int(one_asym_key["version"])
            has_public = one_asym_key["publicKey"].isValue
            if version not in (0, 1) or (has_public and version == 0):
                raise InvalidKeyData(f"Unsupported PKCS #8 version {version} for this content.")
            p, g, q = _parse_alg_id(one_asym_key["privateKeyAlgorithm"])
            x = _decode_int(one_asym_key["privateKey"].asOctets(), univ.Integer())
            y = _decode_int(one_asym_key["publicKey"].asOctets(), rfc3279.DHPublicKey()) if has_public else None
        except (ValueError, OverflowError, BadAsn1Data, PyAsn1Error) as err:
            raise InvalidKeyData(f"Malformed DH private key: {err}") from err
        return cls(p, g, x, q, y)

    @property
    def key_size(self) -> int:
        """Bit length of ``p``."""
        return self._public_key.key_size

    @property
    def p(self) -> int:
        """Prime modulus."""
        return self._public_key.p

    @property
    def g(self) -> int:
        """Generator."""
        return self._public_key.g

    @property
    def q(self) -> Optional[int]:
        """Subgroup order, or None for a PKCS #3 key."""
        return self._public_key.q

    @property
    def x(self) -> int:
        """Private value."""
        return self._x

    @property
    def y(self) -> int:
        """Public value ``g^x mod p``."""
        return self._public_key.y

    def public_key(self) -> DHPublicKey:
        """Return the matching public key."""
        return self._public_key

    def private_bytes(
        self,
        encoding: Encoding = Encoding.PEM,
        format: PrivateFormat = PrivateFormat.PKCS8,
        encryption_algorithm: KeySerializationEncryption = NoEncryption(),
    ) -> bytes:
        """Serialise as PKCS #8 version 0 (DER or PEM), encrypted with the package's PBES2 writer if asked.

        :raises ValueError: For another format, encoding or encryption object; never writes plaintext then.
        """
        if format != PrivateFormat.PKCS8:
            raise ValueError(f"Unsupported format for a DH private key: {format}")
        # Fail closed: an unknown encryption type must never fall through to plaintext output.
        if not isinstance(encryption_algorithm, (NoEncryption, BestAvailableEncryption)):
            raise ValueError(f"Unsupported encryption for a DH private key: {encryption_algorithm!r}")
        if encoding not in (Encoding.DER, Encoding.PEM):
            raise ValueError(f"Unsupported encoding: {encoding}")
        one_asym_key = rfc5958.OneAsymmetricKey()
        one_asym_key["version"] = 0
        one_asym_key["privateKeyAlgorithm"] = _alg_id(self.p, self.g, self.q)
        one_asym_key["privateKey"] = encode_to_der(univ.Integer(self._x))
        der = encode_to_der(one_asym_key)
        if isinstance(encryption_algorithm, BestAvailableEncryption):
            if encoding == Encoding.PEM:
                return encrypt_private_key_pkcs8_pem(der, encryption_algorithm.password)
            return encrypt_private_key_pkcs8(der, encryption_algorithm.password)
        return der if encoding == Encoding.DER else _pem("PRIVATE KEY", der)

    def __eq__(self, other: object) -> bool:
        """Return True if ``other`` is a DH private key with the same p, g, q and x."""
        if not isinstance(other, DHPrivateKey):
            return NotImplemented
        return (self.p, self.g, self.q, self.x) == (other.p, other.g, other.q, other.x)

    def __hash__(self) -> int:
        """Hash the public key, so that the private value never enters the hash."""
        return hash(self._public_key)

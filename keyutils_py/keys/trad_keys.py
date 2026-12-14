# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
# pylint: disable=redefined-builtin  # ``format`` is cryptography's parameter name

"""DSA public key that ``cryptography`` no longer provides.

``cryptography`` 51 deprecated DSA, so :class:`DSAPublicKey` wraps pycryptodome (already a dependency
for RSASSA-PSS-SHAKE) and keeps ``cryptography``'s positional call shape:

* ``verify(signature, data, hash_alg)`` consumes a DER-encoded ``Dss-Sig-Value`` and raises
  :class:`cryptography.exceptions.InvalidSignature` when it does not verify;
* ``public_bytes(encoding, format)`` takes ``cryptography``'s ``Encoding`` / ``PublicFormat`` enums;
* loading reads a ``SubjectPublicKeyInfo`` (PEM or DER) with ``pyasn1`` and
  reports every malformed input as :class:`~keyutils_py.exceptions.InvalidKeyData`.

Hash algorithms are named by string (``"sha256"``) like everywhere else in the
package; a ``cryptography`` :class:`~cryptography.hazmat.primitives.hashes.HashAlgorithm`
instance is also accepted so callers written against the old class keep working.
"""

from __future__ import annotations

import base64
from typing import Any, Union

from Crypto.Hash import SHA1, SHA224, SHA256, SHA384, SHA512
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pyasn1.error import PyAsn1Error
from pyasn1_alt_modules import rfc3279, rfc5280

from keyutils_py.exceptions import BadAsn1Data, InvalidKeyData
from keyutils_py.utils import try_decode_pyasn1

__all__ = ["DSAPublicKey"]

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


def _to_pycryptodome_hash(hash_alg: HashAlg, data: bytes) -> Any:
    """Return a pycryptodome hash object over ``data`` for ``hash_alg``.

    :param hash_alg: Hash name (``"sha256"``) or a ``cryptography`` hash instance
        (``hashes.SHA256()``); an instance is reduced to its ``name``.
    :param data: The bytes to hash.
    :raises ValueError: If the hash is not one DSA may use (SHA-1 / SHA-2 family).
    :raises TypeError: If ``data`` is not bytes-like (pycryptodome would hash ``None`` as an empty message).
    """
    name = hash_alg.name if isinstance(hash_alg, hashes.HashAlgorithm) else hash_alg
    if not isinstance(name, str):
        raise ValueError(f"Unsupported hash algorithm for DSA: {hash_alg!r}")
    name = name.lower()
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
    # DSA.construct only checks 0 < y < p; y = 1, y = p - 1 or y outside the order-q subgroup allows forged signatures.
    if not 1 < y < p - 1 or pow(y, q, p) != 1:
        raise InvalidKeyData("The DSA public value is not in the subgroup of order q.")


def _construct(p: int, q: int, g: int, y: int) -> DSA.DsaKey:
    """Build a checked pycryptodome public key."""
    # Before any primality test: DSA.construct runs Miller-Rabin on p and q, which is very slow for huge numbers.
    _check_size(p, q, g, y)
    return DSA.construct((y, g, p, q), consistency_check=True)


class DSAPublicKey:
    """DSA public key backed by pycryptodome, mirroring ``dsa.DSAPublicKey``."""

    def __init__(self, key: DSA.DsaKey) -> None:
        """Wrap a pycryptodome public ``DsaKey``.

        :raises ValueError: If ``key`` carries a private component.
        :raises InvalidKeyData: If a component is larger than 4096 bits or the public value is not in the order-q
            subgroup; ``verify`` would accept forged signatures for such a key.
        """
        if key.has_private():
            raise ValueError("DSAPublicKey requires a public pycryptodome key.")
        _check_key(key)
        self._key = key

    @classmethod
    def load(cls, data: bytes) -> DSAPublicKey:
        """Load a public key from PEM or DER ``SubjectPublicKeyInfo`` bytes.

        :raises InvalidKeyData: If the data is malformed, not DSA, or inconsistent.
        """
        data = _as_bytes(data)
        try:
            spki = _decode(_to_der(data, "PUBLIC KEY"), rfc5280.SubjectPublicKeyInfo())
            p, q, g = _domain(spki["algorithm"])
            y = _decode(spki["subjectPublicKey"].asOctets(), rfc3279.DSAPublicKey())
            return cls(_construct(p, q, g, int(y)))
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

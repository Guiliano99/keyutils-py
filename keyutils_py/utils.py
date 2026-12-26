# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Internal utility helpers.

This module is **internal** — its symbols are not re-exported from
:mod:`keyutils_py`. Other modules inside the package may import from here.

Contents:

* PEM/DER helpers (:func:`decode_pem_string`, :func:`read_pem_block`).
* Generic byte mutation (:func:`manipulate_first_byte`) — kept private; the
  public negative-test entry point is :func:`keyutils_py.manipulate_sig_based_on_key`.
* OQS gating (:data:`OQS_AVAILABLE`, :func:`require_oqs`,
  :func:`liboqs_has`, :func:`is_xmss_or_xmssmt`).
* Algorithm-name predicates used by the dispatchers
  (:func:`algorithm_needs_oqs`, :func:`require_oqs_if_needed`,
  :func:`is_*_algorithm`).
"""

import codecs
import importlib.util
import logging
import os
from base64 import b64decode
from typing import Any, Union

from keyutils_py.asn1utils import encode_to_der, try_decode_pyasn1
from keyutils_py.exceptions import AlgorithmUnavailableError, InvalidKeyData, MissingOQSDependencyError
from keyutils_py.oids import PQ_NAME_2_OID

# ---------------------------------------------------------------------------
# PEM helpers
# ---------------------------------------------------------------------------


def decode_pem_string(data: Union[bytes, str]) -> bytes:
    """Decode a PEM-armoured string/bytes into the raw DER bytes."""
    if isinstance(data, bytes):
        data = data.decode("ascii")

    filtered = [line for line in data.splitlines() if line.strip() and not line.startswith("#")]
    if not filtered:
        return b""

    if "-----BEGIN" in filtered[0]:
        result = "".join(filtered[1:-1])
    else:
        result = "".join(filtered)
    return b64decode(result)


def read_pem_block(path: str, kind: str) -> bytes:
    """Return the first PEM block in ``path`` whose label is ``kind`` or ends with it, as in ``ML-DSA PRIVATE KEY``.

    Text and other blocks around it are skipped, as RFC 7468 Sections 2 and 5.2 permit, and so are lines that start
    with ``#``, also inside the block. A file without any PEM block is returned without these lines, because it can hold
    the bare base64 text of a key.

    :raises InvalidKeyData: If the file has only other blocks, or if the END line of the block is missing or has
        another label.
    """
    with open(path, "rb") as file:
        data = file.read().removeprefix(codecs.BOM_UTF8)
    lines = [line.strip() for line in data.splitlines() if not line.startswith(b"#")]

    begin, suffix = b"-----BEGIN ", f" {kind}-----".encode("ascii")
    start = next((i for i, line in enumerate(lines) if line.startswith(begin) and line.endswith(suffix)), None)
    if start is None:
        if any(begin in line for line in lines):
            raise InvalidKeyData(f"No PEM block with a {kind} found in {path}.")
        return b"\n".join(lines)

    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith(b"-----")), None)
    if end is None or lines[end] != b"-----END " + lines[start].removeprefix(begin):
        raise InvalidKeyData(f"The {kind} block in {path} has no END line with the label of its BEGIN line.")
    return b"\n".join(lines[start : end + 1])


# ---------------------------------------------------------------------------
# Byte-mutation primitives (internal)
# ---------------------------------------------------------------------------


def manipulate_first_byte(data: bytes) -> bytes:
    """Flip the first byte of ``data`` (``0x00`` ↔ ``0x01``).

    Internal helper used by :func:`keyutils_py.manipulate_sig_based_on_key`
    and the stateful-hash signature mutators. Not part of the public API.
    """
    if not data:
        return data
    if data[0] == 0:
        return b"\x01" + data[1:]
    return b"\x00" + data[1:]


# ---------------------------------------------------------------------------
# OQS gating
# ---------------------------------------------------------------------------


OQS_AVAILABLE: bool = importlib.util.find_spec("oqs") is not None
"""``True`` if ``import oqs`` will succeed at runtime."""

oqs: Any
"""The :mod:`oqs` module if liboqs is installed, otherwise ``None``.

Centralised so callers can write ``from keyutils_py.utils import oqs`` and then
gate logic on ``oqs is not None`` instead of re-importing in every module.
"""

if OQS_AVAILABLE:
    import oqs  # type: ignore[no-redef] # pylint: disable=import-error
else:
    logging.warning("oqs module is not installed. Some functionalities may be disabled.")
    oqs = None  # type: ignore[assignment] # pylint: disable=invalid-name


def require_oqs(algorithm: str) -> None:
    """Raise :class:`MissingOQSDependencyError` if liboqs is not importable."""
    if not OQS_AVAILABLE:
        raise MissingOQSDependencyError(algorithm)


def liboqs_has(algorithm: str) -> bool:
    """Return ``True`` if the loaded liboqs has the PQ signature or KEM ``algorithm``.

    Which algorithms it has depends on its version and on how it was built. The stateful signatures are not looked at.
    """
    name = algorithm.lower().replace("mceliece-", "classic-mceliece-")
    enabled = (*oqs.get_enabled_kem_mechanisms(), *oqs.get_enabled_sig_mechanisms())
    return name in (mechanism.lower() for mechanism in enabled)


def is_xmss_or_xmssmt(algorithm: str) -> bool:
    """Return ``True`` if ``algorithm`` is an XMSS or XMSSMT family name."""
    name = algorithm.lower()
    return name.startswith("xmss-") or name.startswith("xmssmt-") or name in ("xmss", "xmssmt")


# ---------------------------------------------------------------------------
# Algorithm-name predicates (used by the dispatchers in compute / keyutils)
# ---------------------------------------------------------------------------


NOT_IMPLEMENTED_HINT = (
    "Algorithm not supported by keyutils-py. The package covers PQ "
    "(ML-DSA / ML-KEM / SLH-DSA / Falcon / FrodoKEM / McEliece / SNTRUP761), "
    "PQ stateful-hash (HSS / LMS / XMSS / XMSSMT), hybrid keys "
    "(composite-sig / composite-kem / chempat / xwing). DSA keys are loaded from "
    "files, saved with save_key, generated from an AlgorithmIdentifier and used by "
    "sign_data and verify_signature. DH keys are loaded from files, saved with "
    "save_key, but not generated, neither from an AlgorithmIdentifier nor by "
    "generate_key. RSA, EC, Ed25519, Ed448, X25519 and X448 keys are generated by "
    "generate_key. Other traditional keys are not loaded from files or saved with "
    "save_key; sign_data and verify_signature take RSA, EC, Ed25519 and Ed448 keys "
    "of the cryptography library."
)

_OQS_REQUIRED_PREFIXES = ("falcon-", "mceliece-")


def algorithm_needs_oqs(algorithm: str) -> bool:
    """Return ``True`` if ``algorithm`` cannot be handled without liboqs."""
    name = algorithm.lower()
    if is_xmss_or_xmssmt(name):
        return True
    if name == "sntrup761":
        return True
    return any(name.startswith(p) for p in _OQS_REQUIRED_PREFIXES)


def require_oqs_if_needed(algorithm: str) -> None:
    """Return if ``algorithm`` does not need liboqs, or if the loaded liboqs has it.

    An unknown name such as ``falcon-1`` passes: the key classes refuse it with an error that names the valid ones.

    :raises MissingOQSDependencyError: If ``algorithm`` needs liboqs and liboqs is not installed.
    :raises AlgorithmUnavailableError: If the loaded liboqs does not have ``algorithm`` (not checked for XMSS and
        XMSSMT).
    """
    if not algorithm_needs_oqs(algorithm):
        return
    require_oqs(algorithm)
    name = algorithm.lower()
    if name in PQ_NAME_2_OID and not is_xmss_or_xmssmt(name) and not liboqs_has(name):
        raise AlgorithmUnavailableError(name, oqs.oqs_version())


def liboqs_hint() -> str:
    """Return what the installation lacks of liboqs, in parentheses for the end of an error message, or ``""``."""
    if not OQS_AVAILABLE:
        return " (liboqs is not installed)"
    needed = (name for name in PQ_NAME_2_OID if algorithm_needs_oqs(name) and not is_xmss_or_xmssmt(name))
    missing = sorted(name for name in needed if not liboqs_has(name))
    return f" (the loaded liboqs {oqs.oqs_version()} has no {', '.join(missing)})" if missing else ""


def is_stateful_hash_algorithm(algorithm: str) -> bool:
    """Return True for HSS / LMS / XMSS / XMSSMT names."""
    name = algorithm.lower()
    if is_xmss_or_xmssmt(name):
        return True
    return name == "hss" or name.startswith("hss_") or name.startswith("lms_")


def is_pq_sig_algorithm(algorithm: str) -> bool:
    """Return True for ML-DSA / SLH-DSA / Falcon names (with and without pre-hash)."""
    return algorithm.lower().startswith(("ml-dsa-", "slh-dsa-", "falcon-"))


def is_pq_kem_algorithm(algorithm: str) -> bool:
    """Return True for ML-KEM / McEliece / FrodoKEM / SNTRUP761."""
    name = algorithm.lower()
    return name == "sntrup761" or name.startswith(("ml-kem-", "mceliece-", "frodokem-"))


def is_supported_pq_algorithm(algorithm: str) -> bool:
    """Return True if ``algorithm`` is a PQ signature, PQ KEM, or stateful-hash name."""
    return is_stateful_hash_algorithm(algorithm) or is_pq_sig_algorithm(algorithm) or is_pq_kem_algorithm(algorithm)


def is_hybrid_algorithm(algorithm: str) -> bool:
    """Return True for xwing / composite-sig / composite-kem / chempat names."""
    from keyutils_py.factories.hybrid_factory import HybridKeyFactory

    name = algorithm.lower()
    if name in HybridKeyFactory.supported_algorithms():
        return True
    return any(name.startswith(p) for p in ("composite-sig-", "composite-kem-", "chempat-"))


def get_random_bytes(length: int = 16) -> bytes:
    """Return ``length`` cryptographically random bytes (default ``16``).

    :param length: Number of bytes to generate. Must be non-negative.
    :returns: Random bytes from :func:`os.urandom`.
    :raises ValueError: If ``length`` is negative.
    """
    if length < 0:
        raise ValueError(f"length must be non-negative, got {length}.")
    return os.urandom(length)


__all__ = [
    "decode_pem_string",
    "manipulate_first_byte",
    "read_pem_block",
    "encode_to_der",
    "try_decode_pyasn1",
    "OQS_AVAILABLE",
    "oqs",
    "require_oqs",
    "liboqs_has",
    "is_xmss_or_xmssmt",
    "NOT_IMPLEMENTED_HINT",
    "algorithm_needs_oqs",
    "require_oqs_if_needed",
    "is_stateful_hash_algorithm",
    "is_pq_sig_algorithm",
    "is_pq_kem_algorithm",
    "is_supported_pq_algorithm",
    "is_hybrid_algorithm",
    "get_random_bytes",
]

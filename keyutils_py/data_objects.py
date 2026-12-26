# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

# pylint: disable=too-few-public-methods

"""Small data wrappers.

:class:`FixedSHAKE128` / :class:`FixedSHAKE256` — tiny wrappers around
PyCryptodome SHAKE that expose a fixed ``digest_size`` so they can drop
into RSA-PSS with SHAKE.
"""

from types import ModuleType
from typing import ClassVar, Optional, Self

from Crypto.Hash import SHAKE128, SHAKE256

from keyutils_py.oids import hash_name_to_instance

# ---------------------------------------------------------------------------
# Hash wrappers — give SHAKE a fixed digest_size for use with RSA-PSS
# ---------------------------------------------------------------------------


class _FixedSHAKE:
    """SHAKE wrapper with the hash interface that PyCryptodome PSS expects; a subclass sets the SHAKE and its length."""

    digest_length: ClassVar[int]
    _shake_module: ClassVar[ModuleType]

    def __init__(self, data: Optional[bytes] = None) -> None:
        """Initialise the wrapper.

        :param data: Optional initial bytes absorbed into the SHAKE state.
        """
        self._shake = self._shake_module.new(data) if data else self._shake_module.new()
        self._digest: Optional[bytes] = None

    def update(self, data: bytes) -> None:
        """Feed more bytes into the SHAKE state."""
        self._shake.update(data)

    def digest(self) -> bytes:
        """Return the fixed-length digest."""
        if self._digest is None:
            self._digest = bytes(self._shake.read(self.digest_length))
        return self._digest

    @property
    def digest_size(self) -> int:
        """Return the fixed digest size in bytes."""
        return self.digest_length

    @classmethod
    def new(cls, data: Optional[bytes] = None) -> Self:
        """Construct a fresh instance, optionally pre-absorbing ``data``.

        :param data: Optional initial bytes absorbed into the SHAKE state.
        """
        return cls(data=data)


class FixedSHAKE128(_FixedSHAKE):
    """SHAKE128 wrapper exposing a fixed 32-byte ``digest_size`` (RFC 9481 Section 2.2)."""

    digest_length = hash_name_to_instance("shake128").digest_size
    _shake_module = SHAKE128


class FixedSHAKE256(_FixedSHAKE):
    """SHAKE256 wrapper exposing a fixed 64-byte ``digest_size`` (RFC 9481 Section 2.2)."""

    digest_length = hash_name_to_instance("shake256").digest_size
    _shake_module = SHAKE256


__all__ = [
    "FixedSHAKE128",
    "FixedSHAKE256",
]

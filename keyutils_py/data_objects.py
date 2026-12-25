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

from typing import Optional

from Crypto.Hash import SHAKE128, SHAKE256

# ---------------------------------------------------------------------------
# Hash wrappers — give SHAKE a fixed digest_size for use with RSA-PSS
# ---------------------------------------------------------------------------


class FixedSHAKE128:
    """SHAKE128 wrapper exposing a fixed 32-byte ``digest_size`` (RFC 9481 §3.2.3)."""

    digest_length = 32

    def __init__(self, data: Optional[bytes] = None) -> None:
        """Initialise the wrapper.

        :param data: Optional initial bytes absorbed into the SHAKE state.
        """
        self._shake = SHAKE128.new(data) if data else SHAKE128.new()
        self._digest: Optional[bytes] = None

    def update(self, data: bytes) -> None:
        """Feed more bytes into the SHAKE state."""
        self._shake.update(data)

    def digest(self) -> bytes:
        """Return the fixed-length digest."""
        if self._digest is None:
            self._digest = self._shake.read(self.digest_length)
        return self._digest

    @property
    def digest_size(self) -> int:
        """Return the fixed digest size in bytes."""
        return self.digest_length

    @classmethod
    def new(cls, data: Optional[bytes] = None) -> "FixedSHAKE128":
        """Construct a fresh instance, optionally pre-absorbing ``data``.

        :param data: Optional initial bytes absorbed into the SHAKE state.
        """
        return cls(data=data)


class FixedSHAKE256:
    """SHAKE256 wrapper with a 64-byte fixed ``digest_size`` (RFC 9481 §3.2.3)."""

    digest_length = 64

    def __init__(self, data: Optional[bytes] = None) -> None:
        """Initialise the wrapper.

        :param data: Optional initial bytes absorbed into the SHAKE state.
        """
        self._shake = SHAKE256.new(data) if data else SHAKE256.new()
        self._digest: Optional[bytes] = None

    def update(self, data: bytes) -> None:
        """Feed more bytes into the SHAKE state."""
        self._shake.update(data)

    def digest(self) -> bytes:
        """Return the fixed-length digest."""
        if self._digest is None:
            self._digest = self._shake.read(self.digest_length)
        return self._digest

    @property
    def digest_size(self) -> int:
        """Return the fixed digest size in bytes."""
        return self.digest_length

    @classmethod
    def new(cls, data: Optional[bytes] = None) -> "FixedSHAKE256":
        """Construct a fresh instance, optionally pre-absorbing ``data``.

        :param data: Optional initial bytes absorbed into the SHAKE state.
        """
        return cls(data=data)


__all__ = [
    "FixedSHAKE128",
    "FixedSHAKE256",
]

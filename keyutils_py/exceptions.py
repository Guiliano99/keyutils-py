# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Custom exceptions for keyutils-py.

Trimmed copy of ``cmp-test-suite/resources/exceptions.py`` plus a new
:class:`MissingOQSDependencyError` raised at the dispatch boundary when
liboqs (``oqs``) is not installed and a XMSS/XMSSMT operation is attempted.
"""

from typing import List, Optional, Union

from pyasn1_alt_modules import rfc4210


class KeyUtilsError(Exception):
    """Base class for keyutils-py errors.

    ``failinfo`` and ``bit_num`` are the ``PKIFailureInfo`` name and bit (RFC 9810) that best describe the error,
    for a caller that builds a protocol response.
    """

    failinfo: str = "systemFailure"
    bit_num: int = 25

    def __init__(
        self,
        message: str,
        error_details: Optional[Union[List[str], str]] = None,
        failinfo: Optional[str] = None,
    ) -> None:
        """Initialise the error.

        :param message: Human-readable error description.
        :param error_details: Optional supplementary detail entries. A single
            string is wrapped into a one-element list.
        :param failinfo: Overrides the class-level ``failinfo`` and ``bit_num`` for this instance.
        :raises KeyError: If ``failinfo`` is not a ``PKIFailureInfo`` name.
        """
        self.message = message
        if failinfo:
            self.bit_num = rfc4210.PKIFailureInfo.namedValues[failinfo]
            self.failinfo = failinfo
        if error_details is None:
            self.error_details: List[str] = []
        elif isinstance(error_details, str):
            self.error_details = [error_details]
        else:
            self.error_details = list(error_details)
        super().__init__(message)

    def get_failinfo(self) -> str:
        """Return the failinfo name."""
        return self.failinfo


class BadAlg(KeyUtilsError):
    """Raised when an algorithm is not supported or not allowed."""

    failinfo = "badAlg"
    bit_num = 0


class AlgorithmUnavailableError(BadAlg):
    """Raised when liboqs is installed, but the loaded build does not have the algorithm.

    A missing liboqs is a :class:`MissingOQSDependencyError`.
    """

    def __init__(self, algorithm: str, liboqs_version: str) -> None:
        """Initialise the error.

        :param algorithm: Name of the algorithm that the loaded liboqs does not have.
        :param liboqs_version: Version of the loaded liboqs.
        """
        self.algorithm = algorithm
        super().__init__(
            f"The loaded liboqs {liboqs_version} has no {algorithm}: it was built without the algorithm, or this "
            "version no longer contains it."
        )


class BadSigAlgID(KeyUtilsError):
    """Raised when the algorithm identifier and signing key do not match."""

    failinfo = "badAlg"
    bit_num = 0


class BadSigAlgIDParams(BadSigAlgID):
    """Raised when the algorithm identifier parameters are invalid."""


class BadDataFormat(KeyUtilsError):
    """Raised when ASN.1 data cannot be decoded."""

    failinfo = "badDataFormat"
    bit_num = 5


class BadAsn1Data(KeyUtilsError):
    """Raised when ASN.1 data has a remainder or is incorrectly populated."""

    failinfo = "badDataFormat"
    bit_num = 5

    def __init__(
        self,
        message: str,
        remainder: Optional[bytes] = None,
        overwrite: bool = False,
        error_details: Optional[Union[List[str], str]] = None,
        *,
        failinfo: Optional[str] = None,
    ) -> None:
        """Initialise the error.

        :param message: Either a free-form description (when ``overwrite`` is
            true) or the name of the ASN.1 structure being decoded.
        :param remainder: Trailing bytes left over after decoding, used to
            build the default message.
        :param overwrite: When true, ``message`` is used verbatim instead of
            being wrapped in the default "had a remainder" template.
        :param error_details: Optional supplementary detail entries.
        :param failinfo: Overrides the class-level ``failinfo`` and ``bit_num`` for this instance.
        """
        if overwrite:
            super().__init__(message=message, error_details=error_details, failinfo=failinfo)
        else:
            r = "" if remainder is None else remainder.hex()
            super().__init__(
                f"Decoding the `{message}` structure had a remainder: {r}.",
                error_details=error_details,
                failinfo=failinfo,
            )


class InvalidKeyData(BadDataFormat):
    """Raised when a key cannot be loaded or decoded."""


class MismatchingKey(InvalidKeyData):
    """Raised when a loaded public key does not match the private key."""


class InvalidKeyCombination(KeyUtilsError):
    """Raised when a hybrid key combination is invalid or unsupported."""

    failinfo = "badAlg"
    bit_num = 0


class MissingOQSDependencyError(ImportError):
    """Raised when an XMSS/XMSSMT operation is attempted without liboqs.

    Subclasses :class:`ImportError` so existing ``except ImportError`` callers
    continue to work, and so it is unmistakably a missing-dependency error.
    """

    def __init__(self, algorithm: str) -> None:
        """Initialise the error.

        :param algorithm: Name of the algorithm whose backend is missing.
        """
        message = (
            f"liboqs (oqs) is required for {algorithm}. Install the `pq` extra:\n"
            "    pip install 'keyutils-py[pq]'\n"
            "HSS/LMS algorithms work without liboqs."
        )
        self.algorithm = algorithm
        super().__init__(message)

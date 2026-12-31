# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""The one table of hashes: name, OID, hash object and strength.

A new hash does not enter RSASSA-PSS, RSAES-OAEP or KDF3 by itself: what they accept is listed in ``_PSS_HASH_NAMES``
and ``_OAEP_HASH_NAMES`` of :mod:`keyutils_py.oids`, and in ``_KDF3_HASHES`` of :mod:`keyutils_py.compute`. It does
enter :func:`keyutils_py.cms_digest_algs`, which takes every hash that is strong enough for an ML-DSA or SLH-DSA key.
"""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from cryptography.hazmat.primitives import hashes
from pyasn1.type import univ
from pyasn1_alt_modules import rfc8017, rfc8702, rfc9688


@dataclass(frozen=True)
class HashInfo:
    """One hash: its name in this package, OID, :mod:`cryptography` object and collision strength in bits.

    ``null_params``: its AlgorithmIdentifier inside RSASSA-PSS, OAEP and MGF1 has NULL (RFC 4055 Section 2.1).
    """

    name: str
    oid: univ.ObjectIdentifier
    algorithm: hashes.HashAlgorithm
    strength: int
    null_params: bool = False


# `keyutils_py.security.HASH_ALG_TO_STRENGTH` and `cms_digest_algs` keep this order. The output lengths of SHAKE are
# those of RFC 9481.
HASHES: Mapping[str, HashInfo] = MappingProxyType(
    {
        row.name: row
        for row in (
            HashInfo("sha1", rfc8017.id_sha1, hashes.SHA1(), 80, null_params=True),
            HashInfo("sha224", rfc8017.id_sha224, hashes.SHA224(), 112, null_params=True),
            HashInfo("sha256", rfc8017.id_sha256, hashes.SHA256(), 128, null_params=True),
            HashInfo("sha384", rfc8017.id_sha384, hashes.SHA384(), 192, null_params=True),
            HashInfo("sha512", rfc8017.id_sha512, hashes.SHA512(), 256, null_params=True),
            HashInfo("sha3_224", rfc9688.id_sha3_224, hashes.SHA3_224(), 112),
            HashInfo("sha3_256", rfc9688.id_sha3_256, hashes.SHA3_256(), 128),
            HashInfo("sha3_384", rfc9688.id_sha3_384, hashes.SHA3_384(), 192),
            HashInfo("sha3_512", rfc9688.id_sha3_512, hashes.SHA3_512(), 256),
            HashInfo("shake128", rfc8702.id_shake128, hashes.SHAKE128(32), 128),
            HashInfo("shake256", rfc8702.id_shake256, hashes.SHAKE256(64), 256),
        )
    }
)


def get_hash_info(name: str) -> HashInfo:
    """Return the row of the hash ``name``, in any case.

    :raises ValueError: If ``name`` is not a known hash name.
    """
    row = HASHES.get(name.lower())
    if row is None:
        raise ValueError(f"Unsupported hash algorithm: {name}")
    return row

# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Lists of the algorithms that keyutils-py knows, by kind, read from the tables of :mod:`keyutils_py.oids`."""

from typing import FrozenSet, Iterable, Mapping, NamedTuple, Tuple

from pyasn1.type import univ
from pyasn1_alt_modules import rfc5990

from keyutils_py._hash_table import HASHES
from keyutils_py.oids import (
    KEM_OID_2_NAME,
    KEY_TRANSPORT_OID_2_NAME,
    PUBLIC_KEY_OID_2_NAME,
    SIG_ALG_OID_2_INFO,
)


class AlgInfo(NamedTuple):
    """One algorithm OID: the kind of its list, its name and the OID."""

    kind: str
    name: str
    oid: univ.ObjectIdentifier


_TABLES: Mapping[str, Mapping[univ.ObjectIdentifier, str]] = {
    "sig": {oid: info.name for oid, info in SIG_ALG_OID_2_INFO.items()},
    # id-kem-rsa names the KEM of an RSA key (RFC 9690 Section 2); no key has it as the OID of its SPKI.
    "kem": {**KEM_OID_2_NAME, rfc5990.id_kem_rsa: "rsa-kem"},
    "public_key": PUBLIC_KEY_OID_2_NAME,
    "key_transport": KEY_TRANSPORT_OID_2_NAME,
    "hash": {row.oid: row.name for row in HASHES.values()},
}


def list_algorithms(kind: str) -> Tuple[AlgInfo, ...]:
    """Return the algorithms of a kind, sorted by OID.

    The names of the key algorithms (``"kem"`` and ``"public_key"``) are those that ``generate_key`` takes, where it
    takes one: it generates no traditional key, so none named ``rsa``, ``rsa-pss``, ``rsa-kem``, ``ecdsa``,
    ``ed25519``, ``ed448``, ``x25519``, ``x448``, ``dsa`` or ``dh``. A name can have more than one OID (``dh``).
    A key generated under a HashSLH-DSA name carries the OID of that name only in
    ``prepare_spki(key, hash_alg=...)``; without ``hash_alg`` its SPKI has the pure SLH-DSA OID. A key generated under
    a composite signature name with RSA is saved with the OID of that name, but ``prepare_spki`` does not follow it: a
    name ending in ``-pss`` needs ``prepare_spki(key, use_rsa_pss=True)``. Without it the SPKI has the OID of the
    PKCS#1 v1.5 variant, and for the ML-DSA-87 names ``prepare_spki`` raises ``InvalidKeyCombination``.
    The list does not depend on liboqs: ``get_supported_pq_algorithms`` tells which algorithms can be used.

    :param kind: ``"sig"`` (the rows of ``SIG_ALG_OID_2_INFO``), ``"kem"``, ``"public_key"`` (the OIDs for which
        ``is_public_key_oid`` is true), ``"key_transport"`` (the RSA algorithms of ``KeyTransRecipientInfo``) or
        ``"hash"`` (the hashes of ``compute_hash``).
    :raises ValueError: If ``kind`` is none of these.
    """
    table = _TABLES.get(kind)
    if table is None:
        raise ValueError(f"Unknown kind of algorithm {kind!r}; the known kinds are: {', '.join(_TABLES)}.")
    return tuple(AlgInfo(kind, table[oid], oid) for oid in sorted(table, key=lambda oid: oid.asTuple()))


def oids_for_names(kind: str, names: Iterable[str]) -> FrozenSet[univ.ObjectIdentifier]:
    """Return the OIDs of the algorithms of a kind that have one of ``names``.

    :param kind: A kind of :func:`list_algorithms`.
    :param names: Names as :func:`list_algorithms` returns them; the case counts.
    :raises ValueError: If ``kind`` is unknown, or if a name is: the message lists all unknown names.
    """
    rows = list_algorithms(kind)
    wanted = set(names)
    unknown = wanted - {row.name for row in rows}
    if unknown:
        raise ValueError(f"Unknown {kind} algorithm names: {', '.join(sorted(map(repr, unknown)))}.")
    return frozenset(row.oid for row in rows if row.name in wanted)

# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""The digest algorithms that a CMS SignerInfo of an EdDSA, ML-DSA, SLH-DSA or composite ML-DSA key may name.

The module has no list of keys or hashes of its own: the keys and their default digests come from
:data:`keyutils_py.oids.SIG_ALG_OID_2_INFO`, the hashes and their strength from
:data:`keyutils_py.security.HASH_ALG_TO_STRENGTH`.
"""

from types import MappingProxyType
from typing import Dict, Mapping, Optional, Tuple

from pyasn1.type import univ

from keyutils_py.oids import SIG_ALG_OID_2_INFO
from keyutils_py.security import HASH_ALG_TO_STRENGTH

# The identifiers of the pure mode of ML-DSA (RFC 9882 Section 2) and SLH-DSA (RFC 9814 Section 3) by the name of the
# key. A CMS SignerInfo carries only these; the identifiers of the pre-hash variants are in the tables of
# ``keyutils_py.oids``.
PURE_PQ_SIG_NAME_2_OID: Mapping[str, univ.ObjectIdentifier] = MappingProxyType(
    {
        row.key_name: row.oid
        for row in SIG_ALG_OID_2_INFO.values()
        if row.family in ("ml-dsa", "slh-dsa") and not row.pre_hash and row.key_name
    }
)

# The digest that the row of an EdDSA, ML-DSA or SLH-DSA key names for a SignerInfo, by the name of the key.
_DEFAULT_DIGEST: Dict[str, str] = {
    row.key_name: row.cms_digest
    for row in SIG_ALG_OID_2_INFO.values()
    if row.family in ("eddsa", "ml-dsa", "slh-dsa") and not row.pre_hash and row.key_name and row.cms_digest
}
# The row of a composite key has no ``key_name``: a key with RSA has the same name for both paddings, without the
# ``-pss`` of the OID name. Both names give the pre-hash of the algorithm, which both paddings share.
_DEFAULT_DIGEST.update(
    {
        name: row.cms_digest
        for row in SIG_ALG_OID_2_INFO.values()
        if row.family == "composite" and row.cms_digest
        for name in (row.name, row.name.removesuffix("-pss"))
    }
)


# The security level in bits by the last part of the name of an ML-DSA or SLH-DSA key. A new parameter set needs an
# entry: without one, its name raises a KeyError. ``estimate_key_security_strength`` is no replacement: it rates
# ML-DSA-44 at 192 bits, but Table 1 of RFC 9882 has the digests of 128 bits for it.
_SECURITY_BITS: Dict[str, int] = {
    **{"44": 128, "65": 192, "87": 256},
    **{f"{level}{variant}": level for level in (128, 192, 256) for variant in "sf"},
}


def cms_digest_algs(key_name: str, signed_attrs: bool = True) -> Optional[Tuple[str, ...]]:
    """Return the digests that a signer with this key may name in ``SignerInfo.digestAlgorithm``, the default first.

    ``None`` means that there is no rule here. An RSA, ECDSA or DSA key leaves the digest to the signer; for every
    other name (HSS/LMS, XMSS, Falcon, an unknown name) the caller has to know the rule. The other cases:

    * EdDSA: the one digest of RFC 8419 Sections 3.1 and 3.2, SHA-512 for Ed25519 and SHAKE256 for Ed448.
    * Composite ML-DSA: the pre-hash of the algorithm, the one digest of RFC 10082 Section 3.4 and Table 1.
    * ML-DSA and SLH-DSA with signed attributes: the digests of at least twice the bits of the security level, which
      is the strength of the hash being at least that level (Table 1 of RFC 9882 for ML-DSA, Section 4 of RFC 9814
      for SLH-DSA). That includes the SHA-3 digests.
    * ML-DSA without signed attributes: SHA-512 (RFC 9882 Section 3.3).
    * SLH-DSA without signed attributes: the hash of the tree or SHA-256 (RFC 9814 Section 4).

    This is the rule for a signer. A receiver MUST ignore the ``digestAlgorithm`` of an ML-DSA signature without signed
    attributes, and with them it MAY refuse a digest that is not in the list (RFC 9882 Section 3.3).
    For composite ML-DSA it SHOULD reject another digest, but MAY verify with the pre-hash (RFC 10082 Section 5).

    The result holds names, not identifiers. ``prepare_hash_alg_id(name, with_null=False)`` builds the identifier,
    except for Ed448 with signed attributes: RFC 8419 Section 3.1 requires ``id-shake256-len`` with the length 512.
    A composite key with Ed448 is no exception: RFC 10082 Section 3.4 requires ``id-shake256`` without parameters.

    :param key_name: The ``get_key_name`` value of the key, e.g. ``ml-dsa-65``.
    :param signed_attrs: Whether the SignerInfo has signed attributes.
    """
    default = _DEFAULT_DIGEST.get(key_name)
    if default is None:
        return None
    if key_name not in PURE_PQ_SIG_NAME_2_OID:
        return (default,)
    if not signed_attrs:
        return ("sha512",) if key_name.startswith("ml-dsa") else tuple(dict.fromkeys((default, "sha256")))
    bits = _SECURITY_BITS[key_name.rsplit("-", 1)[-1]]
    return (default, *(name for name, strength in HASH_ALG_TO_STRENGTH.items() if strength >= bits and name != default))


__all__ = [
    "PURE_PQ_SIG_NAME_2_OID",
    "cms_digest_algs",
]

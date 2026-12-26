# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Key types and narrowing helpers for keyutils-py.

Copy of ``cmp-test-suite/resources/typingutils.py``, trimmed to the aliases
needed by keyutils-py: PQ, stateful-hash, and hybrid / composite / chempat
key types. CMP-protocol aliases (CertObjOrPath, RecipInfo, etc.) are omitted.

The helpers classify existing key objects by their actual type; they do not
validate or wrap them. Proxies and objects that only report a key class do not
match.
In particular, KEM helpers require KEM wrappers even if a compute function
would accept and wrap a bare traditional key.
"""

from typing import TypeIs, Union, cast

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey, Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from keyutils_py.keys.abstract_pq import (
    PQKEMPrivateKey,
    PQKEMPublicKey,
    PQSignaturePrivateKey,
    PQSignaturePublicKey,
)
from keyutils_py.keys.abstract_stateful_hash_sig import (
    PQHashStatefulSigPrivateKey,
    PQHashStatefulSigPublicKey,
)
from keyutils_py.keys.abstract_wrapper_keys import (
    ECDHPrivateKey,
    ECDHPublicKey,
    ECSignKey,
    ECVerifyKey,
    HybridKEMPrivateKey,
    HybridKEMPublicKey,
    HybridSigPrivateKey,
    HybridSigPublicKey,
    HybridSigTradPriv,
    HybridSigTradPub,
    KEMPrivateKey,
    KEMPublicKey,
    WrapperPrivateKey,
    WrapperPublicKey,
)
from keyutils_py.keys.stateful_sig_keys import HSSPublicKey
from keyutils_py.keys.trad_keys import DHPrivateKey, DHPublicKey, DSAPrivateKey, DSAPublicKey

ECPrivateKey = Union[ECDHPrivateKey, ECSignKey]

TradSignKey = Union[
    RSAPrivateKey,
    ECSignKey,
    DSAPrivateKey,
]
TradVerifyKey = Union[
    RSAPublicKey,
    ECVerifyKey,
    DSAPublicKey,
]
TradPrivateKey = Union[TradSignKey, DHPrivateKey, X25519PrivateKey, X448PrivateKey]
TradPublicKey = Union[TradVerifyKey, DHPublicKey, X25519PublicKey, X448PublicKey]

PrivateKey = Union[TradPrivateKey, WrapperPrivateKey]
PublicKey = Union[TradPublicKey, WrapperPublicKey]

PQSignKey = Union[PQSignaturePrivateKey, PQHashStatefulSigPrivateKey]
PQVerifyKey = Union[PQSignaturePublicKey, PQHashStatefulSigPublicKey]
SingleSignKey = Union[TradSignKey, PQSignKey]
SingleVerifyKey = Union[TradVerifyKey, PQVerifyKey]
SignKey = Union[SingleSignKey, HybridSigPrivateKey]
VerifyKey = Union[SingleVerifyKey, HybridSigPublicKey]

Strint = Union[str, int]


def is_private_key(key: object) -> TypeIs[PrivateKey]:
    """Return whether the object is a supported private key."""
    # Check the real type without accessing key.__class__, which a proxy can override.
    return issubclass(type(key), PrivateKey)


def is_kem_public_key(key: object) -> TypeIs[KEMPublicKey]:
    """Return whether the object is a KEM public-key wrapper."""
    return issubclass(type(key), KEMPublicKey)


def is_kem_private_key(key: object) -> TypeIs[KEMPrivateKey]:
    """Return whether the object is a KEM private-key wrapper."""
    return issubclass(type(key), KEMPrivateKey)


def _wrong_key_type(key: object, expected: str) -> TypeError:
    return TypeError(f"Expected a {expected}, got {type(key).__name__}.")


def ensure_is_kem_pub_key(key: object) -> KEMPublicKey:
    """Return the KEM public key unchanged, or raise TypeError."""
    if not is_kem_public_key(key):
        raise _wrong_key_type(key, "KEM public key")
    return key


def ensure_is_kem_priv_key(key: object) -> KEMPrivateKey:
    """Return the KEM private key unchanged, or raise TypeError."""
    if not is_kem_private_key(key):
        raise _wrong_key_type(key, "KEM private key")
    return key


def ensure_is_sign_key(key: object) -> SignKey:
    """Return the signing key unchanged, or raise TypeError."""
    if not issubclass(type(key), SignKey):
        raise _wrong_key_type(key, "signing key")
    return cast(SignKey, key)


def ensure_is_pq_sign_key(key: object) -> PQSignKey:
    """Return a standalone PQ signing key (stateful or stateless), or raise TypeError."""
    if not issubclass(type(key), PQSignKey):
        raise _wrong_key_type(key, "standalone PQ signing key")
    return cast(PQSignKey, key)


def ensure_is_single_sign_key(key: object) -> SingleSignKey:
    """Return a traditional or standalone PQ signing key, or raise TypeError."""
    if not issubclass(type(key), SingleSignKey):
        raise _wrong_key_type(key, "single signing key")
    return cast(SingleSignKey, key)


def ensure_is_trad_sign_key(key: object) -> TradSignKey:
    """Return the traditional signing key unchanged, or raise TypeError."""
    if not issubclass(type(key), TradSignKey):
        raise _wrong_key_type(key, "traditional signing key")
    return cast(TradSignKey, key)


def ensure_is_verify_key(key: object) -> VerifyKey:
    """Return the verification key unchanged, or raise TypeError."""
    if not issubclass(type(key), VerifyKey):
        raise _wrong_key_type(key, "verification key")
    return cast(VerifyKey, key)


def ensure_is_pq_verify_key(key: object) -> PQVerifyKey:
    """Return a standalone PQ verification key (stateful or stateless), or raise TypeError."""
    if not issubclass(type(key), PQVerifyKey):
        raise _wrong_key_type(key, "standalone PQ verification key")
    return cast(PQVerifyKey, key)


def ensure_is_single_verify_key(key: object) -> SingleVerifyKey:
    """Return a traditional or standalone PQ verification key, or raise TypeError."""
    if not issubclass(type(key), SingleVerifyKey):
        raise _wrong_key_type(key, "single verification key")
    return cast(SingleVerifyKey, key)


__all__ = [
    "ECDHPrivateKey",
    "ECDHPublicKey",
    "ECSignKey",
    "ECVerifyKey",
    "ECPrivateKey",
    "EllipticCurvePrivateKey",
    "EllipticCurvePublicKey",
    "RSAPrivateKey",
    "RSAPublicKey",
    "TradPrivateKey",
    "TradPublicKey",
    "TradSignKey",
    "TradVerifyKey",
    "PrivateKey",
    "PublicKey",
    "PQSignKey",
    "PQVerifyKey",
    "SingleSignKey",
    "SingleVerifyKey",
    "SignKey",
    "VerifyKey",
    "Strint",
    "DHPrivateKey",
    "DHPublicKey",
    "KEMPrivateKey",
    "KEMPublicKey",
    "HybridSigPrivateKey",
    "HybridSigPublicKey",
    "HybridSigTradPriv",
    "HybridSigTradPub",
    "HybridKEMPrivateKey",
    "HybridKEMPublicKey",
    "PQHashStatefulSigPrivateKey",
    "PQHashStatefulSigPublicKey",
    "HSSPublicKey",
    "DSAPrivateKey",
    "DSAPublicKey",
    "PQKEMPrivateKey",
    "PQKEMPublicKey",
    "PQSignaturePrivateKey",
    "PQSignaturePublicKey",
    "Ed25519PrivateKey",
    "Ed25519PublicKey",
    "Ed448PrivateKey",
    "Ed448PublicKey",
    "X25519PrivateKey",
    "X448PrivateKey",
    "X25519PublicKey",
    "X448PublicKey",
    "is_private_key",
    "is_kem_public_key",
    "is_kem_private_key",
    "ensure_is_kem_pub_key",
    "ensure_is_kem_priv_key",
    "ensure_is_sign_key",
    "ensure_is_pq_sign_key",
    "ensure_is_single_sign_key",
    "ensure_is_trad_sign_key",
    "ensure_is_verify_key",
    "ensure_is_pq_verify_key",
    "ensure_is_single_verify_key",
]

# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""
Provided Wrapper classes for Post-Quantum Key Encapsulation Mechanisms (KEM) Keys.

Classes in this file follow the `cryptography` library style. This ensures seamless integration
and allows the classes to be easily swapped out or extended in the future.

APIs are:

### Public Keys:
- `public_bytes(encoding: Encoding, format: PublicFormat)`: Serialize the public key into the specified encoding
and format.
- `_check_name(name: str)`: Validate the provided algorithm name.

### Private Keys:
- `public_key()`: Derive the corresponding public key from the private key.
- `generate(kem_alg: str)`: Generate a new private key for the specified algorithm.
- `_check_name(name: str)`: Validate the provided algorithm name.
"""

import os
from typing import List, Optional, Tuple

from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.fips.fips203 import ML_KEM
from keyutils_py.fips.frodokem import FrodoKEM
from keyutils_py.keys._crypto_backend import (
    NATIVE_MLKEM_NAMES,
    NativeMLKEMPriv,
    NativeMLKEMPub,
    build_native_mlkem_priv,
    build_native_mlkem_pub,
)
from keyutils_py.keys.abstract_pq import encode_ml_private_key_choice
from keyutils_py.oids import FRODOKEM_NAME_2_OID, MCELIECE_NAME_2_OID, ML_KEM_NAME_2_OID
from keyutils_py.types import PQKEMPrivateKey, PQKEMPublicKey
from keyutils_py.utils import oqs

# Name of each McEliece algorithm in liboqs.
VALID_MCELIECE_OPTIONS = {name: name.replace("mceliece", "Classic-McEliece") for name in MCELIECE_NAME_2_OID}
ML_KEM_PRIVATE_KEY_SIZE = {"ml-kem-768": 2400, "ml-kem-512": 1632, "ml-kem-1024": 3168}
_FRODOKEM_SEEDS_SIZE = {
    "frodokem-976-aes": {"lenA": 128, "lensec": 192, "lenSE": 384},
    "frodokem-976-shake": {"lenA": 128, "lensec": 192, "lenSE": 384},
    "frodokem-1344-aes": {"lenA": 128, "lensec": 256, "lenSE": 512},
    "frodokem-1344-shake": {"lenA": 128, "lensec": 256, "lenSE": 512},
}
_FRODOKEM_NIST_LEVEL = {
    "frodokem-976-aes": 3,
    "frodokem-976-shake": 3,
    "frodokem-1344-aes": 5,
    "frodokem-1344-shake": 5,
}


##########################
# ML-KEM
##########################


class MLKEMPublicKey(PQKEMPublicKey):
    """Represents an ML-KEM public key.

    Encapsulation uses the ``cryptography`` native ML-KEM backend for
    ``ml-kem-768`` / ``ml-kem-1024``. ``ml-kem-512`` is not exposed by
    ``cryptography`` 48 and continues to dispatch to liboqs / FIPS-203.
    """

    _native_key: Optional[NativeMLKEMPub]

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the ML-KEM algorithm names."""
        return list(ML_KEM_NAME_2_OID)

    def _initialize_key(self):
        """Initialize the ML-KEM public key."""
        self.ml_class = ML_KEM(self.name)
        self._native_key = None
        if self.name in NATIVE_MLKEM_NAMES:
            self._native_key = build_native_mlkem_pub(self.name, self._public_key_bytes)
        else:
            self._check_encapsulation_key(self._public_key_bytes)
        if oqs is not None:
            self._kem_method = oqs.KeyEncapsulation(self._other_name)

    def _check_encapsulation_key(self, ek: bytes) -> None:
        """Perform the encapsulation key check (FIPS 203, Section 7.2), as ``cryptography`` does for its keys.

        Done here and not left to the backend: liboqs only checks it on encapsulation and the bundled
        FIPS-203 fallback does not, so it would encapsulate with an invalid key.

        :param ek: The encapsulation key, ``k`` encoded polynomials and the seed ``rho``.
        :raises InvalidKeyData: If the length is wrong or a coefficient is not smaller than ``q``.
        """
        if len(ek) != self.key_size:
            raise InvalidKeyData(f"Invalid key size expected {self.key_size}, but got: {len(ek)}")
        for i in range(0, 384 * self.ml_class.k, 3):
            # Three octets hold two 12-bit coefficients.
            if max(ek[i] | (ek[i + 1] & 0x0F) << 8, ek[i + 1] >> 4 | ek[i + 2] << 4) >= self.ml_class.q:
                raise InvalidKeyData(f"Invalid {self.name} public key: a coefficient is not smaller than q.")

    def _check_name(self, name: str):
        """Validate the provided algorithm name.

        :param name: Algorithm name to validate.
        :raises ValueError: If the algorithm name is not "ml-kem-512", "ml-kem-768", or "ml-kem-1024".
        """
        if name.lower() not in self.supported_algorithms():
            raise ValueError(f"Invalid ML-KEM algorithm name: {name}. Supported options: {self.supported_algorithms()}")
        return name, name.upper()

    def encaps(self) -> Tuple[bytes, bytes]:
        """Encapsulate a shared secret using the public key.

        :returns: ``(shared_secret, ciphertext)``.
        """
        if self._native_key is not None:
            return self._native_key.encapsulate()

        if oqs is not None:
            return super().encaps()

        return self.ml_class.encaps_internal(ek=self._public_key_bytes, m=os.urandom(32))

    @property
    def ct_length(self) -> int:
        """Get the length of the ciphertext."""
        return {"ml-kem-768": 1088, "ml-kem-512": 768, "ml-kem-1024": 1568}[self.name]

    @property
    def key_size(self) -> int:
        """Get the size of the key."""
        return {"ml-kem-768": 1184, "ml-kem-512": 800, "ml-kem-1024": 1568}[self.name]

    @property
    def nist_level(self) -> int:
        """Get the claimed NIST level."""
        return {"ml-kem-768": 3, "ml-kem-512": 1, "ml-kem-1024": 5}[self.name]

    @classmethod
    def from_public_bytes(cls, data: bytes, name: str) -> "MLKEMPublicKey":
        """Load an ML-KEM public key from raw bytes."""
        return super().from_public_bytes(data, name)  # type: ignore


class MLKEMPrivateKey(PQKEMPrivateKey):
    """Represents an ML-KEM private key.

    Backend selection mirrors :class:`MLDSAPrivateKey`:

    * If a seed is available and the algorithm is ``ml-kem-768`` /
      ``ml-kem-1024``, the key is held internally as a ``cryptography``-native
      ``MLKEM*PrivateKey``. Encapsulation / decapsulation and PKCS#8 ``seed``
      export use that backend directly. The expanded private bytes are
      lazy-derived via FIPS-203 only when the caller asks for ``RAW`` /
      ``SEED_AND_RAW`` export.
    * For ``ml-kem-512`` (not exposed by ``cryptography``) and for keys loaded
      from raw expanded bytes (no seed), behaviour is unchanged: liboqs when
      installed, otherwise the bundled FIPS-203 fallback.
    """

    _native_key: Optional[NativeMLKEMPriv]

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the ML-KEM algorithm names."""
        return MLKEMPublicKey.supported_algorithms()

    def _initialize_key(self):
        """Initialize the ML-KEM private key."""
        self.ml_class = ML_KEM(self.name)
        self._native_key = None

        if self._seed is None and self._private_key_bytes is None and self._public_key_bytes is None:
            self._seed = os.urandom(64)

        if self._seed is not None and len(self._seed) != 64:
            raise InvalidKeyData(f"Invalid seed length. Expected 64 bytes. Got: {len(self._seed)}")

        if self._private_key_bytes is not None:
            self._check_expanded_key_hash(self._private_key_bytes)

        if self._seed is not None and self.name in NATIVE_MLKEM_NAMES:
            # Cryptography backend: hold native key. Whatever expanded bytes
            # were supplied stay as-is; the native key drives encaps / decaps.
            self._native_key = build_native_mlkem_priv(self.name, self._seed)
            if self._public_key_bytes is None:
                self._public_key_bytes = self._native_key.public_key().public_bytes_raw()

        elif self._seed is not None and self._private_key_bytes is None:
            # ML-KEM-512 (and any other non-native alg with seed-only inputs):
            # expand deterministically via FIPS-203.
            d, z = self._seed[:32], self._seed[32:]
            self._public_key_bytes, self._private_key_bytes = self.ml_class.keygen_internal(d=d, z=z)

        if oqs is not None and self._native_key is None:
            self._kem_method = oqs.KeyEncapsulation(self._other_name, secret_key=self._private_key_bytes)

    def _check_expanded_key_hash(self, dk: bytes) -> None:
        """Perform the hash check on an expanded private key (FIPS 203, Section 7.3; RFC 9935, Section 8).

        Done here and not left to the backend: liboqs only checks it on decapsulation and the bundled
        FIPS-203 fallback does not, so it would return a wrong shared secret.

        :param dk: The expanded private key, ``dk_PKE || ek || H(ek) || z``.
        :raises InvalidKeyData: If ``H(ek)`` is not the hash of the encapsulation key ``ek``.
        """
        k = self.ml_class.k
        ek, ek_hash = dk[384 * k : 768 * k + 32], dk[768 * k + 32 : 768 * k + 64]
        if self.ml_class.h(ek) != ek_hash:
            raise InvalidKeyData(f"Invalid {self.name} private key: H(ek) does not match the encapsulation key.")

    def private_bytes_raw(self) -> bytes:
        """Return the raw expanded private-key bytes.

        For cryptography-backed keys this expands the seed via FIPS-203 the
        first time it is requested and caches the result.
        """
        if self._private_key_bytes is None:
            if self._seed is None:
                raise ValueError("No seed available to derive ML-KEM private bytes.")
            d, z = self._seed[:32], self._seed[32:]
            _, self._private_key_bytes = self.ml_class.keygen_internal(d=d, z=z)
        return self._private_key_bytes

    def private_numbers(self) -> bytes:
        """Return the private key seed, if available.

        :return: The private key seed as 64 bytes.
        :raises ValueError: If the private key seed is not available.
        """
        if self._seed is None:
            raise ValueError("Private key seed is not available.")
        return self._seed

    def _export_private_key(self) -> bytes:
        return encode_ml_private_key_choice(self._seed, self._private_key_bytes)

    def _get_header_name(self) -> bytes:
        """Return the algorithm name."""
        return b"ML-KEM"

    def _check_name(self, name: str):
        """Validate the provided algorithm name.

        :param name: Algorithm name to validate.
        :raises ValueError: If the algorithm name is not "ml-kem-512", "ml-kem-768", or "ml-kem-1024".
        """
        if name not in self.supported_algorithms():
            raise ValueError(f"Invalid ML-KEM algorithm name: {name}. Supported options: {self.supported_algorithms()}")
        return name, name.upper()

    def public_key(self) -> MLKEMPublicKey:
        """Derive the corresponding ML-KEM public key from this private key.

        :return: An instance of `MLKEMPublicKey`.
        """
        if self._public_key_bytes is None:
            # addresses a bug in the liboqs-python library,
            # if a private key is parsed, the public key is not set.
            k = {"ml-kem-768": 3, "ml-kem-512": 2, "ml-kem-1024": 4}[self.name]
            self._public_key_bytes = self.private_bytes_raw()[384 * k : 768 * k + 32]
        return MLKEMPublicKey(public_key=self._public_key_bytes, alg_name=self.name)

    @classmethod
    def generate(cls, kem_alg: str = "ml-kem-512") -> "MLKEMPrivateKey":
        """
        Generate a new ML-KEM private key.

        :param kem_alg: Algorithm name to use (default: "ml-kem-512").
        :return: An instance of `MLKEMPrivateKey`.
        """
        if kem_alg not in cls.supported_algorithms():
            _name = ", ".join(cls.supported_algorithms())
            raise ValueError(f"Invalid ML-KEM algorithm name: {kem_alg}.Supported options: {_name}")
        return MLKEMPrivateKey(alg_name=kem_alg)

    @classmethod
    def from_private_bytes(cls, data: bytes, name: str) -> "MLKEMPrivateKey":
        """
        Create an ML-KEM public key from raw bytes.

        :param data: The public key as raw bytes.
        :param name: The algorithm name.
        :return: The ML-KEM public key.
        :raises ValueError: If the key name is not supported.
        :raises InvalidKeyData: If the key data is invalid.
        """
        if len(data) == 64:
            return cls.from_seed(alg_name=name, seed=data)  # type: ignore

        key_size = ML_KEM_PRIVATE_KEY_SIZE[name]

        if len(data) == key_size + 64:
            # The first 64 bytes are the seed, the rest is the private key
            key = cls(alg_name=name, seed=data[:64])
            if key.private_bytes_raw() != data[64:]:
                raise InvalidKeyData("Invalid private key data the key does not match the provided seed.")

        elif len(data) == key_size:
            # The data is the private key
            key = cls(alg_name=name, private_bytes=data)
        else:
            raise InvalidKeyData(f"Invalid key size expected {key_size}, but got: {len(data)}")

        return key

    def decaps(self, ct: bytes) -> bytes:
        """Decapsulate a shared secret using the private key.

        :param ct: The ciphertext to decapsulate the shared secret from.
        :return: The shared secret.
        :raises ValueError: If the ciphertext length is invalid.
        """
        if self._native_key is not None:
            return self._native_key.decapsulate(ct)

        if oqs is not None:
            return super().decaps(ct)

        # Ciphertext type check of FIPS 203, Section 7.3, which `decaps_internal` leaves to its caller.
        if len(ct) != self.ct_length:
            raise ValueError(
                f"Invalid ciphertext length for {self.name}. Expected {self.ct_length} bytes, got {len(ct)} bytes."
            )
        return self.ml_class.decaps_internal(dk=self.private_bytes_raw(), c=ct)

    @property
    def ct_length(self) -> int:
        """Get the length of the ciphertext."""
        return {"ml-kem-768": 1088, "ml-kem-512": 768, "ml-kem-1024": 1568}[self.name]

    @property
    def key_size(self) -> int:
        """Get the size of the key."""
        return ML_KEM_PRIVATE_KEY_SIZE[self.name]

    @staticmethod
    def _seed_size(name: str) -> int:
        """Get the size of the seed for the specified ML-KEM algorithm.

        :param name: The algorithm name (e.g., "ml-kem-512").
        :return: The size of the seed in bytes.
        """
        names = MLKEMPrivateKey.supported_algorithms()
        if name not in names:
            raise ValueError(f"Invalid ML-KEM algorithm name: {name}. Supported options: {names}")
        return 64

    @staticmethod
    def _from_seed(alg_name: str, seed: bytes) -> Tuple[bytes, bytes, bytes]:
        """Generate a new ML-KEM private key from a seed.

        :param alg_name: The algorithm name (e.g., "ml-kem-512").
        :param seed: The seed to use for key generation.
        :return: The private key, public key, and seed.
        """
        if len(seed) != 64:
            raise ValueError(f"Invalid seed length. Expected 64 bytes. Got: {len(seed)}")

        ek, dk = ML_KEM(alg_name).keygen_internal(d=seed[:32], z=seed[32:])
        return dk, ek, seed


##########################
# McEliece
##########################


class McEliecePublicKey(PQKEMPublicKey):
    """Represents a McEliece public key.

    This class provides functionality for validating and managing McEliece public keys.
    """

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the McEliece algorithm names."""
        return list(MCELIECE_NAME_2_OID)

    def _get_header_name(self) -> bytes:
        """Return the algorithm name."""
        return b"McEliece"

    def _check_name(self, name: str):
        """Validate the provided algorithm name against supported McEliece options.

        :param name: Algorithm name to validate.
        :raises ValueError: If the algorithm name is not supported.
        """
        for x, y in VALID_MCELIECE_OPTIONS.items():
            if name in [y, x]:
                return name, y
        raise ValueError(f"Invalid McEliece algorithm name: {name}. Supported options: {VALID_MCELIECE_OPTIONS}")

    @property
    def name(self) -> str:
        """Return the algorithm name."""
        for x, y in VALID_MCELIECE_OPTIONS.items():
            if y == self._other_name:
                return x

        raise ValueError(
            f"Invalid McEliece algorithm name: {self._other_name}. Supported options: {VALID_MCELIECE_OPTIONS}"
        )

    @classmethod
    def from_public_bytes(cls, data: bytes, name: str) -> "McEliecePublicKey":
        """Load a McEliece public key from raw bytes."""
        return super().from_public_bytes(data, name)  # type: ignore

    def _initialize_key(self):
        """Initialize the KEM method, defaults to liboqs."""
        # chooses to use the fast version of McEliece,
        # if available, otherwise uses the default one.

        if oqs is None:
            raise ImportError("oqs module is not installed. Cannot initialize McEliece.")

        try:
            self._kem_method = oqs.KeyEncapsulation(self._other_name + "f")
        except Exception:  # pylint: disable=broad-except
            self._kem_method = oqs.KeyEncapsulation(self._other_name)


class McEliecePrivateKey(PQKEMPrivateKey):
    """Represents a McEliece private key.

    This class provides functionality for validating, managing, and using McEliece private keys.
    """

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the McEliece algorithm names."""
        return McEliecePublicKey.supported_algorithms()

    def _get_header_name(self) -> bytes:
        """Return the algorithm name."""
        return b"McEliece"

    def _check_name(self, name: str):
        """Validate the provided algorithm name against supported McEliece options.

        :param name: Algorithm name to validate.
        :raises ValueError: If the algorithm name is not supported.
        """
        if name not in VALID_MCELIECE_OPTIONS:
            raise ValueError(f"Invalid McEliece algorithm name: {name}. Supported options: {VALID_MCELIECE_OPTIONS}")

        _other = VALID_MCELIECE_OPTIONS[name]
        return name, _other

    def public_key(self) -> McEliecePublicKey:
        """Derive the corresponding McEliece public key from this private key.

        :return: An instance of `McEliecePublicKey`.
        """
        return McEliecePublicKey(public_key=self._public_key_bytes, alg_name=self.name)


##########################
# SNTRUP761
##########################


class Sntrup761PublicKey(PQKEMPublicKey):
    """
    Represents an SNTRUP761 public key.

    This class provides functionality for validating and managing SNTRUP761 public keys.
    """

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the SNTRUP761 algorithm names."""
        return ["sntrup761"]

    def _check_name(self, name: str):
        """
        Validate the provided algorithm name.

        :param name: Algorithm name to validate.
        :raises ValueError: If the algorithm name is not "sntrup761".
        """
        if name not in self.supported_algorithms():
            raise ValueError(f"Invalid key name '{name}'. Expected 'sntrup761'.")
        return name, name

    @classmethod
    def from_public_bytes(cls, data: bytes, name: str) -> "Sntrup761PublicKey":
        """Load a McEliece public key from raw bytes."""
        return super().from_public_bytes(data, name)  # type: ignore


class Sntrup761PrivateKey(PQKEMPrivateKey):
    """
    Represents an SNTRUP761 private key.

    This class provides functionality for validating, managing, and using SNTRUP761 private keys.
    """

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the SNTRUP761 algorithm names."""
        return Sntrup761PublicKey.supported_algorithms()

    def _get_header_name(self) -> bytes:
        """Return the algorithm name."""
        return b"SNTRUP761"

    def _check_name(self, name: str):
        """
        Validate the provided algorithm name.

        :param name: Algorithm name to validate.
        :raises ValueError: If the algorithm name is not "sntrup761".
        """
        if name not in self.supported_algorithms():
            raise ValueError(f"Invalid key name '{name}'. Expected 'sntrup761'.")
        return name, name

    def public_key(self) -> Sntrup761PublicKey:
        """
        Derive the corresponding SNTRUP761 public key from this private key.

        :return: An instance of `Sntrup761PublicKey`.
        """
        if self._public_key_bytes is None:
            # If the public key is not set, derive it from the private key bytes
            self._public_key_bytes = self._private_key_bytes[382 : 382 + 1158]
        return Sntrup761PublicKey(public_key=self._public_key_bytes, alg_name="sntrup761")

    @classmethod
    def generate(cls) -> "Sntrup761PrivateKey":
        """
        Generate a new SNTRUP761 private key.

        :return: An instance of `Sntrup761PrivateKey`.
        """
        return Sntrup761PrivateKey(alg_name="sntrup761")


##########################
# FrodoKEM key
##########################


def _frodokem_variant(name: str) -> str:
    """Return ``name`` as liboqs and :class:`FrodoKEM` spell it, or raise ``ValueError`` if it is not supported."""
    supported = FrodoKEMPublicKey.supported_algorithms()
    if name not in supported:
        raise ValueError(f"Invalid key name '{name}'. Expected one of {supported}.")
    return name.upper().replace("FRODOKEM", "FrodoKEM")


class FrodoKEMPublicKey(PQKEMPublicKey):
    """Represents a FrodoKEM public key."""

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the FrodoKEM algorithm names."""
        return list(FRODOKEM_NAME_2_OID)

    def _initialize_key(self):
        """Initialize the FrodoKEM public key."""
        if oqs is not None:
            self._kem_method = oqs.KeyEncapsulation(self._other_name)
        else:
            self._kem_method = FrodoKEM(self._other_name)

    def _get_header_name(self) -> bytes:
        """Return the key name to write the PEM-header for the key."""
        return b"FrodoKEM"

    def _check_name(self, name: str) -> Tuple[str, str]:
        """Validate the provided algorithm name."""
        if name.lower() not in self.supported_algorithms():
            raise ValueError(f"Invalid key name '{name}'. Expected one of {self.supported_algorithms()}.")

        _other = name.upper().replace("FRODOKEM", "FrodoKEM")
        return name, _other

    @classmethod
    def from_public_bytes(cls, data: bytes, name: str) -> "FrodoKEMPublicKey":
        """Load a FrodoKEM public key from raw bytes."""
        return super().from_public_bytes(data, name)  # type: ignore

    @property
    def key_size(self) -> int:
        """Get the size of the key."""
        if oqs is not None:
            return super().key_size
        return FrodoKEM(self._other_name).len_pk_bytes

    def encaps(self) -> Tuple[bytes, bytes]:
        """Encapsulate a shared secret using the public key."""
        if oqs is not None:
            return super().encaps()
        ct, ss = FrodoKEM(self._other_name).kem_encaps(self._public_key_bytes)
        return ss, ct

    @property
    def ct_length(self) -> int:
        """Get the length of the ciphertext."""
        if oqs is not None:
            return super().ct_length
        return FrodoKEM(self._other_name).len_ct_bytes

    @property
    def nist_level(self) -> int:
        """Get the claimed NIST level."""
        if oqs is not None:
            return super().nist_level
        return _FRODOKEM_NIST_LEVEL[self.name]


class FrodoKEMPrivateKey(PQKEMPrivateKey):
    """Represents a FrodoKEM private key."""

    @classmethod
    def supported_algorithms(cls) -> List[str]:
        """Return the FrodoKEM algorithm names."""
        return FrodoKEMPublicKey.supported_algorithms()

    def _derivate_public_key(self) -> bytes:
        """Derive the FrodoKEM public key from the private key."""
        fk = FrodoKEM(self._other_name)
        start = fk.len_s_bytes  # skip the private `s`
        end = start + fk.len_pk_bytes  # grab seedA || b
        return self._private_key_bytes[start:end]

    def _initialize_key(self):
        """Initialize the FrodoKEM private key."""
        if self._private_key_bytes is None and self._public_key_bytes is None:
            self._seed = self._seed or os.urandom(self.seed_size)

            if len(self._seed) != self.seed_size:
                raise InvalidKeyData(f"Invalid seed length for {self.name}. Expected {self.seed_size} bytes.")

            public_key, private_key = FrodoKEM(self._other_name).kem_keygen(self._seed)
            self._public_key_bytes = public_key
            self._private_key_bytes = private_key

        if oqs is not None and self._private_key_bytes is not None:
            self._kem_method = oqs.KeyEncapsulation(self._other_name, secret_key=self._private_key_bytes)

    def _check_name(self, name: str) -> Tuple[str, str]:
        """Validate the provided algorithm name."""
        return name, _frodokem_variant(name)

    def _get_header_name(self) -> bytes:
        """Return the key name to write the PEM-header for the key."""
        return b"FrodoKEM"

    def public_key(self) -> FrodoKEMPublicKey:
        """Derive the corresponding public key from the private key."""
        if self._public_key_bytes is None:
            self._public_key_bytes = self._derivate_public_key()
        return FrodoKEMPublicKey(public_key=self._public_key_bytes, alg_name=self.name)

    @classmethod
    def from_seed(cls, alg_name: str, seed: bytes) -> "FrodoKEMPrivateKey":
        """Create a FrodoKEM private key from a seed."""
        if alg_name.lower() not in cls.supported_algorithms():
            raise ValueError(
                f"Invalid FrodoKEM algorithm name: {alg_name}. Expected one of {cls.supported_algorithms()}."
            )

        _seed_size = sum(_FRODOKEM_SEEDS_SIZE[alg_name].values()) // 8
        # The constructor would replace an empty seed with a random one.
        if len(seed) != _seed_size:
            msg = f"Invalid seed length for {alg_name}. Expected {_seed_size} bytes, got {len(seed)} bytes."
            raise InvalidKeyData(msg)
        return cls(alg_name=alg_name, seed=seed)

    def private_numbers(self) -> bytes:
        """Return the private key seed, if available.

        :return: The private key seed as bytes.
        :raises ValueError: If the private key seed is not available.
        """
        if self._seed is None:
            raise ValueError("Private key seed is not available.")
        return self._seed

    @property
    def ct_length(self) -> int:
        """Get the length of the ciphertext."""
        if oqs is not None:
            return super().ct_length
        return FrodoKEM(self._other_name).len_ct_bytes

    def decaps(self, ct: bytes) -> bytes:
        """Decapsulate a shared secret using the private key.

        :param ct: The ciphertext to decapsulate the shared secret from.
        :return: The shared secret.
        :raises ValueError: If the ciphertext length is invalid or if the ciphertext is malformed.
        """
        if oqs is not None:
            return super().decaps(ct)

        if len(ct) != self.ct_length:
            raise ValueError(
                f"Invalid ciphertext length for {self.name}. Expected {self.ct_length} bytes, got {len(ct)} bytes."
            )
        try:
            return FrodoKEM(self._other_name).kem_decaps(self._private_key_bytes, ct)
        except IndexError as e:
            raise ValueError("Invalid ciphertext.") from e

    @classmethod
    def from_private_bytes(cls, data: bytes, name: str) -> "FrodoKEMPrivateKey":
        """Create a FrodoKEM private key from raw bytes.

        :param data: The private key as raw bytes.
        :param name: The algorithm name.
        :return: The FrodoKEM private key.
        :raises ValueError: If the key name is not supported.
        :raises InvalidKeyData: If the key data is invalid.
        """
        if name.lower() not in cls.supported_algorithms():
            raise ValueError(f"Invalid FrodoKEM algorithm name: {name}. Expected one of {cls.supported_algorithms()}.")

        if cls._seed_size(name) == len(data):
            # If the data is a seed, create a key from it
            return cls.from_seed(alg_name=name, seed=data)

        key_size = cls.expanded_key_size(name)
        if len(data) != key_size:
            raise InvalidKeyData(f"Invalid key size expected {key_size}, but got: {len(data)}")
        return cls(alg_name=name, private_bytes=data)

    @staticmethod
    def _seed_size(name: str) -> int:
        """Return the size of the seed used for key generation."""
        return sum(_FRODOKEM_SEEDS_SIZE[name.lower()].values()) // 8

    @staticmethod
    def expanded_key_size(name: str) -> int:
        """Return the size of the expanded private key ``s || seedA || b || S^T || pkh`` in bytes."""
        return FrodoKEM(_frodokem_variant(name)).len_sk_bytes

    @property
    def key_size(self) -> int:
        """Get the size of the key."""
        if oqs is not None:
            return super().key_size
        return FrodoKEM(self._other_name).len_sk_bytes

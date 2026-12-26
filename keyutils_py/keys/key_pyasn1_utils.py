# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Encrypt / decrypt PKCS#8 private keys (PBES2 + AES-256-CBC + PBKDF2-HMAC-SHA256).

Trimmed copy of ``cmp-test-suite/pq_logic/keys/key_pyasn1_utils.py``: the
Robot Framework decorators are dropped, and the dependency on
``resources.prepare_alg_ids`` is replaced by inline AlgorithmIdentifier
construction.
"""

import base64
import os
import textwrap
from typing import Callable, Tuple, TypeVar

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as aes_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3565, rfc5208, rfc8018, rfc9480

from keyutils_py.exceptions import BadAsn1Data, InvalidKeyData
from keyutils_py.utils import OQS_AVAILABLE, encode_to_der, try_decode_pyasn1

_KeyT = TypeVar("_KeyT")

CUSTOM_KEY_TYPES = [
    b"BASE",
    b"PQ",
    b"XMSS",
    b"XMSSMT",
    b"HSS",
]


def _compute_aes_cbc(key: bytes, data: bytes, iv: bytes, decrypt: bool = True) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes long for AES-CBC.")

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    block_size: int = algorithms.AES.block_size  # type: ignore[assignment]

    if decrypt:
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(data) + decryptor.finalize()
        unpadder = aes_padding.PKCS7(block_size).unpadder()
        return unpadder.update(decrypted) + unpadder.finalize()

    padder = aes_padding.PKCS7(block_size).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _build_pbkdf2_alg_id(salt: bytes, iterations: int, key_length: int) -> rfc9480.AlgorithmIdentifier:
    hmac_alg_id = rfc9480.AlgorithmIdentifier()
    hmac_alg_id["algorithm"] = rfc8018.id_hmacWithSHA256
    hmac_alg_id["parameters"] = univ.Any(encode_to_der(univ.Null("")))

    pbkdf2_params = rfc8018.PBKDF2_params()
    pbkdf2_params["salt"]["specified"] = univ.OctetString(salt)
    pbkdf2_params["iterationCount"] = iterations
    pbkdf2_params["keyLength"] = key_length
    pbkdf2_params["prf"] = hmac_alg_id

    alg_id = rfc9480.AlgorithmIdentifier()
    alg_id["algorithm"] = rfc8018.id_PBKDF2
    alg_id["parameters"] = univ.Any(encode_to_der(pbkdf2_params))
    return alg_id


def encrypt_private_key_pkcs8(
    private_key_der: bytes,
    password: str | bytes,
    iterations: int = 600000,
    salt_length: int = 16,
    iv_length: int = 16,
) -> bytes:
    """Encrypt ``private_key_der`` using PKCS#8 PBES2 with AES-256-CBC and PBKDF2-HMAC-SHA256."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not password:
        raise ValueError("Password must not be empty.")
    if iv_length != 16:
        raise ValueError("IV length must be 16 bytes for AES-CBC.")

    salt = os.urandom(salt_length)
    iv = os.urandom(iv_length)

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    encryption_key = kdf.derive(password)

    encrypted = _compute_aes_cbc(key=encryption_key, data=private_key_der, iv=iv, decrypt=False)

    enc_scheme = rfc9480.AlgorithmIdentifier()
    enc_scheme["algorithm"] = rfc3565.id_aes256_CBC
    enc_scheme["parameters"] = univ.Any(encode_to_der(univ.OctetString(iv)))

    pbes2_params = rfc8018.PBES2_params()
    pbes2_params["keyDerivationFunc"] = _build_pbkdf2_alg_id(salt, iterations, 32)
    pbes2_params["encryptionScheme"] = enc_scheme

    pbes2_alg_id = rfc9480.AlgorithmIdentifier()
    pbes2_alg_id["algorithm"] = rfc8018.id_PBES2
    pbes2_alg_id["parameters"] = univ.Any(encode_to_der(pbes2_params))

    enc_pki = rfc5208.EncryptedPrivateKeyInfo()
    enc_pki["encryptionAlgorithm"] = pbes2_alg_id
    enc_pki["encryptedData"] = univ.OctetString(encrypted)
    return encode_to_der(enc_pki)


#: Upper bound accepted when decrypting, so a crafted file cannot hang the loader.
MAX_PBKDF2_ITERATIONS = 10_000_000


def encrypt_private_key_pkcs8_pem(
    private_key_der: bytes,
    password: str | bytes,
    iterations: int = 600000,
    salt_length: int = 16,
    iv_length: int = 16,
) -> bytes:
    """Encrypt and PEM-armor the result of :func:`encrypt_private_key_pkcs8`."""
    encrypted_der = encrypt_private_key_pkcs8(
        private_key_der=private_key_der,
        password=password,
        iterations=iterations,
        salt_length=salt_length,
        iv_length=iv_length,
    )
    body = "\n".join(textwrap.wrap(base64.b64encode(encrypted_der).decode("ascii"), 64))
    pem = f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n"
    return pem.encode("ascii")


def _derive_decryption_key(encrypted_der: bytes, password: str | bytes) -> Tuple[bytes, bytes, bytes]:
    """Return the AES key, the IV and the ciphertext of a DER-encoded ``EncryptedPrivateKeyInfo``."""
    if isinstance(password, str):
        password = password.encode("utf-8")

    try:
        enc_pki, rest = try_decode_pyasn1(encrypted_der, rfc5208.EncryptedPrivateKeyInfo())
    except BadAsn1Data as exc:
        raise InvalidKeyData("Failed to decode EncryptedPrivateKeyInfo.") from exc
    if rest:
        raise ValueError("Trailing data after EncryptedPrivateKeyInfo.")

    enc_alg = enc_pki["encryptionAlgorithm"]
    if enc_alg["algorithm"] != rfc8018.id_PBES2:
        raise ValueError(f"Unsupported encryption algorithm: {enc_alg['algorithm']}. Expected PBES2.")

    pbes2_params, _ = try_decode_pyasn1(enc_alg["parameters"], rfc8018.PBES2_params())

    kdf_alg = pbes2_params["keyDerivationFunc"]
    if kdf_alg["algorithm"] != rfc8018.id_PBKDF2:
        raise ValueError(f"Unsupported KDF: {kdf_alg['algorithm']}. Expected PBKDF2.")

    pbkdf2_params, _ = try_decode_pyasn1(kdf_alg["parameters"], rfc8018.PBKDF2_params())
    if pbkdf2_params["salt"].getName() != "specified":
        raise ValueError("Unsupported PBKDF2 salt: only the `specified` form is supported.")
    salt = bytes(pbkdf2_params["salt"]["specified"])
    iterations = int(pbkdf2_params["iterationCount"])
    key_length = int(pbkdf2_params["keyLength"]) if pbkdf2_params["keyLength"].isValue else 32
    # Untrusted file input: bound the work factor and keep the key size matching AES-256.
    if not 1 <= iterations <= MAX_PBKDF2_ITERATIONS:
        raise ValueError(f"PBKDF2 iteration count {iterations} is outside 1..{MAX_PBKDF2_ITERATIONS}.")
    if key_length != 32:
        raise ValueError(f"PBKDF2 keyLength {key_length} does not match AES-256 (32).")

    enc_scheme = pbes2_params["encryptionScheme"]
    if enc_scheme["algorithm"] != rfc3565.id_aes256_CBC:
        raise ValueError(f"Unsupported encryption scheme: {enc_scheme['algorithm']}. Expected AES-256-CBC.")
    iv_asn1, _ = try_decode_pyasn1(enc_scheme["parameters"], univ.OctetString())
    iv = bytes(iv_asn1)

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=key_length, salt=salt, iterations=iterations)
    return kdf.derive(password), iv, bytes(enc_pki["encryptedData"])


def decrypt_private_key_pkcs8(encrypted_der: bytes, password: str | bytes) -> bytes:
    """Decrypt a DER-encoded EncryptedPrivateKeyInfo (PBES2 / AES-256-CBC / PBKDF2-HMAC-SHA256).

    To load a key from the result, use :func:`load_encrypted_private_key`, which reports every failure the same way.
    """
    key, iv, ciphertext = _derive_decryption_key(encrypted_der, password)
    return _compute_aes_cbc(key=key, data=ciphertext, iv=iv, decrypt=True)


def load_encrypted_private_key(encrypted_der: bytes, password: str | bytes, parse: Callable[[bytes], _KeyT]) -> _KeyT:
    """Decrypt a DER-encoded EncryptedPrivateKeyInfo and return ``parse(plaintext)``.

    The encryption has no integrity check, so a wrong password or a damaged file can fail in the decryption or only in
    ``parse``. Both are reported the same way, and ``parse`` must not log. Not covered: the run time, and the warnings
    of ``cryptography`` for a DSA or DH key inside a composite key.

    :raises InvalidKeyData: For every failure after the key derivation, always with the same message and no cause.
    :raises BadAsn1Data: If the encryption parameters are absent or cannot be decoded.
    :raises ValueError: If the encryption parameters are not supported, or data follows the EncryptedPrivateKeyInfo.
    """
    return _decrypt_and_parse(*_derive_decryption_key(encrypted_der, password), parse)


def _decrypt_and_parse(key: bytes, iv: bytes, ciphertext: bytes, parse: Callable[[bytes], _KeyT]) -> _KeyT:
    """Return ``parse(plaintext)`` and report every failure the same way, see :func:`load_encrypted_private_key`."""
    try:
        return parse(_compute_aes_cbc(key=key, data=ciphertext, iv=iv, decrypt=True))
    except Exception:  # noqa: BLE001  # pylint: disable=broad-exception-caught
        pass
    # Raised outside the handler, so that the cause is not in ``__context__`` either.
    # The hint depends on the installation only, never on the decrypted data.
    hint = "" if OQS_AVAILABLE else " (liboqs is not installed)"
    raise InvalidKeyData(f"Cannot decrypt the private key: wrong password, damaged file or unsupported key type{hint}.")


#: The first line of the headers of a legacy encrypted PEM block, see :func:`load_legacy_encrypted_private_key`.
LEGACY_ENCRYPTED_PEM_HEADER = b"Proc-Type: 4,ENCRYPTED"


def _derive_legacy_decryption_key(pem_data: bytes, password: str | bytes) -> Tuple[bytes, bytes, bytes]:
    """Return the AES key, the IV and the ciphertext of a PEM block with ``Proc-Type`` and ``DEK-Info`` headers."""
    if isinstance(password, str):
        password = password.encode("utf-8")

    lines = [line.strip() for line in pem_data.splitlines()[1:-1]]
    # Base64 has no colon, so a line with one is a header.
    headers = dict(line.split(b":", 1) for line in lines if b":" in line)
    if b"DEK-Info" not in headers:
        raise InvalidKeyData("The encrypted PEM block has no DEK-Info header.")

    label, _, iv_hex = headers[b"DEK-Info"].strip().partition(b",")
    # The derived key has 32 octets, so no other label can be right.
    if label != b"AES-256-CBC":
        name = label.decode("ascii", "backslashreplace")
        raise ValueError(f"Unsupported encryption algorithm: {name}. Expected AES-256-CBC.")
    try:
        iv = bytes.fromhex(iv_hex.decode("ascii"))
        ciphertext = base64.b64decode(b"".join(line for line in lines if b":" not in line), validate=True)
    except ValueError as exc:
        raise InvalidKeyData("The IV or the body of the encrypted PEM block is malformed.") from exc
    if len(iv) != 16:
        raise InvalidKeyData(f"The IV of the encrypted PEM block has {len(iv)} octets instead of 16.")

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=iv, iterations=100_000)
    return kdf.derive(password), iv, ciphertext


def load_legacy_encrypted_private_key(pem_data: bytes, password: str | bytes, parse: Callable[[bytes], _KeyT]) -> _KeyT:
    """Decrypt a PEM block with ``Proc-Type`` and ``DEK-Info`` headers and return ``parse(plaintext)``.

    This is the format of the cmp-test-suite: AES-256-CBC with a key from PBKDF2-HMAC-SHA256 (the IV is the salt,
    100,000 iterations). OpenSSL writes the same headers but derives the key in another way, so its files fail like
    a wrong password. A failure after the key derivation is reported as in :func:`load_encrypted_private_key`.

    :param pem_data: One complete PEM block, from its BEGIN line to its END line.
    :raises InvalidKeyData: If the PEM block is malformed, or for every failure after the key derivation.
    :raises ValueError: If ``DEK-Info`` names another algorithm than ``AES-256-CBC``.
    """
    return _decrypt_and_parse(*_derive_legacy_decryption_key(pem_data, password), parse)


def decode_encrypted_private_key_pem(pem_data: bytes) -> bytes:
    """Return the DER bytes of a PEM-armoured ``ENCRYPTED PRIVATE KEY`` block."""
    lines = pem_data.splitlines()
    b64_lines = []
    in_block = False
    for line in lines:
        if line.strip() == b"-----BEGIN ENCRYPTED PRIVATE KEY-----":
            in_block = True
            continue
        if line.strip() == b"-----END ENCRYPTED PRIVATE KEY-----":
            break
        if in_block:
            b64_lines.append(line.strip())

    return base64.b64decode(b"".join(b64_lines))


def decrypt_private_key_pkcs8_pem(pem_data: bytes, password: str | bytes) -> bytes:
    """Decrypt a PEM-armoured ``ENCRYPTED PRIVATE KEY`` block."""
    return decrypt_private_key_pkcs8(decode_encrypted_private_key_pem(pem_data), password)


def load_enc_key(password: str | bytes, data: bytes) -> bytes:
    """Decrypt a PEM-armoured PKCS#8 ``ENCRYPTED PRIVATE KEY`` and return DER bytes.

    Only the PKCS#8 EncryptedPrivateKeyInfo format is supported here. The legacy ``Proc-Type``/``DEK-Info``
    format of older cmp-test-suite keys is read by :func:`load_legacy_encrypted_private_key`.
    """
    lines = data.splitlines()
    if not lines:
        raise ValueError("Empty PEM data.")
    if lines[0].rstrip() != b"-----BEGIN ENCRYPTED PRIVATE KEY-----":
        raise ValueError(
            "Only PKCS#8 EncryptedPrivateKeyInfo PEM is supported (expected `-----BEGIN ENCRYPTED PRIVATE KEY-----`)."
        )
    return decrypt_private_key_pkcs8_pem(data, password)

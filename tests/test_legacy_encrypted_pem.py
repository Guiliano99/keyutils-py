# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Load private keys in the encrypted PEM format with ``Proc-Type`` and ``DEK-Info`` headers of the cmp-test-suite."""

import base64
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from keyutils_py import generate_key, load_private_key_from_file, save_key
from keyutils_py.exceptions import InvalidKeyData

PASSWORD = "secret"
IV = bytes(range(16))


def _legacy_pem(der: bytes, label: str = "AES-256-CBC", key_length: int = 32) -> bytes:
    """Encrypt ``der`` with PBKDF2-HMAC-SHA256 (the IV is the salt) and AES-CBC."""
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=key_length, salt=IV, iterations=100_000).derive(
        PASSWORD.encode("ascii")
    )
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(IV)).encryptor()
    encrypted = encryptor.update(padder.update(der) + padder.finalize()) + encryptor.finalize()
    return (
        "-----BEGIN ML-DSA-44 PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        f"DEK-Info: {label},{IV.hex().upper()}\n"
        "\n"
        f"{base64.encodebytes(encrypted).decode('ascii')}"
        "-----END ML-DSA-44 PRIVATE KEY-----\n"
    ).encode("ascii")


class TestLegacyEncryptedPem(unittest.TestCase):
    """Only ``AES-256-CBC`` is read, the one label that the cmp-test-suite writes."""

    @classmethod
    def setUpClass(cls):
        cls.key = generate_key("ml-dsa-44")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "key.pem")
        save_key(self.key, self.path, password=None)
        with open(self.path, "rb") as file:
            self.der = base64.b64decode(b"".join(file.read().splitlines()[1:-1]))

    def _load(self, pem: bytes, password=PASSWORD):
        with open(self.path, "wb") as file:
            file.write(pem)
        return load_private_key_from_file(self.path, password=password)

    def test_aes_256_label_is_loaded(self):
        """
        GIVEN an ML-DSA key encrypted with a 256-bit key and labelled AES-256-CBC, after a comment.
        WHEN loading the file with the password,
        THEN the same key is returned.
        """
        self.assertEqual(self._load(b"# a comment\n\n" + _legacy_pem(self.der)), self.key)

    def test_name_of_several_words_is_loaded(self):
        """
        GIVEN an encrypted ML-DSA key whose PEM label has a name of several words.
        WHEN loading the file with the password,
        THEN the same key is returned, as for an unencrypted key with such a label.
        """
        pem = _legacy_pem(self.der).replace(b"ML-DSA-44 PRIVATE", b"SOME OTHER_NAME PRIVATE")
        self.assertEqual(self._load(pem), self.key)

    def test_plain_key_before_a_legacy_block_is_loaded(self):
        """
        GIVEN a file with an unencrypted key and a legacy encrypted key after it.
        WHEN loading the file without a password,
        THEN the first key is returned.
        """
        with open(self.path, "rb") as file:
            plain = file.read()
        self.assertEqual(self._load(plain + _legacy_pem(b"not read"), password=None), self.key)

    def test_other_labels_are_refused(self):
        """
        GIVEN files with another label than AES-256-CBC, encrypted with the key length of the label or with 256 bits.
        WHEN loading each file with the password,
        THEN a ValueError names the label as unsupported.
        """
        for label, key_length in (
            ("AES-128-CBC", 16),
            ("AES-128-CBC", 32),
            ("AES-192-CBC", 24),
            ("AES-192-CBC", 32),
            ("DES-EDE3-CBC", 32),
        ):
            with self.subTest(label=label, key_length=key_length):
                with self.assertRaisesRegex(ValueError, f"Unsupported encryption algorithm: {label}"):
                    self._load(_legacy_pem(self.der, label, key_length))

    def test_failed_decryption_looks_like_pkcs8(self):
        """
        GIVEN a legacy file and a PKCS #8 file, both encrypted.
        WHEN loading each with a wrong password,
        THEN both raise InvalidKeyData with the same message and no cause.
        """
        save_key(self.key, self.path, password=PASSWORD)
        with open(self.path, "rb") as file:
            pkcs8_pem = file.read()
        errors = []
        for pem in (pkcs8_pem, _legacy_pem(self.der)):
            with self.assertRaises(InvalidKeyData) as caught:
                self._load(pem, password="wrong")
            self.assertIsNone(caught.exception.__context__)
            errors.append(str(caught.exception))
        self.assertEqual(errors[0], errors[1])

    def test_malformed_file_is_refused(self):
        """
        GIVEN legacy files with a damaged header, body or END line.
        WHEN loading each file with the password,
        THEN InvalidKeyData is raised.
        """
        pem = _legacy_pem(self.der)
        iv_hex = IV.hex().upper().encode("ascii")
        for case, data in {
            "no DEK-Info": pem.replace(b"DEK-Info", b"Comment"),
            "no IV": pem.replace(b"," + iv_hex, b""),
            "IV is not hex": pem.replace(iv_hex, b"Z" * 32),
            "IV is not ASCII": pem.replace(iv_hex, b"\xff" * 32),
            "short IV": pem.replace(iv_hex, iv_hex[2:]),
            "bad base64": pem.replace(b"\n-----END", b"!\n-----END"),
            "END line of another key": pem.replace(b"END ML-DSA-44", b"END ML-DSA-65"),
            "no END line": pem[: pem.index(b"-----END")],
        }.items():
            with self.subTest(case=case), self.assertRaises(InvalidKeyData):
                self._load(data)

    def test_missing_password_is_refused(self):
        """
        GIVEN a legacy encrypted file.
        WHEN loading it without a password,
        THEN a ValueError asks for the password.
        """
        with self.assertRaisesRegex(ValueError, "Password required"):
            self._load(_legacy_pem(self.der), password=None)


if __name__ == "__main__":
    unittest.main()

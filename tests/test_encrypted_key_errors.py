# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Every failed load of an encrypted private key raises the same error."""

import base64
import os
import tempfile
import unittest

from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, NoEncryption, PrivateFormat

from keyutils_py import generate_key, load_private_key_from_file, load_private_key_from_one_asym_key, save_key
from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.types import DHPrivateKey, DSAPrivateKey

PASSWORD = "secret"
# The AlgorithmIdentifier of AES-256-CBC: the OID, then the OCTET STRING header of the 16-octet IV.
AES_256_CBC_IV_HEADER = bytes.fromhex("060960864801650304012a0410")
# 1.3.101.112, and 1.3.101.1, which is no key algorithm. They stand in the octets 7 to 11 of the PKCS#8 structure.
ED25519_OID = bytes.fromhex("06032b6570")
UNKNOWN_OID = bytes.fromhex("06032b6501")


def _to_pem(der: bytes) -> bytes:
    body = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}-----END ENCRYPTED PRIVATE KEY-----\n".encode("ascii")


def _flip(der: bytes, index: int) -> bytes:
    data = bytearray(der)
    data[index] ^= 0xFF
    return bytes(data)


def _bad_padding(der: bytes) -> bytes:
    """Damage the padding."""
    return _flip(der, -17)


def _bad_structure(der: bytes) -> bytes:
    """Damage the start of the encoded key; the padding stays valid."""
    return _flip(der, der.index(AES_256_CBC_IV_HEADER) + len(AES_256_CBC_IV_HEADER))


def _unknown_algorithm(der: bytes) -> bytes:
    """Change the OID of an encrypted Ed25519 key: in CBC mode, a change of the IV changes the first plaintext block."""
    data = bytearray(der)
    index = der.index(AES_256_CBC_IV_HEADER) + len(AES_256_CBC_IV_HEADER) + 11
    data[index] ^= ED25519_OID[-1] ^ UNKNOWN_OID[-1]
    return bytes(data)


def _bad_public_key(der: bytes) -> bytes:
    """Damage the public key; the padding stays valid."""
    return _flip(der, -32)


def _fixture(name: str) -> str:
    return os.path.join(KEYS_DIR, "trad_keys", name)


class TestEncryptedKeyErrors(unittest.TestCase):
    """The type, the message and the cause of the error are the same for every failure after the key derivation."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "key.pem")

    def _load_file(self, pem: bytes, password: str):
        with open(self.path, "wb") as file:
            file.write(pem)
        return load_private_key_from_file(self.path, password=password)

    def _encrypted_der(self, key) -> bytes:
        save_key(key, self.path, password=PASSWORD)
        with open(self.path, "rb") as file:
            return base64.b64decode(b"".join(file.read().splitlines()[1:-1]))

    def _failure(self, load, pem: bytes, password: str):
        # The parsers must not log either.
        with self.assertNoLogs(level="DEBUG"), self.assertRaises(InvalidKeyData) as caught:
            load(pem, password)
        error = caught.exception
        return type(error), str(error), error.__cause__, error.__context__

    def test_every_failure_looks_the_same(self):
        """
        GIVEN encrypted ML-DSA, DSA and DH keys, each with a wrong password, bad padding and a bad structure.
        WHEN loading them through every exposed loader,
        THEN all failures have the same type and message, no cause and no log record.
        """
        dsa_key = load_private_key_from_file(_fixture("private-key-dsa-2048.pem"), password=None)
        dh_key = load_private_key_from_file(_fixture("private-key-dhx-2048-256.pem"), password=None)
        cases = {
            "ml-dsa file": (generate_key("ml-dsa-44"), self._load_file),
            "dsa file": (dsa_key, self._load_file),
            "dh file": (dh_key, self._load_file),
            "DSAPrivateKey.load": (dsa_key, lambda pem, pw: DSAPrivateKey.load(pem, password=pw)),
            "DHPrivateKey.load": (dh_key, lambda pem, pw: DHPrivateKey.load(pem, password=pw)),
        }
        seen = set()
        for name, (key, load) in cases.items():
            der = self._encrypted_der(key)
            self.assertEqual(load(_to_pem(der), PASSWORD).public_key(), key.public_key())
            for case, data, password in (
                ("wrong password", der, "wrong"),
                ("bad padding", _bad_padding(der), PASSWORD),
                ("bad structure", _bad_structure(der), PASSWORD),
            ):
                with self.subTest(loader=name, case=case):
                    failure = self._failure(load, _to_pem(data), password)
                    self.assertIsNone(failure[2])
                    self.assertIsNone(failure[3])
                    seen.add(failure)
        self.assertEqual(len(seen), 1, seen)

    def test_mismatching_public_key_looks_like_bad_padding(self):
        """
        GIVEN an encrypted SLH-DSA key with a damaged public key, and the same key with bad padding.
        WHEN loading both,
        THEN the errors are the same, although the first one fails after the private key was parsed.
        """
        der = self._encrypted_der(generate_key("slh-dsa-sha2-128f"))
        damaged = self._failure(self._load_file, _to_pem(_bad_public_key(der)), PASSWORD)
        self.assertEqual(damaged, self._failure(self._load_file, _to_pem(_bad_padding(der)), PASSWORD))

    def test_unsupported_key_type_looks_like_bad_padding(self):
        """
        GIVEN an encrypted Ed25519 key, intact, with an unknown algorithm, a bad structure or bad padding.
        WHEN loading them, the intact one also with a wrong password,
        THEN the intact key is loaded with its password, and all other errors are the same.
        """
        key = generate_key("ed25519")
        plain = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        self.assertEqual(plain[7:12], ED25519_OID)
        with self.assertRaises(NotImplementedError):
            load_private_key_from_one_asym_key(plain.replace(ED25519_OID, UNKNOWN_OID))

        pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(PASSWORD.encode("ascii")))
        der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
        self.assertEqual(self._load_file(pem, PASSWORD).public_key(), key.public_key())
        expected = self._failure(self._load_file, _to_pem(_bad_padding(der)), PASSWORD)
        for case, data, password in (
            ("unknown algorithm", _unknown_algorithm(der), PASSWORD),
            ("wrong password", der, "wrong"),
            ("bad structure", _bad_structure(der), PASSWORD),
        ):
            with self.subTest(case=case):
                self.assertEqual(self._failure(self._load_file, _to_pem(data), password), expected)


if __name__ == "__main__":
    unittest.main()

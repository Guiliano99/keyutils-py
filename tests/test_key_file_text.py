# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""The file loaders find the key in a PEM file with other text and refuse a file without a complete key block."""

import base64
import os
import tempfile
import unittest

from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from keyutils_py import generate_key, load_private_key_from_file, load_public_key_from_file, save_key
from keyutils_py.exceptions import InvalidKeyData

PASSWORD = "secret"
# What `openssl pkcs12` writes before each block.
BAG_ATTRIBUTES = (
    b"Bag Attributes\n    friendlyName: key-1\n    localKeyID: 01 23 45 67\nKey Attributes: <No Attributes>\n"
)
CERTIFICATE = b"-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n"


def _private_pem(key, encryption=NoEncryption()) -> bytes:
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, encryption)


def _public_pem(key) -> bytes:
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _body(pem: bytes) -> bytes:
    return b"".join(pem.splitlines()[1:-1])


class TestKeyFileText(unittest.TestCase):
    """RFC 7468 permits text before a PEM block (Section 2) and after it (Section 5.2), and several blocks in a file."""

    @classmethod
    def setUpClass(cls):
        cls.key = generate_key("ml-dsa-44")
        cls.other = generate_key("ml-dsa-44")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "key.pem")

    def _load_private(self, data: bytes, password=None):
        with open(self.path, "wb") as file:
            file.write(data)
        return load_private_key_from_file(self.path, password=password)

    def _load_public(self, data: bytes):
        with open(self.path, "wb") as file:
            file.write(data)
        return load_public_key_from_file(self.path)

    def _saved(self, password=None) -> bytes:
        save_key(self.key, self.path, password=password)
        with open(self.path, "rb") as file:
            return file.read()

    def _forms(self) -> dict:
        """Return the PEM, the loader and the expected key of every kind of block that the package writes."""
        public_pem = _public_pem(self.key)
        self.assertIn(b"BEGIN ML-DSA PRIVATE KEY", _private_pem(self.key))
        self.assertIn(b"BEGIN PQ PUBLIC KEY", public_pem)
        return {
            "PRIVATE KEY": (self._saved(), self._load_private, self.key),
            "<NAME> PRIVATE KEY": (_private_pem(self.key), self._load_private, self.key),
            "ENCRYPTED PRIVATE KEY": (
                self._saved(PASSWORD),
                lambda data: self._load_private(data, PASSWORD),
                self.key,
            ),
            "PUBLIC KEY": (public_pem.replace(b"PQ PUBLIC", b"PUBLIC"), self._load_public, self.key.public_key()),
            "<NAME> PUBLIC KEY": (public_pem, self._load_public, self.key.public_key()),
        }

    def test_text_around_the_key_is_ignored(self):
        """
        GIVEN key files with explanatory text, a certificate, comments or other line ends around the key.
        WHEN loading each file,
        THEN the key is returned.
        """
        for form, (pem, load, expected) in self._forms().items():
            for case, data in {
                "text before": BAG_ATTRIBUTES + pem,
                "text after": pem + b"Text after the key\n",
                "certificate before": BAG_ATTRIBUTES + CERTIFICATE + BAG_ATTRIBUTES + pem,
                "certificate after": pem + CERTIFICATE,
                "UTF-8 comment": "# Schlüssel für den Test\n\n".encode("utf-8") + pem,
                "UTF-8 text": "Schlüssel für den Test\n".encode("utf-8") + pem,
                "UTF-8 byte order mark": b"\xef\xbb\xbf" + pem,
                "comment inside": pem.replace(b"KEY-----\n", b"KEY-----\n# a comment\n", 1),
                "comment that names a block": b"# -----BEGIN ENCRYPTED PRIVATE KEY-----\n" + pem,
                "CRLF": (BAG_ATTRIBUTES + pem + CERTIFICATE).replace(b"\n", b"\r\n"),
                "CR": (BAG_ATTRIBUTES + pem + CERTIFICATE).replace(b"\n", b"\r"),
            }.items():
                with self.subTest(form=form, case=case):
                    self.assertEqual(load(data), expected)

    def test_key_of_the_right_kind_is_taken(self):
        """
        GIVEN files with the private key and the public key, in both orders.
        WHEN loading each file with the private key loader and with the public key loader,
        THEN each loader returns the key of its kind.
        """
        private_pem, public_pem = _private_pem(self.key), _public_pem(self.key)
        for data in (private_pem + public_pem, public_pem + private_pem):
            with self.subTest(first=data.splitlines()[0]):
                self.assertEqual(self._load_private(data), self.key)
                self.assertEqual(self._load_public(data), self.key.public_key())

    def test_first_key_is_taken(self):
        """
        GIVEN files with two private keys, plain or encrypted, or two public keys.
        WHEN loading each file,
        THEN the first key is returned.
        """
        plain = _private_pem(self.key)
        other_encrypted = _private_pem(self.other, BestAvailableEncryption(PASSWORD.encode("ascii")))
        self.assertEqual(self._load_private(plain + _private_pem(self.other)), self.key)
        self.assertEqual(self._load_private(plain + other_encrypted), self.key)
        self.assertEqual(self._load_private(other_encrypted + plain, PASSWORD), self.other)
        self.assertEqual(self._load_public(_public_pem(self.key) + _public_pem(self.other)), self.key.public_key())

    def test_bare_base64_is_loaded(self):
        """
        GIVEN files with the base64 text of a key after a comment, without a PEM block.
        WHEN loading each file,
        THEN the key is returned.
        """
        self.assertEqual(self._load_private(b"# a comment\n" + _body(_private_pem(self.key))), self.key)
        self.assertEqual(self._load_public(b"# a comment\n" + _body(_public_pem(self.key))), self.key.public_key())

    def test_file_without_the_key_is_refused(self):
        """
        GIVEN files without a PEM block of the right kind.
        WHEN loading each file as a private key and as a public key,
        THEN InvalidKeyData is raised.
        """
        private_pem, public_pem = _private_pem(self.key), _public_pem(self.key)
        common = {
            "empty": b"",
            "text": b"nothing here",
            "text that names an encryption header": b"Notes:\nProc-Type: 4,ENCRYPTED\n",
            "UTF-8 text": "kein Schlüssel".encode("utf-8"),
            "UTF-16": private_pem.decode("ascii").encode("utf-16"),
            "certificate": BAG_ATTRIBUTES + CERTIFICATE,
        }
        for load, cases in (
            (self._load_private, {"other kind": public_pem, "DER": base64.b64decode(_body(private_pem))}),
            (self._load_public, {"other kind": private_pem, "DER": base64.b64decode(_body(public_pem))}),
        ):
            for case, data in {**common, **cases}.items():
                with self.subTest(loader=load.__name__, case=case), self.assertRaises(InvalidKeyData):
                    load(data)

    def test_damaged_block_is_refused(self):
        """
        GIVEN key files with a damaged base64 body or END line, alone and with an intact key after it.
        WHEN loading each file,
        THEN InvalidKeyData is raised and the second key is not taken.
        """
        for form, (pem, load, _) in self._forms().items():
            begin, end = pem.splitlines()[0], pem.splitlines()[-1]
            for case, data in {
                "bad base64": begin + b"\nAAA\n" + end + b"\n",
                "no base64": begin + b"\n!!!\n" + end + b"\n",
                "body is not ASCII": begin + b"\n\xff\xfe\n" + end + b"\n",
                "END of another label": pem.replace(b"-----END ", b"-----END OTHER "),
                "no END": pem.replace(end + b"\n", b""),
            }.items():
                for following in (b"", pem):
                    with self.subTest(form=form, case=case, second_key=bool(following)):
                        with self.assertRaises(InvalidKeyData):
                            load(data + following)

    def test_traditional_key_after_text(self):
        """
        GIVEN a private and a public EC key after other text, and the private key as a SEC 1 file.
        WHEN loading each file,
        THEN the key is loaded, and the SEC 1 file raises InvalidKeyData.
        """
        key = generate_key("ecdsa")
        self.assertEqual(
            self._load_private(BAG_ATTRIBUTES + _private_pem(key)).private_numbers(), key.private_numbers()
        )
        self.assertEqual(self._load_public(BAG_ATTRIBUTES + _public_pem(key)), key.public_key())
        with self.assertRaises(InvalidKeyData):
            self._load_private(key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()))


if __name__ == "__main__":
    unittest.main()

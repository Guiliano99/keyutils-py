# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""The version rules of RFC 5958 Section 2 for post-quantum and hybrid private keys."""

import base64
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from keyutils_py import (
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    prepare_one_asymmetric_key,
    save_key,
)
from keyutils_py.asn1utils import encode_to_der
from keyutils_py.exceptions import InvalidKeyData
from pyasn1_alt_modules import rfc5958

# One algorithm for each way a post-quantum or hybrid private key is parsed.
ALGORITHMS = (
    "ml-dsa-44",
    "ml-kem-768",
    "slh-dsa-sha2-128f",
    "falcon-512",
    "sntrup761",
    "frodokem-976-aes",
    "xwing",
    "composite-sig-ml-dsa-44-ed25519",
    "composite-kem-ml-kem-768-x25519",
    "chempat-sntrup761-x25519",
)


class TestOneAsymKeyVersion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = {name: generate_key(name) for name in ALGORITHMS}

    def _assert_refused(self, structure: rfc5958.OneAsymmetricKey) -> None:
        """Check that the decoded structure and its DER encoding are both refused."""
        for data in (structure, encode_to_der(structure)):
            with self.subTest(data=type(data).__name__), self.assertRaisesRegex(InvalidKeyData, "PKCS#8 version"):
                load_private_key_from_one_asym_key(data)

    def test_unknown_version_is_refused(self):
        """GIVEN post-quantum and hybrid private keys as OneAsymmetricKey.
        WHEN the version is not v1 (0) or v2 (1) and the key is loaded.
        THEN InvalidKeyData names the version.
        """
        for name, key in self.keys.items():
            # Python cannot print the last one, so a message must not contain it.
            for case, version in {"-1": -1, "2": 2, "5": 5, "2**20000": 1 << 20000}.items():
                with self.subTest(name=name, version=case):
                    structure = prepare_one_asymmetric_key(key)
                    structure["version"] = version
                    self._assert_refused(structure)

    def test_version_0_with_public_key_is_refused(self):
        """GIVEN post-quantum and hybrid private keys as OneAsymmetricKey with the matching publicKey.
        WHEN the version is v1 (0) and the key is loaded.
        THEN InvalidKeyData is raised, because a publicKey needs v2 (1).
        """
        for name, key in self.keys.items():
            with self.subTest(name=name):
                structure = prepare_one_asymmetric_key(key)
                structure["version"] = 0
                self._assert_refused(structure)

    def test_structure_without_version_is_refused(self):
        """GIVEN a decoded ML-DSA and an X-Wing OneAsymmetricKey.
        WHEN the mandatory version has no value and the structure is loaded.
        THEN InvalidKeyData is raised.
        """
        for name in ("ml-dsa-44", "xwing"):
            with self.subTest(name=name):
                structure = prepare_one_asymmetric_key(self.keys[name])
                structure.setComponentByName("version")
                with self.assertRaises(InvalidKeyData):
                    load_private_key_from_one_asym_key(structure)

    def test_files_with_a_wrong_version_are_refused(self):
        """GIVEN an ML-KEM and an X-Wing key as PEM file with version 5, and with version 0 and a publicKey.
        WHEN the file is loaded.
        THEN InvalidKeyData names the version.
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            for name in ("ml-kem-768", "xwing"):
                for version in (0, 5):
                    with self.subTest(name=name, version=version):
                        structure = prepare_one_asymmetric_key(self.keys[name])
                        structure["version"] = version
                        with open(path, "wb") as file:
                            file.write(_pem(encode_to_der(structure)))
                        with self.assertRaisesRegex(InvalidKeyData, "PKCS#8 version"):
                            load_private_key_from_file(path)

    def test_every_written_key_loads(self):
        """GIVEN post-quantum and hybrid private keys.
        WHEN each is written with save_key (plain and encrypted), private_bytes and prepare_one_asymmetric_key.
        THEN the loaders accept the version of every output.
        """
        der = (serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            for name, key in self.keys.items():
                with self.subTest(name=name):
                    structures = (prepare_one_asymmetric_key(key), key.private_bytes(*der))
                    loaded = [load_private_key_from_one_asym_key(data) for data in structures]
                    for password in (None, "secret"):
                        save_key(key, path, password=password)
                        loaded.append(load_private_key_from_file(path, password=password))
                    self.assertTrue(all(other == key for other in loaded))


def _pem(der: bytes) -> bytes:
    return b"-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(der) + b"-----END PRIVATE KEY-----\n"


if __name__ == "__main__":
    unittest.main()

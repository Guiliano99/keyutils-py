# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""`private_bytes` never writes a plaintext key when an encryption was asked for."""

import unittest

from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from keyutils_py import MissingOQSDependencyError, generate_key

ALGORITHMS = (
    "ml-dsa-44",
    "ml-kem-768",
    "slh-dsa-sha2-128f",
    "falcon-512",
    "xwing",
    "composite-sig-ml-dsa-44-ecdsa-secp256r1",
    "composite-kem-ml-kem-768-x25519",
    "hss_lms_sha256_m32_h5_lmots_sha256_n32_w1",
    "xmss-sha2_10_256",
)


class TestPrivateBytesEncryption(unittest.TestCase):
    def test_unsupported_encryption_is_refused(self):
        """
        GIVEN a private key of each family and an encryption made with `PrivateFormat.encryption_builder`,
        WHEN the key is serialised as PKCS #8, in PEM and in DER,
        THEN ValueError is raised instead of returning the unencrypted key.
        """
        encryption = PrivateFormat.PKCS12.encryption_builder().build(b"pw")
        for name in ALGORITHMS:
            with self.subTest(name=name):
                try:
                    key = generate_key(name)
                except MissingOQSDependencyError as exc:
                    self.skipTest(str(exc))
                for encoding in (Encoding.PEM, Encoding.DER):
                    with self.assertRaises(ValueError):
                        key.private_bytes(encoding, PrivateFormat.PKCS8, encryption)

    def test_supported_encryptions_still_work(self):
        """
        GIVEN an ML-DSA private key,
        WHEN it is serialised with `NoEncryption` and with `BestAvailableEncryption`,
        THEN the first PEM is plaintext and the second one is an encrypted private key.
        """
        key = generate_key("ml-dsa-44")
        plain = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        encrypted = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"pw"))
        self.assertNotIn(b"ENCRYPTED", plain)
        self.assertTrue(encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))


if __name__ == "__main__":
    unittest.main()

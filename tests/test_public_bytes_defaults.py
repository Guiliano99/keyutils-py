# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""`public_bytes` without arguments returns the DER-encoded SubjectPublicKeyInfo."""

import unittest

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keyutils_py import generate_key

NAMES = (
    "ml-dsa-44",
    "ml-kem-768",
    "hss",
    "xwing",
    "composite-sig",
    "composite-kem-ml-kem-768-ecdh-secp256r1",
    "composite-kem-ml-kem-768-rsa2048",
    "chempat-ml-kem-768-x25519",
)


class TestPublicBytesDefaults(unittest.TestCase):
    """The default arguments of `public_bytes` are a supported combination."""

    def test_defaults_are_der_and_spki(self):
        """
        GIVEN post-quantum and hybrid public keys, and the RSA-KEM and DHKEM keys inside three hybrid keys.
        WHEN calling it without arguments, or with the raw format only,
        THEN the DER SubjectPublicKeyInfo, or the raw key, is returned.
        """
        keys = {name: generate_key(name).public_key() for name in NAMES}
        ec_key = keys["composite-kem-ml-kem-768-ecdh-secp256r1"].trad_key
        rsa_key = keys["composite-kem-ml-kem-768-rsa2048"].trad_key
        keys["dhkem x25519"] = keys["chempat-ml-kem-768-x25519"].trad_key
        for name, key in {**keys, "dhkem ec": ec_key, "rsa-kem": rsa_key}.items():
            with self.subTest(name=name):
                self.assertEqual(key.public_bytes(), key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        for name, key in keys.items():  # EC and RSA keys have no raw format
            with self.subTest(name=name, format="raw"):
                expected = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
                self.assertEqual(key.public_bytes(format=PublicFormat.Raw), expected)


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Check algorithm-specific private values and the absence of implicit seed fallback."""

import unittest

import keyutils_py as keys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519


class TestPrivateKeyToPrivateNumbers(unittest.TestCase):
    def test_extracts_the_classical_private_values(self):
        """GIVEN EC, RSA, Ed25519 and X25519 private keys.
        WHEN their private values are exported.
        THEN the EC scalar is minimal, RSA is DER PKCS#1 and Ed/X25519 are raw bytes.
        """
        ec_key = ec.derive_private_key(42, ec.SECP384R1())
        self.assertTrue(keys.private_key_to_private_numbers(ec_key) == b"\x2a")
        rsa_key = rsa.generate_private_key(65537, 2048)
        private_value = keys.private_key_to_private_numbers(rsa_key)
        expected = rsa_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
        self.assertTrue(private_value == expected)
        for key in (ed25519.Ed25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()):
            self.assertTrue(keys.private_key_to_private_numbers(key) == key.private_bytes_raw())

    def test_retained_seeds_are_returned_without_silent_raw_fallback(self):
        """GIVEN seeded ML-DSA, ML-KEM and X-Wing keys and corresponding expanded-only copies.
        WHEN exporting the private numbers of each representation.
        THEN only the original seeds are returned; an expanded-only key cannot supply one.
        """
        for name, size in (("ml-dsa-44", 32), ("ml-kem-768", 64), ("xwing", 32), ("slh-dsa-sha2-128s", 48)):
            with self.subTest(name=name):
                key = keys.generate_key(name)
                seed = keys.private_key_to_private_numbers(key)
                self.assertEqual(len(seed), size)
                self.assertTrue(seed == key.private_numbers())
                if name.startswith("slh-"):
                    continue
                raw = keys.prepare_one_asymmetric_key(key, key_save_type="raw")
                expanded = keys.load_private_key_from_one_asym_key(raw)
                self.assertTrue(keys.check_public_key_is_not_unique(key.public_key(), expanded.public_key()))
                with self.assertRaisesRegex(ValueError, "seed"):
                    keys.private_key_to_private_numbers(expanded)

    def test_stateful_export_is_current_state_not_a_seed(self):
        """GIVEN an HSS key before and after consuming a signing leaf.
        WHEN exporting private numbers at each point.
        THEN current serialized state is exported, changes with use, and matches the RFC 5958 private value.
        """
        key = keys.generate_key("hss")
        before = keys.private_key_to_private_numbers(key)
        keys.sign_data(b"message", key)
        after = keys.private_key_to_private_numbers(key)
        self.assertTrue(after != before)
        self.assertTrue(after == keys.prepare_one_asymmetric_key(key, version=0)["privateKey"].asOctets())

    def test_composite_private_value_uses_the_package_encoding(self):
        """GIVEN a composite ML-DSA/Ed25519 private key.
        WHEN extracting the private value.
        THEN it contains both components in the canonical composite encoding, not only the ML-DSA seed.
        """
        key = keys.generate_key("composite-sig-ml-dsa-44-ed25519")
        value = keys.private_key_to_private_numbers(key)
        self.assertTrue(value == key.pq_key.private_numbers() + key.trad_key.private_bytes_raw())
        self.assertTrue(value == keys.prepare_one_asymmetric_key(key, version=0)["privateKey"].asOctets())

    def test_public_key_is_not_a_private_source(self):
        """GIVEN a public key.
        WHEN exporting the private numbers.
        THEN TypeError identifies the missing private-key input.
        """
        with self.assertRaisesRegex(TypeError, "private key"):
            keys.private_key_to_private_numbers(ed25519.Ed25519PrivateKey.generate().public_key())

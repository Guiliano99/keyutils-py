# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Verify replacement key parameters through public keyutils-py calls."""

import unittest
from unittest.mock import patch

import keyutils_py as keys
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from keyutils_py.types import DHPrivateKey, DHPublicKey


class TestGenerateDifferentPublicKey(unittest.TestCase):
    def test_ffdh_preserves_explicit_domain_with_or_without_subgroup(self):
        """GIVEN upstream DH wrappers using either X9.42 or PKCS #3 parameters.
        WHEN a replacement is generated from a public or private key.
        THEN the exact domain is preserved and the public value changes.
        """
        domain = DHPrivateKey.generate()
        for q in (domain.q, None):
            source = DHPrivateKey(domain.p, domain.g, 42, q=q)
            for original in (source, source.public_key()):
                with self.subTest(has_subgroup=q is not None, source=type(original).__name__):
                    result = keys.generate_different_public_key(original)
                    self.assertIsInstance(result, DHPublicKey)
                    self.assertEqual((result.p, result.g, result.q), (source.p, source.g, source.q))
                    self.assertNotEqual(result.y, source.y)

    def test_rsa_keeps_size_and_exponent(self):
        """GIVEN an RSA private key with a non-default modulus size and exponent.
        WHEN generating a different key from it or its public key.
        THEN both public parameters are preserved and the modulus changes.
        """
        source = rsa.generate_private_key(3, 3072)
        public_key = source.public_key()
        for original in (source, public_key):
            with self.subTest(source=type(original).__name__):
                replacement = keys.generate_different_public_key(original)
                self.assertEqual(replacement.key_size, 3072)
                self.assertEqual(replacement.public_numbers().e, 3)
                self.assertNotEqual(replacement.public_numbers().n, public_key.public_numbers().n)

    def test_ec_keeps_curve_and_supports_explicit_override(self):
        """GIVEN a P-384 key and requests with and without explicit algorithm names.
        WHEN generating different public keys.
        THEN an EC alias preserves the curve and a cross-family override uses the requested algorithm.
        """
        source = ec.generate_private_key(ec.SECP384R1()).public_key()
        for algorithm in (None, "ecdsa"):
            with self.subTest(algorithm=algorithm):
                replacement = keys.generate_different_public_key(source, algorithm=algorithm)
                self.assertEqual(replacement.curve.name, "secp384r1")
                self.assertNotEqual(replacement.public_numbers(), source.public_numbers())
        self.assertIsInstance(keys.generate_different_public_key(source, algorithm="x25519"), x25519.X25519PublicKey)

    def test_pq_hybrid_and_hss_keep_generation_parameters(self):
        """GIVEN PQ, hybrid and multi-level HSS keys.
        WHEN generating different public keys using their public parameters.
        THEN the exact algorithm and HSS hierarchy depth survive while the public material changes.
        """
        for name, params in (("ml-kem-768", {}), ("composite-sig-ml-dsa-44-ed25519", {}), ("hss", {"levels": 2})):
            with self.subTest(name=name):
                source = keys.generate_key(name, **params).public_key()
                replacement = keys.generate_different_public_key(source)
                self.assertEqual(keys.get_key_name(source), keys.get_key_name(replacement))
                self.assertNotEqual(source.public_bytes_raw(), replacement.public_bytes_raw())
                if name == "hss":
                    self.assertEqual(replacement.levels, 2)

    def test_collisions_are_retried_but_bounded(self):
        """GIVEN an EC key factory returning a duplicate then a fresh key, or always a duplicate.
        WHEN generating a different public key.
        THEN a collision is retried and an unending sequence raises ValueError after a bounded number of attempts.
        """
        source = ec.derive_private_key(42, ec.SECP256R1())
        different = ec.derive_private_key(43, ec.SECP256R1())
        factory = "keyutils_py.keyutils.TradKeyFactory.generate_trad_key"
        with patch(factory, side_effect=(source, different)) as generate:
            self.assertEqual(keys.generate_different_public_key(source), different.public_key())
            self.assertEqual(generate.call_count, 2)
        with (
            patch(factory, return_value=source) as generate,
            self.assertRaisesRegex(ValueError, "different public key"),
        ):
            keys.generate_different_public_key(source)
        self.assertEqual(generate.call_count, 100)

    def test_non_key_source_is_rejected(self):
        """GIVEN raw bytes rather than a key object.
        WHEN generating a different key even with an explicit algorithm.
        THEN the helper rejects the source with TypeError.
        """
        with self.assertRaises(TypeError):
            keys.generate_different_public_key(b"not a key", algorithm="rsa")

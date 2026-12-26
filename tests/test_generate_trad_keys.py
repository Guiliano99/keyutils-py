# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""``generate_key`` for RSA, EC, EdDSA, X25519 and X448 keys."""

import unittest

from keyutils_py import compute_ecdh, generate_key, get_key_name, prepare_spki, sign_data, verify_signature
from keyutils_py.types import (
    Ed448PrivateKey,
    Ed25519PrivateKey,
    EllipticCurvePrivateKey,
    RSAPrivateKey,
    X448PrivateKey,
    X25519PrivateKey,
)


class TestGenerateTradKeys(unittest.TestCase):
    """The names, the options and the refusals."""

    def test_every_name_gives_a_new_key_of_its_type(self):
        """GIVEN each name of an RSA, EC, EdDSA, X25519 or X448 key, also in capital letters.
        WHEN two keys are generated.
        THEN both have the type of the name, and they are different keys.
        """
        for name, key_type, key_name in (
            ("rsa", RSAPrivateKey, "rsa"),
            ("ec", EllipticCurvePrivateKey, "ecdsa"),
            ("ecc", EllipticCurvePrivateKey, "ecdsa"),
            ("ecdsa", EllipticCurvePrivateKey, "ecdsa"),
            ("ecdh", EllipticCurvePrivateKey, "ecdsa"),
            ("ed25519", Ed25519PrivateKey, "ed25519"),
            ("ed448", Ed448PrivateKey, "ed448"),
            ("x25519", X25519PrivateKey, "x25519"),
            ("x448", X448PrivateKey, "x448"),
        ):
            with self.subTest(name):
                key, other = generate_key(name), generate_key(name.upper())
                for generated in (key, other):
                    self.assertIsInstance(generated, key_type)
                    self.assertEqual(get_key_name(generated), key_name)
                self.assertNotEqual(prepare_spki(key), prepare_spki(other))

    def test_length_exponent_and_curve(self):
        """GIVEN an RSA length and exponent, and the name of a curve.
        WHEN a key is generated with them, and one without.
        THEN the key has them; the defaults are 2048 bits, 65537 and P-256.
        """
        for params, length, exponent in (
            ({}, 2048, 65537),
            ({"length": 3072}, 3072, 65537),
            ({"length": "3072"}, 3072, 65537),
            ({"public_exponent": 3}, 2048, 3),
        ):
            with self.subTest(params):
                key = generate_key("rsa", **params)
                self.assertEqual((key.key_size, key.public_key().public_numbers().e), (length, exponent))
        self.assertEqual(generate_key("ecdsa").curve.name, "secp256r1")
        for curve in ("secp384r1", "secp256k1", "brainpoolP256r1"):
            with self.subTest(curve):
                self.assertEqual(generate_key("ecdh", curve=curve).curve.name, curve)

    def test_the_keys_work(self):
        """GIVEN generated RSA, EC, EdDSA, X25519 and X448 keys.
        WHEN they sign, or derive a shared secret with a second key.
        THEN the signature verifies, and both sides have the same secret.
        """
        for name in ("rsa", "ecdsa", "ed25519", "ed448"):
            with self.subTest(name):
                key = generate_key(name)
                verify_signature(key.public_key(), sign_data(b"data", key), b"data")
        for name in ("ecdh", "x25519", "x448"):
            with self.subTest(name):
                one, two = generate_key(name), generate_key(name)
                self.assertEqual(compute_ecdh(one, two.public_key()), compute_ecdh(two, one.public_key()))

    def test_what_is_refused(self):
        """GIVEN lengths that are too small, an unknown curve, and the names of DSA, DH and no algorithm.
        WHEN a key is generated.
        THEN the first ones raise ValueError and the names NotImplementedError.
        """
        for name, params in (("rsa", {"length": 512}), ("rsa", {"length": 0}), ("ecdsa", {"curve": "secp999r1"})):
            with self.subTest(name), self.assertRaises(ValueError):
                generate_key(name, **params)
        for name in ("dsa", "dh", "rsa-2048", "unknown"):
            with self.subTest(name), self.assertRaises(NotImplementedError):
                generate_key(name)

    def test_option_of_another_algorithm(self):
        """GIVEN an option that the algorithm does not have, with a value and with None.
        WHEN a key is generated.
        THEN the value raises TypeError, so no key with the default size or curve comes back, and None is ignored.
        """
        for name, option in (("rsa", "key_size"), ("rsa", "curve"), ("ec", "length"), ("ed25519", "curve")):
            with self.subTest(name=name, option=option):
                with self.assertRaisesRegex(TypeError, option):
                    generate_key(name, **{option: 3072})
                self.assertEqual(get_key_name(generate_key(name, **{option: None})), get_key_name(generate_key(name)))


if __name__ == "__main__":
    unittest.main()

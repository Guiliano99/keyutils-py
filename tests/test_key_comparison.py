# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Exercise the public key comparison and duplicate detection helpers."""

import unittest

import keyutils_py as keys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


class TestKeyComparison(unittest.TestCase):
    def test_equal_keys_are_duplicates_regardless_of_object_identity(self):
        """GIVEN an EC public key, its reloaded copy, and a fresh key on the same curve.
        WHEN the keys are compared.
        THEN only the reloaded copy is a duplicate, in either comparison mode.
        """
        original = ec.generate_private_key(ec.SECP384R1()).public_key()
        reloaded = serialization.load_der_public_key(
            original.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        different = ec.generate_private_key(ec.SECP384R1()).public_key()
        for strict in (True, False):
            with self.subTest(strict=strict):
                self.assertTrue(keys.check_public_key_is_not_unique(original, reloaded, strict=strict))
                self.assertFalse(keys.check_public_key_is_not_unique(original, different, strict=strict))

    def test_hybrid_component_reuse_is_strict_and_symmetric(self):
        """GIVEN an X-Wing key, a reloaded copy, both component keys, and an unrelated X-Wing key.
        WHEN comparing the whole keys and the components in both argument orders.
        THEN strict mode also matches either component, and distinct keys never match.
        """
        original = keys.generate_key("xwing").public_key()
        reloaded = keys.load_public_key_from_spki(keys.prepare_spki(original))
        other = keys.generate_key("xwing").public_key()
        self.assertTrue(keys.check_public_key_is_not_unique(original, reloaded, strict=False))
        self.assertFalse(keys.check_public_key_is_not_unique(original, other))
        for part in (original.pq_key, original.trad_key):
            self.assertTrue(keys.check_public_key_is_not_unique(original, part))
            self.assertTrue(keys.check_public_key_is_not_unique(part, original))
            self.assertFalse(keys.check_public_key_is_not_unique(part, original, strict=False))

    def test_private_membership_has_the_same_polarity_as_public_matching(self):
        """GIVEN a list containing a different private key and one copy of a candidate key.
        WHEN testing membership using the candidate and an unrelated fresh key.
        THEN membership matches public-key equality and an empty collection never matches.
        """
        original = ec.derive_private_key(42, ec.SECP256R1())
        duplicate = ec.derive_private_key(42, ec.SECP256R1())
        other = ec.derive_private_key(43, ec.SECP256R1())
        self.assertTrue(keys.check_if_private_key_in_list([other, duplicate], original))
        self.assertFalse(keys.check_if_private_key_in_list([other], original))
        self.assertFalse(keys.check_if_private_key_in_list([], original))

    def test_strict_comparison_finds_partial_reuse_between_two_hybrids(self):
        """GIVEN an X-Wing key and two hybrids that each reuse just one half.
        WHEN comparing the keys and checking private-key list membership.
        THEN only strict comparison and list membership report reuse.
        """
        original = keys.generate_key("xwing")
        for component in ({"pq_key": original.pq_key}, {"trad_key": original.trad_key}):
            with self.subTest(component=next(iter(component))):
                partial = keys.generate_key("xwing", **component)
                self.assertFalse(
                    keys.check_public_key_is_not_unique(original.public_key(), partial.public_key(), strict=False)
                )
                self.assertTrue(keys.check_if_private_key_in_list([original], partial))

    def test_rsa_kem_wrapper_matches_the_underlying_rsa_key_in_strict_mode(self):
        """GIVEN an RSA-KEM public key and its bare RSA public key.
        WHEN comparing them as whole keys and as public material.
        THEN only strict comparison reports reuse, in either order.
        """
        source = rsa.generate_private_key(65537, 2048)
        wrapped = keys.generate_different_public_key(source, algorithm="rsa-kem")
        bare = serialization.load_der_public_key(wrapped.encode())
        self.assertTrue(keys.check_public_key_is_not_unique(wrapped, bare))
        self.assertTrue(keys.check_public_key_is_not_unique(bare, wrapped))
        self.assertFalse(keys.check_public_key_is_not_unique(wrapped, bare, strict=False))

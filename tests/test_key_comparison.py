# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Exercise the public key comparison and duplicate detection helpers."""

import unittest

import keyutils_py as keys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from keyutils_py.utils import OQS_AVAILABLE

from tests.test_helpers import generate_key_or_skip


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


class TestPrivateKeyEquality(unittest.TestCase):
    """`==` of private keys compares the key, not only its class."""

    ALGORITHMS = (
        "ml-dsa-44",
        "ml-kem-512",
        "ml-kem-768",
        "slh-dsa-sha2-128f",
        "hss",
        "xwing",
        "composite-sig-ml-dsa-44-ed25519",
        "composite-kem-ml-kem-768-x25519",
        "composite-kem-ml-kem-768-rsa2048",
        "chempat-ml-kem-768-x25519",
    )
    OQS_ALGORITHMS = ("falcon-512", "sntrup761", "mceliece-348864", "xmss-sha2_10_256")

    @staticmethod
    def _reload(key, **kwargs):
        """Return a copy of the key that went through a OneAsymmetricKey."""
        return keys.load_private_key_from_one_asym_key(keys.prepare_one_asymmetric_key(key, **kwargs))

    def test_only_a_copy_of_the_key_is_equal(self):
        """GIVEN two private keys of the same algorithm and a reloaded copy of the first.
        WHEN comparing them, for hybrid keys also their traditional halves.
        THEN the copy is equal, and the other key and the public key are not.
        """
        for alg in self.ALGORITHMS + (self.OQS_ALGORITHMS if OQS_AVAILABLE else ()):
            with self.subTest(alg=alg):
                key, other = generate_key_or_skip(self, alg), generate_key_or_skip(self, alg)
                copy = self._reload(key)
                self.assertEqual(key, copy)
                self.assertNotEqual(key, other)
                self.assertNotEqual(key, key.public_key())
                # The traditional half of a KEM is a key class of this package, that of a signature is not.
                if alg.startswith(("composite-kem", "chempat")):
                    self.assertEqual(key.trad_key, copy.trad_key)
                    self.assertNotEqual(key.trad_key, other.trad_key)

    def test_save_type_does_not_matter(self):
        """GIVEN ML-DSA and ML-KEM keys that were saved as seed, as expanded key and as both.
        WHEN comparing the loaded keys with the original.
        THEN they are all equal to it.
        """
        for alg in ("ml-dsa-44", "ml-kem-512", "ml-kem-768"):
            key = keys.generate_key(alg)
            for save_type in ("seed", "raw", "seed_and_raw"):
                with self.subTest(alg=alg, save_type=save_type):
                    self.assertEqual(self._reload(key, key_save_type=save_type), key)

    def test_same_public_key_is_not_enough(self):
        """GIVEN an ML-KEM key and a copy with another implicit rejection secret z, so with the same public key.
        WHEN comparing the keys, alone and as one half of a Chempat key.
        THEN they are not equal.
        """
        for alg in ("ml-kem-768", "chempat-ml-kem-768-x25519"):
            key = keys.generate_key(alg)
            raw = key.private_bytes_raw()  # ends with z
            changed = type(key).from_private_bytes(raw[:-1] + bytes([raw[-1] ^ 1]), key.name)
            with self.subTest(alg=alg):
                self.assertEqual(key.public_key(), changed.public_key())
                self.assertNotEqual(key, changed)

    @unittest.skipUnless(OQS_AVAILABLE, "FrodoKEM keys are generated with liboqs")
    def test_same_bytes_for_another_algorithm_are_not_equal(self):
        """GIVEN the same private key bytes for two FrodoKEM parameter sets of the same size.
        WHEN comparing the keys.
        THEN they are not equal.
        """
        key = keys.generate_key("frodokem-976-aes")
        self.assertNotEqual(key, type(key).from_private_bytes(key.private_bytes_raw(), "frodokem-976-shake"))

    @unittest.skipUnless(OQS_AVAILABLE, "McEliece needs liboqs")
    def test_copy_without_a_public_key_is_equal(self):
        """GIVEN a Chempat key with McEliece, whose private key bytes do not contain the public key.
        WHEN loading a copy from the private key bytes.
        THEN it is equal to the original.
        """
        key = generate_key_or_skip(self, "chempat-mceliece-348864-x25519")
        self.assertEqual(key, type(key).from_private_bytes(key.private_bytes_raw(), key.name))

    def test_used_stateful_key_differs_from_its_older_copy(self):
        """GIVEN an HSS private key and a copy of it.
        WHEN signing with only one of them.
        THEN they are no longer equal, as the copy would use the same one-time key again.
        """
        key = keys.generate_key("hss")
        copy = self._reload(key)
        self.assertEqual(key, copy)
        key.sign(b"data")
        self.assertNotEqual(key, copy)


class TestPublicKeyEquality(unittest.TestCase):
    """`==` of post-quantum public keys compares the algorithm too, not only the bytes."""

    # Two parameter sets whose public keys have the same size.
    SAME_SIZE = (("slh-dsa-sha2-128f", "slh-dsa-shake-128s"),)
    OQS_SAME_SIZE = (("frodokem-976-aes", "frodokem-976-shake"), ("falcon-512", "falcon-padded-512"))

    def test_same_bytes_for_another_algorithm_are_not_equal(self):
        """GIVEN the same public key bytes for two parameter sets of the same size.
        WHEN comparing the keys.
        THEN they are equal only for the same parameter set.
        """
        for alg, other in self.SAME_SIZE + (self.OQS_SAME_SIZE if OQS_AVAILABLE else ()):
            key = keys.generate_key(alg).public_key()
            raw = key.public_bytes_raw()
            with self.subTest(alg=alg, other=other):
                self.assertEqual(key, type(key).from_public_bytes(raw, alg))
                self.assertNotEqual(key, type(key).from_public_bytes(raw, other))

    @unittest.skipUnless(OQS_AVAILABLE, "McEliece needs liboqs")
    def test_liboqs_spelling_of_the_name_does_not_matter(self):
        """GIVEN a McEliece public key and a copy created with the liboqs name of the algorithm.
        WHEN comparing the keys.
        THEN they are equal.
        """
        key = generate_key_or_skip(self, "mceliece-348864").public_key()
        self.assertEqual(key, type(key).from_public_bytes(key.public_bytes_raw(), "Classic-McEliece-348864"))

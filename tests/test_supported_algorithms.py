# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""``supported_algorithms`` of the key classes, reached through the keys of the public API."""

import unittest

from keyutils_py import AlgorithmUnavailableError, generate_key, get_supported_pq_algorithms
from keyutils_py.keyutils import get_supported_pq_stfl_algorithms
from keyutils_py.types import (
    HybridKEMPrivateKey,
    HybridKEMPublicKey,
    HybridSigPrivateKey,
    HybridSigPublicKey,
    PQHashStatefulSigPrivateKey,
    PQHashStatefulSigPublicKey,
    PQKEMPrivateKey,
    PQKEMPublicKey,
    PQSignaturePrivateKey,
    PQSignaturePublicKey,
)

ABSTRACT_KEY_CLASSES = (
    HybridKEMPrivateKey,
    HybridKEMPublicKey,
    HybridSigPrivateKey,
    HybridSigPublicKey,
    PQHashStatefulSigPrivateKey,
    PQHashStatefulSigPublicKey,
    PQKEMPrivateKey,
    PQKEMPublicKey,
    PQSignaturePrivateKey,
    PQSignaturePublicKey,
)

# One quickly generated key per family, and the number of names the family has.
PQ_FAMILIES = {
    "ml-dsa": ("ml-dsa-44", 3),
    "slh-dsa": ("slh-dsa-sha2-128f", 12),
    "falcon": ("falcon-512", 4),
    "ml-kem": ("ml-kem-512", 3),
    "frodokem": ("frodokem-976-aes", 4),
    "mceliece": ("mceliece-348864", 5),
    "sntrup761": ("sntrup761", 1),
}
STFL_FAMILIES = {
    "hss": ("hss_lms_sha256_m24_h5_lmots_sha256_n24_w8", 80),
    "xmss": ("xmss-sha2_10_256", 21),
    "xmssmt": ("xmssmt-sha2_20/4_256", 32),
}
HYBRID_FAMILIES = {
    "composite-sig-ml-dsa-44-ed25519": 18,
    "composite-kem-ml-kem-768-x25519": 20,
    "xwing": 1,
    "chempat-ml-kem-768-x25519": 6,
    "chempat-mceliece-348864-x25519": 10,
    "chempat-sntrup761-x25519": 1,
    "chempat-frodokem-976-aes-x25519": 8,
}


class TestSupportedAlgorithms(unittest.TestCase):
    """Each key class names the algorithms of its family."""

    def _generate_key(self, name: str):
        """Generate the key ``name``, or skip the (sub)test if liboqs is needed for it and does not have it."""
        try:
            return generate_key(name)
        except (ImportError, AlgorithmUnavailableError) as err:
            self.skipTest(str(err))

    def test_private_and_public_class_list_the_family(self):
        """GIVEN one generated key of every key family.

        WHEN the private and the public key class list their algorithms.
        THEN both give the same names without duplicates, and the name of the key is one of them.
        """
        families = [*PQ_FAMILIES.values(), *STFL_FAMILIES.values(), *HYBRID_FAMILIES.items()]
        for name, count in families:
            with self.subTest(name=name):
                key = self._generate_key(name)
                names = type(key).supported_algorithms()
                self.assertEqual(len(names), count)
                self.assertEqual(len(set(names)), count)
                self.assertIn(key.name, names)
                self.assertEqual(type(key.public_key()).supported_algorithms(), names)

    def test_returned_list_is_a_copy(self):
        """GIVEN the list of a key class.

        WHEN the caller changes it.
        THEN the next call gives the full list again.
        """
        for name in ("ml-kem-512", "xwing", "chempat-ml-kem-768-x25519"):
            with self.subTest(name=name):
                key_class = type(generate_key(name))
                expected = list(key_class.supported_algorithms())
                key_class.supported_algorithms().clear()
                self.assertEqual(key_class.supported_algorithms(), expected)

    def test_family_listing_comes_from_the_key_class(self):
        """GIVEN the public listing of the post-quantum families.

        WHEN it is compared with the lists of the key classes.
        THEN every name is listed, and the listing adds only the pre-hash names of the signature families.
        """
        listing = get_supported_pq_algorithms()
        self.assertEqual(set(listing), set(PQ_FAMILIES))
        for family, (name, _) in PQ_FAMILIES.items():
            with self.subTest(family=family):
                names = type(self._generate_key(name)).supported_algorithms()
                self.assertLessEqual(set(names), set(listing[family]))
                for extra in set(listing[family]) - set(names):
                    self.assertIn(extra.rsplit("-", 1)[0], names)

    def test_stateful_listing_has_only_names_of_the_key_class(self):
        """GIVEN the public listing of the stateful families.

        WHEN it is compared with the lists of the key classes.
        THEN a family lists only names of its class: liboqs does not enable every XMSSMT parameter set.
        """
        listing = get_supported_pq_stfl_algorithms()
        self.assertEqual(set(listing), set(STFL_FAMILIES))
        for family, (name, _) in STFL_FAMILIES.items():
            with self.subTest(family=family):
                names = type(self._generate_key(name)).supported_algorithms()
                self.assertIn(name, listing[family])
                self.assertLessEqual(set(listing[family]), set(names))

    def test_every_listed_name_generates_a_key_of_the_class(self):
        """GIVEN the names listed by the ML-KEM, ML-DSA, Falcon, composite KEM and Chempat ML-KEM classes.

        WHEN a key is generated for each name.
        THEN it has that class and that name.
        """
        for start in (
            "ml-kem-512",
            "ml-dsa-44",
            "falcon-512",
            "composite-kem-ml-kem-768-x25519",
            "chempat-ml-kem-768-x25519",
        ):
            with self.subTest(family=start):
                key_class = type(self._generate_key(start))
                for name in key_class.supported_algorithms():
                    with self.subTest(name=name):
                        key = self._generate_key(name)
                        self.assertIs(type(key), key_class)
                        self.assertEqual(key.name, name)

    def test_unknown_name_of_a_family_is_refused(self):
        """GIVEN a name with the prefix of a family that is not in its list.

        WHEN a key is generated.
        THEN ValueError is raised.
        """
        for name in ("ml-kem-513", "ml-dsa-45", "slh-dsa-x", "falcon-1", "frodokem-640-aes", "mceliece-1", "xmss-x"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._generate_key(name)

    def test_new_family_must_define_the_method(self):
        """GIVEN key classes of a new family without ``supported_algorithms``.

        WHEN the abstract methods of the classes are read.
        THEN the method is still abstract, so no key of the family can be created.
        """
        for base in ABSTRACT_KEY_CLASSES:
            with self.subTest(base=base.__name__):
                new_class = type("NewFamilyKey", (base,), {})
                self.assertIn("supported_algorithms", new_class.__abstractmethods__)


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""The abstract KEM and hybrid key classes keep the contract that they state."""

import unittest

from keyutils_py import compute_decaps, compute_encaps, generate_key, load_public_key_from_spki, prepare_spki
from keyutils_py.types import HybridSigPublicKey
from pyasn1.type import univ


class _HybridSigKey(HybridSigPublicKey):
    """Smallest concrete key that inherits ``name`` from ``HybridSigPublicKey``."""

    @classmethod
    def supported_algorithms(cls):
        return ["hybrid-sig-ml-dsa-87-ed448"]

    def get_oid(self):
        return univ.ObjectIdentifier("1.2.3")

    @property
    def key_size(self):
        return 0

    def _export_public_key(self):
        return b""

    def _get_subject_public_key(self):
        return b""

    def verify(self, data, signature, ctx=b"", use_pss=False):
        raise NotImplementedError


class TestEncapsWithoutArguments(unittest.TestCase):
    def test_traditional_half_encapsulates_without_an_ephemeral_key(self):
        """GIVEN the traditional public key of a composite KEM or Chempat key.
        WHEN encaps is called without arguments, as KEMPublicKey declares it.
        THEN the private key recovers the same shared secret.
        """
        for alg in (
            "composite-kem-ml-kem-768-x25519",
            "composite-kem-ml-kem-768-ecdh-secp256r1",
            "composite-kem-ml-kem-768-rsa2048",
            "chempat-ml-kem-768-x25519",
        ):
            with self.subTest(alg=alg):
                trad_key = generate_key(alg).trad_key
                shared_secret, ct = trad_key.public_key().encaps()
                self.assertEqual(trad_key.decaps(ct), shared_secret)


class TestXWingCiphertextLength(unittest.TestCase):
    def test_ciphertext_of_the_wrong_length_is_refused(self):
        """GIVEN an X-Wing key and a valid ciphertext of 1120 octets.
        WHEN an empty, a too short or a too long ciphertext is decapsulated.
        THEN ValueError that names the length, instead of a shared secret or an error about one half.
        """
        key = generate_key("xwing")
        shared_secret, ct = compute_encaps(key.public_key())
        self.assertEqual(compute_decaps(key, ct), shared_secret)
        for changed in (b"", ct[:-1], ct + b"\x00", ct + ct):
            with self.subTest(length=len(changed)), self.assertRaisesRegex(ValueError, f"got: {len(changed)}"):
                compute_decaps(key, changed)


class TestCompositePublicKeyToSpki(unittest.TestCase):
    def test_to_spki_of_a_composite_kem_key(self):
        """GIVEN a composite KEM public key with an X25519, an EC and an RSA half.
        WHEN to_spki is called.
        THEN the result is the structure that prepare_spki returns, and it loads to the same key.
        """
        for alg in (
            "composite-kem-ml-kem-768-x25519",
            "composite-kem-ml-kem-768-ecdh-secp256r1",
            "composite-kem-ml-kem-768-rsa2048",
        ):
            with self.subTest(alg=alg):
                public_key = generate_key(alg).public_key()
                spki = public_key.to_spki()
                self.assertEqual(spki, prepare_spki(public_key))
                self.assertEqual(load_public_key_from_spki(spki), public_key)


class TestHybridSigPublicKeyName(unittest.TestCase):
    def test_name_with_an_ed448_public_key(self):
        """GIVEN a hybrid signature public key with an Ed448 public key.
        WHEN its name is read.
        THEN the name ends with ed448.
        """
        key = generate_key("composite-sig-ml-dsa-87-ed448").public_key()
        self.assertEqual(_HybridSigKey(key.pq_key, key.trad_key).name, "hybrid-sig-ml-dsa-87-ed448")

    def test_different_hybrid_kinds_are_not_equal(self):
        """
        GIVEN a composite signature key with an X25519 half, for which no name exists, and an X-Wing key.
        WHEN comparing them in both directions,
        THEN should the result be False instead of a ValueError from the name.
        """
        xwing = generate_key("xwing").public_key()
        sig = generate_key("composite-sig-ml-dsa-87-ed448").public_key()
        unnamed = type(sig)(sig.pq_key, xwing.trad_key)
        self.assertFalse(unnamed == xwing)
        self.assertFalse(xwing == unnamed)


if __name__ == "__main__":
    unittest.main()

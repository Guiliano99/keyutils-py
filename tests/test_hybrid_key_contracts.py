# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""The abstract KEM and hybrid key classes keep the contract that they state."""

import unittest

from cryptography.hazmat.primitives.asymmetric import ed448
from keyutils_py import generate_key
from keyutils_py.types import HybridSigPublicKey
from pyasn1.type import univ


class _HybridSigKey(HybridSigPublicKey):
    """Smallest concrete key that inherits ``name`` from ``HybridSigPublicKey``."""

    def get_oid(self):
        return univ.ObjectIdentifier("1.2.3")

    @property
    def key_size(self):
        return 0

    def _export_public_key(self):
        return b""

    def _get_subject_public_key(self):
        return b""

    def verify(self, data, signature, hash_alg=None):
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


class TestHybridSigPublicKeyName(unittest.TestCase):
    def test_name_with_an_ed448_public_key(self):
        """GIVEN a hybrid signature public key with an Ed448 public key.
        WHEN its name is read.
        THEN the name ends with ed448.
        """
        pq_key = generate_key("ml-dsa-87").public_key()
        trad_key = ed448.Ed448PrivateKey.generate().public_key()
        self.assertEqual(_HybridSigKey(pq_key, trad_key).name, "hybrid-sig-ml-dsa-87-ed448")


if __name__ == "__main__":
    unittest.main()

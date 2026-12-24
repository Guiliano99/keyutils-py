# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keyutils_py.keyutils import generate_key


class TestChempatRoundTrip(unittest.TestCase):
    def test_decaps_recovers_shared_secret(self):
        """
        GIVEN Chempat keys with a P-256, a P-384 and an X25519 part.
        WHEN encapsulating to the public key and decapsulating the ciphertext,
        THEN should both sides get the same shared secret, and the ciphertext should have
        the ct_length of the private and of the public key.
        """
        for name in (
            "chempat-ml-kem-768-ecdh-secp256r1",
            "chempat-ml-kem-1024-ecdh-secp384r1",
            "chempat-ml-kem-768-x25519",
        ):
            with self.subTest(name):
                key = generate_key(name)
                shared_secret, ct = key.public_key().encaps()
                self.assertEqual(len(ct), key.ct_length)
                self.assertEqual(len(ct), key.public_key().ct_length)
                self.assertEqual(key.decaps(ct), shared_secret)


class TestChempatEcCiphertext(unittest.TestCase):
    """Chempat-P256-ML-KEM-768: DHKEM(P-256) Nenc 65 + ML-KEM-768 Nenc 1088.

    draft-josefsson-chempat-05, Section 10, Decapsulate: "ct_T = ct[0:DHKEM.Nenc]";
    Section 16: "For P256 DHKEM.Nsecret is 32, DHKEM.Nenc is 65".
    """

    @classmethod
    def setUpClass(cls):
        cls.key = generate_key("chempat-ml-kem-768-ecdh-secp256r1")
        cls.ss, cls.ct = cls.key.public_key().encaps()

    def test_private_ct_length_matches_ciphertext(self):
        """
        GIVEN a Chempat key with a P-256 part and a ciphertext made for it.
        WHEN reading ct_length of the private key,
        THEN should it equal the ciphertext length, 65 + 1088 octets.
        """
        self.assertEqual(len(self.ct), 65 + 1088)
        self.assertEqual(self.key.ct_length, len(self.ct))

    def test_private_key_size_matches_raw_private_key(self):
        """
        GIVEN a Chempat key with a P-256 part.
        WHEN reading key_size of the private key,
        THEN should it equal the length of its raw private key, ML-KEM-768 2400 + P-256 32 octets.
        """
        self.assertEqual(len(self.key.private_bytes_raw()), 2400 + 32)
        self.assertEqual(self.key.key_size, len(self.key.private_bytes_raw()))

    def test_decaps_rejects_compressed_ec_point(self):
        """
        GIVEN a valid Chempat ciphertext whose P-256 part is re-encoded as a 33-octet compressed point.
        WHEN decapsulating it,
        THEN should a ValueError be raised instead of a different shared secret.
        """
        point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), self.ct[:65])
        compressed_ct = point.public_bytes(Encoding.X962, PublicFormat.CompressedPoint) + self.ct[65:]
        with self.assertRaises(ValueError):
            self.key.decaps(compressed_ct)


if __name__ == "__main__":
    unittest.main()

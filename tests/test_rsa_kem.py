# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""RSA-KEM draws its secret integer from a cryptographically secure source."""

import random
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
from keyutils_py import compute_decaps, compute_encaps


class TestRsaKemRandomness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_encaps_does_not_depend_on_the_random_module(self):
        """
        GIVEN an RSA public key and the `random` module reset to the same state before each call,
        WHEN a shared secret is encapsulated twice,
        THEN the shared secrets and the ciphertexts differ.
        """
        state = random.getstate()
        self.addCleanup(random.setstate, state)
        first_secret, first_ct = compute_encaps(self.key.public_key())
        random.setstate(state)
        second_secret, second_ct = compute_encaps(self.key.public_key())
        self.assertNotEqual(first_ct, second_ct)
        self.assertNotEqual(first_secret, second_secret)

    def test_round_trip(self):
        """
        GIVEN an RSA key pair,
        WHEN a shared secret is encapsulated and decapsulated,
        THEN both sides hold the same shared secret.
        """
        shared_secret, ct = compute_encaps(self.key.public_key())
        self.assertEqual(compute_decaps(self.key, ct), shared_secret)


if __name__ == "__main__":
    unittest.main()

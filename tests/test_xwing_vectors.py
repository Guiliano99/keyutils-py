# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""X-Wing keys, ciphertexts and shared secrets are those of draft-connolly-cfrg-xwing-kem-11."""

import json
import os
import unittest

from keyutils_py import (
    compute_decaps,
    compute_encaps,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_spki,
)
from keyutils_py.keys.xwing import XWingPrivateKey
from keyutils_py.types import X25519PrivateKey
from keyutils_py.utils import encode_to_der

_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "xwing_vectors.json")


class TestXWingVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(_VECTORS, encoding="ascii") as file:
            data = json.load(file)
        cls.x509 = {name: bytes.fromhex(value) for name, value in data["x509"].items()}
        cls.vectors = [{name: bytes.fromhex(value) for name, value in test.items()} for test in data["tests"]]

    def _load_private_key(self, seed):
        # The vectors are raw keys: the DER header before them is that of the PKCS #8 example.
        return load_private_key_from_one_asym_key(self.x509["pkcs8"][:-32] + seed)

    def _load_public_key(self, raw_key):
        return load_public_key_from_spki(self.x509["spki"][:-1216] + raw_key)

    def test_private_key_gives_the_public_key(self):
        """GIVEN the 32-octet private key of each vector.
        WHEN its public key is computed.
        THEN it is the public key of the vector.
        """
        self.assertEqual(3, len(self.vectors))
        for number, vector in enumerate(self.vectors):
            with self.subTest(vector=number):
                key = self._load_private_key(vector["sk"])
                self.assertEqual(vector["pk"], key.public_key().public_bytes_raw())

    def test_decaps(self):
        """GIVEN the ciphertext of each vector, also with a changed octet in each half.
        WHEN it is decapsulated.
        THEN the shared secret is that of the vector for the unchanged ciphertext only.
        """
        for number, vector in enumerate(self.vectors):
            with self.subTest(vector=number):
                key, ciphertext = self._load_private_key(vector["sk"]), vector["ct"]
                self.assertEqual(vector["ss"], compute_decaps(key, ciphertext))
                for index in (0, 1088):
                    changed = bytearray(ciphertext)
                    changed[index] ^= 1
                    self.assertNotEqual(vector["ss"], compute_decaps(key, bytes(changed)))

    def test_encaps_with_the_ephemeral_key(self):
        """GIVEN the public key and the X25519 half of the encapsulation seed of each vector.
        WHEN a shared secret is encapsulated with them; the ML-KEM half stays random.
        THEN the X25519 half of the ciphertext is that of the vector, and the private key finds the shared secret.
        """
        for number, vector in enumerate(self.vectors):
            with self.subTest(vector=number):
                ephemeral = X25519PrivateKey.from_private_bytes(vector["eseed"][32:])
                shared_secret, ciphertext = compute_encaps(self._load_public_key(vector["pk"]), other_key=ephemeral)
                self.assertEqual(vector["ct"][1088:], ciphertext[1088:])
                self.assertEqual(shared_secret, compute_decaps(self._load_private_key(vector["sk"]), ciphertext))

    def test_x509_encoding(self):
        """GIVEN the PKCS #8 and the SubjectPublicKeyInfo example of the draft.
        WHEN both are loaded and the public key is encoded again.
        THEN they are one key pair, and the encoding is that of the draft.
        """
        private_key = load_private_key_from_one_asym_key(self.x509["pkcs8"])
        self.assertIsInstance(private_key, XWingPrivateKey)
        self.assertEqual(bytes(range(32)), private_key.private_numbers())
        self.assertEqual(private_key.public_key(), load_public_key_from_spki(self.x509["spki"]))
        self.assertEqual(self.x509["spki"], encode_to_der(prepare_spki(private_key.public_key())))


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""The public functions work with FrodoKEM keys without liboqs, through the bundled Python implementation."""

import os
import tempfile
import unittest
from contextlib import ExitStack
from unittest import mock

from keyutils_py import (
    compute_decaps,
    compute_encaps,
    generate_key,
    load_private_key_from_file,
    load_public_key_from_spki,
    prepare_spki,
    save_key,
)
from keyutils_py.keyutils import get_supported_pq_algorithms
from keyutils_py.utils import OQS_AVAILABLE


def _without_liboqs() -> ExitStack:
    """Return a context in which the package behaves as if liboqs was not installed."""
    with ExitStack() as stack:
        stack.enter_context(mock.patch("keyutils_py.utils.OQS_AVAILABLE", False))
        stack.enter_context(mock.patch("keyutils_py.keyutils.OQS_AVAILABLE", False))
        stack.enter_context(mock.patch("keyutils_py.keys.kem_keys.oqs", None))
        return stack.pop_all()


class TestFrodoKEMWithoutLiboqs(unittest.TestCase):
    """FrodoKEM keys without liboqs."""

    def test_public_functions(self):
        """GIVEN no liboqs.
        WHEN a FrodoKEM key is generated, used, saved in both private key forms and loaded.
        THEN the loaded keys equal the generated one, and decapsulation returns the encapsulated secret.
        """
        with _without_liboqs(), tempfile.TemporaryDirectory() as tmp:
            key = generate_key("frodokem-976-shake")
            public_key = load_public_key_from_spki(prepare_spki(key))
            self.assertEqual(public_key, key.public_key())
            shared_secret, ciphertext = compute_encaps(public_key)
            for save_type in ("seed", "raw"):
                with self.subTest(save_type=save_type):
                    path = os.path.join(tmp, f"{save_type}.pem")
                    save_key(key, path, save_type=save_type)
                    loaded = load_private_key_from_file(path)
                    self.assertEqual(loaded, key)
                    self.assertEqual(compute_decaps(loaded, ciphertext), shared_secret)

    @unittest.skipUnless(OQS_AVAILABLE, "compares with liboqs")
    def test_both_backends_agree(self):
        """GIVEN a key that is generated without liboqs.
        WHEN one side encapsulates with liboqs and the other decapsulates without it, and the other way round.
        THEN both sides have the same shared secret.
        """
        with _without_liboqs():
            python_key = generate_key("frodokem-976-aes")
            python_secret, python_ciphertext = compute_encaps(python_key.public_key())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            save_key(python_key, path, save_type="raw")
            liboqs_key = load_private_key_from_file(path)
        self.assertEqual(compute_decaps(liboqs_key, python_ciphertext), python_secret)
        liboqs_secret, liboqs_ciphertext = compute_encaps(liboqs_key.public_key())
        with _without_liboqs():
            self.assertEqual(compute_decaps(python_key, liboqs_ciphertext), liboqs_secret)

    def test_ciphertext_of_the_wrong_length_is_refused(self):
        """GIVEN no liboqs, a FrodoKEM key, and a ciphertext that is empty, too short or too long.
        WHEN it is decapsulated.
        THEN ValueError.
        """
        with _without_liboqs():
            key = generate_key("frodokem-976-shake")
            _, ciphertext = compute_encaps(key.public_key())
            for changed in (b"", ciphertext[:-1], ciphertext + b"\x00"):
                with self.subTest(length=len(changed)), self.assertRaises(ValueError):
                    compute_decaps(key, changed)

    def test_listed_as_supported(self):
        """GIVEN no liboqs.
        WHEN the supported post-quantum algorithms are listed.
        THEN the four FrodoKEM names are among them, and those that need liboqs are not.
        """
        with _without_liboqs():
            supported = get_supported_pq_algorithms()
        self.assertEqual(
            supported["frodokem"],
            ["frodokem-1344-aes", "frodokem-1344-shake", "frodokem-976-aes", "frodokem-976-shake"],
        )
        for family in ("falcon", "mceliece", "sntrup761"):
            self.assertEqual(supported.get(family, []), [])


if __name__ == "__main__":
    unittest.main()

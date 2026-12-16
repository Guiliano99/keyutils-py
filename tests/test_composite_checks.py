# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Composite keys keep to the combinations and identifiers that are registered for them."""

import unittest

from keyutils_py import generate_key
from keyutils_py.exceptions import InvalidKeyCombination


class TestGenerateCompositeKey(unittest.TestCase):
    def test_unregistered_combination_raises_invalid_key_combination(self):
        """GIVEN names of composite combinations that have no registered OID.
        WHEN a key is generated.
        THEN InvalidKeyCombination.
        """
        for alg in (
            "composite-sig-ml-dsa-87-ed25519",
            "composite-sig-ml-dsa-44-ed448",
            "composite-sig-ml-dsa-87-rsa2048",
            "composite-kem-ml-kem-1024-x25519",
            "composite-kem-ml-kem-1024-rsa2048",
        ):
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyCombination):
                generate_key(alg)


if __name__ == "__main__":
    unittest.main()

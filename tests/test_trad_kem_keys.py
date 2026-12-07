# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

import unittest

from cryptography.hazmat.primitives.asymmetric import ec

from keyutils_py.keys.trad_kem_keys import DHKEMPrivateKey


class TestDHKEMPrivateKeyEncode(unittest.TestCase):
    def test_ec_private_key_encodes_to_curve_order_length(self):
        """
        GIVEN EC DHKEM private keys on P-256, P-384 and P-521.
        WHEN encoding them,
        THEN should the scalar have the length of the curve order and load back to the same key.

        RFC 5915, Section 3: "privateKey is the private key.  It is an octet string of length
        ceiling (log2(n)/8) (where n is the order of the curve)".
        """
        for curve, length in ((ec.SECP256R1(), 32), (ec.SECP384R1(), 48), (ec.SECP521R1(), 66)):
            with self.subTest(curve.name):
                encoded = DHKEMPrivateKey(ec.generate_private_key(curve)).encode()
                self.assertEqual(len(encoded), length)
                loaded = DHKEMPrivateKey.from_private_bytes("ecdh-" + curve.name, encoded)
                self.assertEqual(loaded.encode(), encoded)


if __name__ == "__main__":
    unittest.main()

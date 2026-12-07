# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

import unittest

from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keyutils_py.keys.trad_kem_keys import DHKEMPrivateKey


class TestDHKEMDecapsPointFormat(unittest.TestCase):
    def test_decaps_rejects_compressed_point(self):
        """
        GIVEN P-256 DHKEM keys in RFC 9180 mode and in ECDH-KEM mode and a ciphertext for each.
        WHEN decapsulating the ciphertext with its point re-encoded as a 33-octet compressed point,
        THEN should a ValueError be raised.

        RFC 9180, Section 7.1.1: DeserializePublicKey() "performs the uncompressed
        Octet-String-to-Elliptic-Curve-Point conversion". ECDH-KEM mode serves Composite KEM;
        draft-ietf-lamps-pq-composite-kem-14, Section 4: "The ciphertext MUST be encoded in the
        same manner as the public key", an uncompressed elliptic curve point.
        """
        for use_rfc9180 in (True, False):
            with self.subTest(use_rfc9180=use_rfc9180):
                key = DHKEMPrivateKey(ec.generate_private_key(ec.SECP256R1()), use_rfc9180)
                _, ct = key.public_key().encaps(None)
                point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ct)
                with self.assertRaises(ValueError):
                    key.decaps(point.public_bytes(Encoding.X962, PublicFormat.CompressedPoint))


class TestDHKEMPublicKeyLengths(unittest.TestCase):
    def test_key_size_and_ct_length_match_rfc9180(self):
        """
        GIVEN DHKEM public keys on P-256, P-384, P-521, X25519 and X448.
        WHEN reading key_size and ct_length and encapsulating,
        THEN should both lengths equal Npk and Nenc of RFC 9180 and the real ciphertext length.

        RFC 9180, Section 7.1, Table 2: Nenc = Npk = 65 (P-256), 97 (P-384), 133 (P-521),
        32 (X25519) and 56 (X448); Section 7.1.1: SerializePublicKey() "performs the uncompressed
        Elliptic-Curve-Point-to-Octet-String conversion".
        """
        cases = (
            (ec.generate_private_key(ec.SECP256R1()), 65),
            (ec.generate_private_key(ec.SECP384R1()), 97),
            (ec.generate_private_key(ec.SECP521R1()), 133),
            (x25519.X25519PrivateKey.generate(), 32),
            (x448.X448PrivateKey.generate(), 56),
        )
        for private_key, length in cases:
            public_key = DHKEMPrivateKey(private_key).public_key()
            with self.subTest(public_key.get_trad_name):
                _, ct = public_key.encaps(None)
                self.assertEqual(len(ct), length)
                self.assertEqual(public_key.key_size, length)
                self.assertEqual(public_key.ct_length, length)


class TestDHKEMPublicKeyName(unittest.TestCase):
    def test_name_has_mode_prefix_and_curve(self):
        """
        GIVEN DHKEM public keys in RFC 9180 mode and in ECDH-KEM mode.
        WHEN reading their name,
        THEN should it be the mode prefix followed by the traditional key name.
        """
        cases = (
            (ec.generate_private_key(ec.SECP256R1()), True, "dhkem-ecdh-secp256r1"),
            (ec.generate_private_key(ec.SECP256R1()), False, "ecdh-kem-ecdh-secp256r1"),
            (x25519.X25519PrivateKey.generate(), True, "dhkem-x25519"),
        )
        for private_key, use_rfc9180, name in cases:
            with self.subTest(name):
                self.assertEqual(DHKEMPrivateKey(private_key, use_rfc9180).public_key().name, name)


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

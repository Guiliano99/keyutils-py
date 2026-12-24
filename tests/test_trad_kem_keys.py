# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

import unittest

from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keyutils_py.keys.trad_kem_keys import DHKEMPrivateKey, DHKEMPublicKey

# RFC 9180, Appendix A.1.1 (DHKEM(X25519, HKDF-SHA256)) and A.3.1 (DHKEM(P-256, HKDF-SHA256)), Base Setup.
RFC9180_VECTORS = {
    "x25519": {
        "skEm": "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        "pkRm": "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        "skRm": "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        "enc": "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        "shared_secret": "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    },
    "ecdh-secp256r1": {
        "skEm": "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
        "pkRm": "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a"
        "826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        "skRm": "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        "enc": "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a"
        "c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        "shared_secret": "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
    },
}


class TestDHKEMRfc9180Vectors(unittest.TestCase):
    def test_encaps_and_decaps_match_rfc9180_vectors(self):
        """
        GIVEN the X25519 and P-256 DHKEM test vectors of RFC 9180, Appendix A.1.1 and A.3.1.
        WHEN encapsulating to pkRm with the ephemeral key skEm and decapsulating enc with skRm,
        THEN should enc and both shared secrets equal the vector values.
        """
        for name, vector in RFC9180_VECTORS.items():
            with self.subTest(name):
                v = {field: bytes.fromhex(value) for field, value in vector.items()}
                ephemeral = DHKEMPrivateKey.from_private_bytes(name, v["skEm"])
                recipient = DHKEMPrivateKey.from_private_bytes(name, v["skRm"])
                public_key = DHKEMPublicKey.from_public_bytes(name, v["pkRm"])
                shared_secret, enc = public_key.encaps(ephemeral)
                self.assertEqual(enc, v["enc"])
                self.assertEqual(shared_secret, v["shared_secret"])
                self.assertEqual(recipient.decaps(enc), v["shared_secret"])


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

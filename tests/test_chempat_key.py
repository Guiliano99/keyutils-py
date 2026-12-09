# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.keys.chempat_key import ChempatPublicKey
from keyutils_py.keyutils import generate_key


class TestChempatWireOrder(unittest.TestCase):
    """draft-josefsson-chempat-05 puts the traditional part first.

    Section 8: "hybrid_pk = concat(receiver_pk_TKEM, receiver_pk_PQKEM)", "hybrid_ct = concat(sender_ct_TKEM,
    sender_ct_PQKEM)", "hybrid_ss = H(concat(ss_TKEM, ss_PQKEM, H(hybrid_ct), H(hybrid_pk), context))" with
    H = SHA3-256; Section 10: GenerateKeyPair returns "concat(pk_T, pk_PQ)" as the public key, and
    "Context ... corresponds to the name of the Chempat instance".
    """

    NAMES = ("chempat-ml-kem-768-ecdh-secp256r1", "chempat-ml-kem-768-x25519")

    def test_public_key_is_trad_then_pq(self):
        """
        GIVEN Chempat keys with a P-256 and an X25519 part.
        WHEN encoding the public key and loading it back,
        THEN should the encoding be pk_T || pk_PQ and load to the same bytes.
        """
        for name in self.NAMES:
            with self.subTest(name):
                public_key = generate_key(name).public_key()
                raw = public_key.public_bytes_raw()
                self.assertEqual(raw, public_key.trad_key.encode() + public_key.pq_key.public_bytes_raw())
                self.assertEqual(ChempatPublicKey.from_public_bytes(raw, name).public_bytes_raw(), raw)

    def test_malformed_public_key_is_invalid_key_data(self):
        """
        GIVEN the encoded public key of a Chempat key with a P-256 part.
        WHEN loading it empty, shorter than the traditional half, as the traditional half only or with an extra octet,
        THEN should InvalidKeyData be raised.
        """
        name = self.NAMES[0]
        raw = generate_key(name).public_key().public_bytes_raw()
        for label, data in (("empty", b""), ("20 octets", raw[:20]), ("pk_T only", raw[:65]), ("extra octet", raw + b"\x00")):
            with self.subTest(label), self.assertRaises(InvalidKeyData):
                ChempatPublicKey.from_public_bytes(data, name)

    def test_shared_secret_follows_the_draft_combiner(self):
        """
        GIVEN a Chempat-P256-ML-KEM-768 key and a ciphertext made for its public key.
        WHEN computing hybrid_ss of Section 8 from the decapsulated halves,
        THEN should it equal the shared secret of encaps and decaps.
        """
        key = generate_key(self.NAMES[0])
        public_key = key.public_key()
        shared_secret, ct = public_key.encaps()
        ct_t, ct_pq = ct[: public_key.trad_key.ct_length], ct[public_key.trad_key.ct_length :]
        pk_t, pk_pq = public_key.trad_key.encode(), public_key.pq_key.public_bytes_raw()

        def h(data: bytes) -> bytes:
            return hashlib.sha3_256(data).digest()

        ss_t, ss_pq = key.trad_key.decaps(ct_t), key.pq_key.decaps(ct_pq)
        expected = h(ss_t + ss_pq + h(ct_t + ct_pq) + h(pk_t + pk_pq) + b"Chempat-P256-ML-KEM-768")
        self.assertEqual(shared_secret, expected)
        self.assertEqual(key.decaps(ct), expected)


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

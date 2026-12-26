# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

import hashlib
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5958

from keyutils_py.enums import KeySaveType
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.factories.hybrid_factory import HybridKeyFactory
from keyutils_py.factories.pq_factory import PQKeyFactory
from keyutils_py.keys.chempat_key import ChempatPrivateKey, ChempatPublicKey
from keyutils_py.keys.xwing import XWingPrivateKey
from keyutils_py.keyutils import generate_key, load_public_key_from_spki, prepare_spki
from keyutils_py.oids import CHEMPAT_NAME_2_OID
from keyutils_py.utils import OQS_AVAILABLE
from tests.test_helpers import generate_key_or_skip

# Nsk = DHKEM.Nsk + PQKEM.Nsk (draft-josefsson-chempat-05, Sections 11-19 and Tables 3 and 6). The draft's
# ML-KEM-1024 values use 2400 for its private key; FIPS 203 gives 3168, which is used here.
CHEMPAT_NSK = {
    "chempat-sntrup761-x25519": 32 + 1763,
    "chempat-ml-kem-768-x25519": 32 + 2400,
    "chempat-ml-kem-768-ecdh-secp256r1": 32 + 2400,
    "chempat-ml-kem-768-ecdh-brainpoolP256r1": 32 + 2400,
    "chempat-ml-kem-1024-x448": 56 + 3168,
    "chempat-ml-kem-1024-ecdh-secp384r1": 48 + 3168,
    "chempat-ml-kem-1024-ecdh-brainpoolP384r1": 48 + 3168,
    "chempat-mceliece-348864-x25519": 32 + 6492,
    "chempat-mceliece-348864-x448": 56 + 6492,
    "chempat-mceliece-460896-x25519": 32 + 13608,
    "chempat-mceliece-460896-x448": 56 + 13608,
    "chempat-mceliece-6688128-x25519": 32 + 13932,
    "chempat-mceliece-6688128-x448": 56 + 13932,
    "chempat-mceliece-6960119-x25519": 32 + 13948,
    "chempat-mceliece-6960119-x448": 56 + 13948,
    "chempat-mceliece-8192128-x25519": 32 + 14120,
    "chempat-mceliece-8192128-x448": 56 + 14120,
    "chempat-frodokem-976-aes-x25519": 32 + 31296,
    "chempat-frodokem-976-shake-x25519": 32 + 31296,
    "chempat-frodokem-976-aes-ecdh-brainpoolP384r1": 48 + 31296,
    "chempat-frodokem-976-shake-ecdh-brainpoolP384r1": 48 + 31296,
    "chempat-frodokem-1344-aes-x448": 56 + 43088,
    "chempat-frodokem-1344-shake-x448": 56 + 43088,
    "chempat-frodokem-1344-aes-ecdh-brainpoolP512r1": 64 + 43088,
    "chempat-frodokem-1344-shake-ecdh-brainpoolP512r1": 64 + 43088,
}


def _private_key_octets(der: bytes) -> bytes:
    """Return the privateKey field of a DER-encoded OneAsymmetricKey."""
    one_asym_key, _ = der_decode(der, asn1Spec=rfc5958.OneAsymmetricKey())
    return one_asym_key["privateKey"].asOctets()


def _one_asym_key(name: str, private_key: bytes) -> bytes:
    """Return a version 0 OneAsymmetricKey for a Chempat algorithm with the given privateKey octets."""
    one_asym_key = rfc5958.OneAsymmetricKey()
    one_asym_key["version"] = 0
    one_asym_key["privateKeyAlgorithm"]["algorithm"] = CHEMPAT_NAME_2_OID[name]
    one_asym_key["privateKey"] = private_key
    return der_encode(one_asym_key)


class TestChempatPrivateKeyEncoding(unittest.TestCase):
    """The Chempat private key is sk_T || sk_PQ with Nsk = DHKEM.Nsk + PQKEM.Nsk octets.

    draft-josefsson-chempat-05, Section 10: "The SerializePublicKey, DeserializePublicKey,
    SerializePrivateKey and DeserializePrivateKey are concatenation and splitting of the known-length
    component strings."; Section 16: "Nsk is 2432 for Chempat-P256-ML-KEM-768". (The GenerateKeyPair
    pseudocode of Section 10 also appends pk_T and pk_PQ, which contradicts every Nsk value.)
    """

    def test_private_key_is_trad_then_pq(self):
        """
        GIVEN a Chempat-P256-ML-KEM-768 key.
        WHEN encoding the private key raw, as PKCS#8 and with every save type of the factory,
        THEN should every encoding be sk_T || sk_PQ with 2432 octets.
        """
        key = generate_key("chempat-ml-kem-768-ecdh-secp256r1")
        expected = key.trad_key.encode() + key.pq_key.private_bytes_raw()
        self.assertEqual(len(expected), 2432)
        self.assertEqual(key.private_bytes_raw(), expected)
        der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8)
        self.assertEqual(_private_key_octets(der), expected)
        for save_type in KeySaveType:
            with self.subTest(save_type=save_type):
                der = HybridKeyFactory.save_private_key_one_asym_key(key, save_type=save_type)
                self.assertEqual(_private_key_octets(der), expected)

    @unittest.skipUnless(OQS_AVAILABLE, "sntrup761, McEliece and FrodoKEM need liboqs")
    def test_round_trip_every_registered_name(self):
        """
        GIVEN a key of every registered Chempat algorithm.
        WHEN encoding the private key raw and loading it back,
        THEN should the encoding have Nsk octets and load to the same key class and the same bytes.
        """
        self.assertEqual(set(CHEMPAT_NSK), set(CHEMPAT_NAME_2_OID))
        for name, nsk in CHEMPAT_NSK.items():
            with self.subTest(name):
                key = generate_key_or_skip(self, name)
                raw = key.private_bytes_raw()
                self.assertEqual(len(raw), nsk)
                loaded = ChempatPrivateKey.from_private_bytes(raw, name)
                self.assertIs(type(loaded), type(key))
                self.assertEqual(loaded.private_bytes_raw(), raw)

    def test_loaded_key_saves_the_same_bytes(self):
        """
        GIVEN a Chempat ML-KEM key loaded from its raw private key, so without the ML-KEM seed.
        WHEN saving it with the default save type and loading the file,
        THEN should the file hold the same sk_T || sk_PQ and load to the same bytes.
        """
        name = "chempat-ml-kem-768-x25519"
        raw = generate_key(name).private_bytes_raw()
        loaded = ChempatPrivateKey.from_private_bytes(raw, name)
        der = HybridKeyFactory.save_private_key_one_asym_key(loaded)
        self.assertEqual(_private_key_octets(der), raw)
        self.assertEqual(HybridKeyFactory.from_one_asym_key(der).private_bytes_raw(), raw)

    def test_loading_generates_no_key(self):
        """
        GIVEN the raw private keys of a Chempat key with ML-KEM and, with liboqs, with FrodoKEM and McEliece.
        WHEN loading them,
        THEN should no post-quantum key be generated, because that takes most of a second for FrodoKEM.
        """
        names = ["chempat-ml-kem-768-x25519"]
        if OQS_AVAILABLE:
            names += ["chempat-frodokem-976-aes-x25519", "chempat-mceliece-348864-x25519"]
        for name in names:
            with self.subTest(name):
                raw = generate_key_or_skip(self, name).private_bytes_raw()
                with mock.patch.object(PQKeyFactory, "generate_pq_key", side_effect=AssertionError("key generated")):
                    loaded = ChempatPrivateKey.from_private_bytes(raw, name)
                self.assertEqual(loaded.private_bytes_raw(), raw)

    def test_pq_factory_loads_seed_and_key(self):
        """
        GIVEN the 64-octet seed of an ML-KEM-768 key followed by its expanded private key.
        WHEN loading both with PQKeyFactory.from_private_bytes, and once more with an extra octet,
        THEN should the same key be returned, and InvalidKeyData be raised for the extra octet.
        """
        key = generate_key("ml-kem-768")
        raw = key.private_bytes_raw()
        loaded = PQKeyFactory.from_private_bytes("ml-kem-768", key.private_numbers() + raw)
        self.assertEqual(loaded.private_bytes_raw(), raw)
        with self.assertRaises(InvalidKeyData):
            PQKeyFactory.from_private_bytes("ml-kem-768", raw + b"\x00")

    def test_wrong_length_is_invalid_key_data(self):
        """
        GIVEN the raw private key of a Chempat-X25519-ML-KEM-768 key.
        WHEN loading it truncated, with an extra octet, as sk_T only, empty, in the old layout
        len32LE(sk_PQ) || sk_PQ || sk_T, or as sk_T with the 64-octet ML-KEM seed,
        THEN should InvalidKeyData be raised by from_private_bytes and by the OneAsymmetricKey loader.
        """
        name = "chempat-ml-kem-768-x25519"
        key = generate_key(name)
        raw = key.private_bytes_raw()
        sk_t, sk_pq = key.trad_key.encode(), key.pq_key.private_bytes_raw()
        cases = {
            "truncated": raw[:-1],
            "extra octet": raw + b"\x00",
            "sk_T only": sk_t,
            "empty": b"",
            "old layout": len(sk_pq).to_bytes(4, "little") + sk_pq + sk_t,
            "seed": sk_t + key.pq_key.private_numbers(),
        }
        for label, data in cases.items():
            with self.subTest(label):
                with self.assertRaises(InvalidKeyData):
                    ChempatPrivateKey.from_private_bytes(data, name)
                with self.assertRaises(InvalidKeyData):
                    HybridKeyFactory.from_one_asym_key(_one_asym_key(name, data))


class TestChempatPublicKeyLoading(unittest.TestCase):
    @unittest.skipUnless(OQS_AVAILABLE, "McEliece needs liboqs")
    def test_mceliece_public_key_loads_without_generating_a_key(self):
        """GIVEN the public key of a Chempat key with McEliece.
        WHEN it is loaded while no McEliece key can be generated.
        THEN it loads.
        """
        public_key = generate_key_or_skip(self, "chempat-mceliece-348864-x25519").public_key()
        spki = prepare_spki(public_key)
        with mock.patch("keyutils_py.factories.pq_factory.McEliecePrivateKey", side_effect=AssertionError):
            self.assertEqual(load_public_key_from_spki(spki), public_key)


class TestXWingPrivateKeyUnchanged(unittest.TestCase):
    def test_xwing_private_key_bytes(self):
        """
        GIVEN the X-Wing key expanded from the seed 00 01 .. 1f.
        WHEN encoding the private key raw and with every save type of the factory,
        THEN should the bytes be those of keyutils-py before the Chempat change (X-Wing shares the
        raw-hybrid base class with Chempat and must not change).
        """
        seed = bytes(range(32))
        key = XWingPrivateKey.expand(seed)
        raw = key.private_bytes_raw()
        self.assertEqual(raw, key.pq_key.private_bytes_raw() + key.trad_key.private_bytes_raw())
        self.assertEqual(hashlib.sha256(raw).hexdigest(), "e2a737e328422ade72942180ab7fef8375f442557cbcb80a042e58a5b2f21aff")
        expected = {KeySaveType.SEED: seed, KeySaveType.RAW: raw, KeySaveType.SEED_AND_RAW: seed + raw}
        for save_type, octets in expected.items():
            with self.subTest(save_type=save_type):
                der = HybridKeyFactory.save_private_key_one_asym_key(key, save_type=save_type)
                self.assertEqual(_private_key_octets(der), octets)
        self.assertEqual(XWingPrivateKey.from_private_bytes(raw).private_bytes_raw(), raw)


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

    def test_short_frodokem_public_key_is_refused_without_liboqs(self):
        """GIVEN the SPKI of a Chempat key with FrodoKEM, cut by one octet, and no liboqs.
        WHEN it is loaded.
        THEN InvalidKeyData.
        """
        with mock.patch("keyutils_py.keys.kem_keys.oqs", None):
            spki = prepare_spki(generate_key("chempat-frodokem-976-shake-x25519"))
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(spki["subjectPublicKey"].asOctets()[:-1])
            with self.assertRaises(InvalidKeyData):
                load_public_key_from_spki(spki)

    def test_loaded_public_key_is_equal_for_every_kem_family(self):
        """
        GIVEN a Chempat public key of each PQ KEM family.
        WHEN loading it from its SubjectPublicKeyInfo,
        THEN should it have the class of the original and be equal to it.
        """
        oqs_names = ("chempat-mceliece-348864-x25519", "chempat-sntrup761-x25519", "chempat-frodokem-976-aes-x25519")
        for name in self.NAMES[1:] + (oqs_names if OQS_AVAILABLE else ()):
            with self.subTest(name):
                public_key = generate_key_or_skip(self, name).public_key()
                self.assertIsNot(type(public_key), ChempatPublicKey)
                self.assertEqual(load_public_key_from_spki(prepare_spki(public_key)), public_key)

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

# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Composite keys keep to the combinations and identifiers that are registered for them."""

import os
import tempfile
import unittest

import keyutils_py as keys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from keyutils_py import (
    generate_different_public_key,
    generate_key,
    generate_key_based_on_alg_id,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
    prepare_spki,
    save_key,
    sign_data,
    sign_with_alg_id,
    try_decode_pyasn1,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.exceptions import BadSigAlgID, BadSigAlgIDParams, InvalidKeyCombination, InvalidKeyData
from keyutils_py.keys.composite_sig import CompositeSigPrivateKey
from keyutils_py.oids import COMPOSITE_KEM_NAME_2_OID, COMPOSITE_SIG_NAME_TO_OID, PQ_NAME_2_OID
from keyutils_py.utils import encode_to_der
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280, rfc5915, rfc5958


# A test key made with: openssl ec -param_enc explicit -outform DER
_P256_EXPLICIT_PARAMETERS = bytes.fromhex(
    "3082016802010104200a3b60dfe80202cf3ff480e30cd27cad6b450ef2f51eb1febf27908463a00721a081fa3081f7020101"
    "302c06072a8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff305b0420"
    "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc"
    "651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247"
    "f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6"
    "406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101a14403420004"
    "85d8352fc72ebf7726c9286e6bdd43ad8f304d559f50b51b664806edd70d9df10ca96536dbd2f419473d2cd369cc28b80d8a"
    "47ea053a9731e8e7e5312fd58a6f"
)


def _curve_oid(key) -> str:
    """Return the OID of the curve as it stands in the SubjectPublicKeyInfo of the key."""
    parameters = prepare_spki(key.public_key())["algorithm"]["parameters"]
    return str(try_decode_pyasn1(parameters, univ.ObjectIdentifier())[0])


def _alg_id(oid) -> rfc5280.AlgorithmIdentifier:
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    return alg_id


class TestGenerateCompositeKey(unittest.TestCase):
    def test_curve_alone_selects_the_first_combination_with_it(self):
        """GIVEN only the name of a curve.
        WHEN a composite signature key is generated.
        THEN it is the first combination with that curve, and a curve without one raises ValueError.
        """
        for curve, name in (
            ("secp256r1", "composite-sig-ml-dsa-44-ecdsa-secp256r1"),
            ("secp384r1", "composite-sig-ml-dsa-65-ecdsa-secp384r1"),
            ("brainpoolP256r1", "composite-sig-ml-dsa-65-ecdsa-brainpoolP256r1"),
            ("brainpoolP384r1", "composite-sig-ml-dsa-87-ecdsa-brainpoolP384r1"),
        ):
            with self.subTest(curve=curve):
                self.assertEqual(generate_key("composite-sig", curve=curve).name, name)
        with self.assertRaises(ValueError):
            generate_key("composite-sig", curve="brainpoolP512r1")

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
            "composite-kem-frodokem-976-shake-x448",
            "composite-kem-frodokem-1344-aes-rsa3072",
        ):
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyCombination):
                generate_key(alg)

    def test_every_ecdsa_combination_is_generated_from_its_parts(self):
        """GIVEN the ML-DSA name and the curve of every composite signature algorithm with ECDSA.
        WHEN a key is generated from these parts.
        THEN it has the name of that algorithm.
        """
        ecdsa_names = [name for name in COMPOSITE_SIG_NAME_TO_OID if "-ecdsa-" in name]
        self.assertIn("composite-sig-ml-dsa-87-ecdsa-secp521r1", ecdsa_names)
        for name in ecdsa_names:
            with self.subTest(name=name):
                pq_name, curve = name.removeprefix("composite-sig-").split("-ecdsa-")
                key = generate_key("composite-sig", pq_name=pq_name, trad_name="ecdsa", curve=curve)
                self.assertEqual(key.name, name)

    def test_p521_key_gets_an_ml_dsa_87_key(self):
        """GIVEN an existing ECDSA key on secp521r1.
        WHEN a composite signature key is generated for it.
        THEN it is combined with ML-DSA-87, and its signature verifies.
        """
        trad_key = ec.generate_private_key(ec.SECP521R1())
        key = generate_key("composite-sig", trad_key=trad_key)
        self.assertEqual(key.name, "composite-sig-ml-dsa-87-ecdsa-secp521r1")
        self.assertIs(key.trad_key, trad_key)
        key.public_key().verify(data=b"message", signature=key.sign(b"message"))


class TestCompositeKeyWithUnregisteredRsaSize(unittest.TestCase):
    """The cmp-test-suite sends such keys to a CA, which has to reject them."""

    @classmethod
    def setUpClass(cls):
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        cls.key = generate_key("composite-sig", trad_key=cls.rsa_key, pq_key=generate_key("ml-dsa-44"))

    def test_private_key_can_be_built_and_used_for_a_request(self):
        """GIVEN an RSA key of 1024 bits, which no composite combination has.
        WHEN a composite signature key is generated with it, with and without an ML-DSA key.
        THEN the key keeps the RSA key, signs, and gives an SPKI with the OID of the nearest size.
        """
        for key in (self.key, generate_key("composite-sig", trad_key=self.rsa_key)):
            self.assertIs(key.trad_key, self.rsa_key)
            self.assertEqual(key.pq_key.name, "ml-dsa-44")
            self.assertTrue(sign_data(b"data", key))
            oid = prepare_spki(key)["algorithm"]["algorithm"]
            self.assertEqual(oid, COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-rsa2048"])

    def test_every_other_use_raises_invalid_key_combination(self):
        """GIVEN a composite signature key with an RSA half of 1024 bits.
        WHEN its signature is verified, its SPKI is loaded, or the key is encoded for saving.
        THEN InvalidKeyCombination.
        """
        signature = sign_data(b"data", self.key)
        for name, call in (
            ("verify", lambda: verify_signature(self.key.public_key(), signature, b"data")),
            ("load", lambda: load_public_key_from_spki(prepare_spki(self.key))),
            ("save", lambda: prepare_one_asymmetric_key(self.key)),
        ):
            with self.subTest(name=name), self.assertRaises(InvalidKeyCombination):
                call()


class TestEncodingOfTheTraditionalKey(unittest.TestCase):
    """RFC 10073 Section 4 and draft-ietf-lamps-pq-composite-kem-24 Section 4 allow one encoding for each key."""

    RSA_ALGS = ("composite-sig-ml-dsa-44-rsa2048", "composite-kem-ml-kem-768-rsa2048")
    EC_ALGS = ("composite-sig-ml-dsa-44-ecdsa-secp256r1", "composite-kem-ml-kem-768-ecdh-secp256r1")

    @staticmethod
    def _crypto_key(key):
        """Return the ``cryptography`` key of the traditional half; a composite KEM key wraps it."""
        return getattr(key.trad_key, "_private_key", key.trad_key)

    @staticmethod
    def _seed_size(alg):
        """Return the size of the ML-DSA or ML-KEM seed in front of the traditional half."""
        return 32 if alg.startswith("composite-sig-") else 64

    def test_exported_ec_private_key_has_the_curve_and_no_public_key(self):
        """GIVEN a composite private key of every algorithm with an EC half.
        WHEN it is exported.
        THEN the EC half is an ECPrivateKey with the OID of the curve and without publicKey, and the key loads again.
        """
        algs = [alg for alg in (*COMPOSITE_SIG_NAME_TO_OID, *COMPOSITE_KEM_NAME_2_OID) if "-ecd" in alg]
        self.assertEqual(len(algs), 13)
        for alg in algs:
            with self.subTest(alg=alg):
                key = generate_key(alg)
                structure = prepare_one_asymmetric_key(key, version="v1")
                ec_der = structure["privateKey"].asOctets()[self._seed_size(alg) :]
                ec_key, rest = try_decode_pyasn1(ec_der, rfc5915.ECPrivateKey())
                self.assertEqual(rest, b"")
                self.assertFalse(ec_key["publicKey"].isValue)
                private_key = self._crypto_key(key)
                self.assertEqual(str(ec_key["parameters"]["namedCurve"]), _curve_oid(private_key))
                size = (private_key.curve.key_size + 7) // 8
                scalar = private_key.private_numbers().private_value
                self.assertEqual(ec_key["privateKey"].asOctets(), scalar.to_bytes(size, "big"))
                self.assertEqual(load_private_key_from_one_asym_key(structure), key)

    def test_ec_private_key_with_leading_zeros_keeps_its_length(self):
        """GIVEN composite keys whose P-256 scalar is 1.
        WHEN they are exported.
        THEN the privateKey field has 32 octets (RFC 5915 Section 3).
        """
        for alg in self.EC_ALGS:
            with self.subTest(alg=alg):
                key = generate_key(alg)
                key = type(key)(key.pq_key, ec.derive_private_key(1, ec.SECP256R1()))
                data = prepare_one_asymmetric_key(key, version="v1")["privateKey"].asOctets()
                ec_key, _ = try_decode_pyasn1(data[self._seed_size(alg) :], rfc5915.ECPrivateKey())
                self.assertEqual(ec_key["privateKey"].asOctets(), (1).to_bytes(32, "big"))

    def test_public_key_with_an_spki_as_rsa_key_raises_invalid_key_data(self):
        """GIVEN composite public keys whose RSA half is an SPKI, cut off, followed by one more octet, or empty.
        WHEN they are loaded.
        THEN InvalidKeyData: the RSA key MUST be an RSAPublicKey, which loads.
        """
        for alg in self.RSA_ALGS:
            key = generate_key(alg)
            rsa_key = self._crypto_key(key).public_key()
            rsa_der = rsa_key.public_bytes(Encoding.DER, PublicFormat.PKCS1)
            pq_bytes = prepare_spki(key.public_key())["subjectPublicKey"].asOctets()[: -len(rsa_der)]

            def load(data, key=key, pq_bytes=pq_bytes):
                spki = prepare_spki(key.public_key())
                spki["subjectPublicKey"] = univ.BitString.fromOctetString(pq_bytes + data)
                return load_public_key_from_spki(spki)

            self.assertEqual(load(rsa_der), key.public_key())
            for name, data in (
                ("spki", rsa_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)),
                ("short", rsa_der[:-1]),
                ("trailing", rsa_der + b"\x00"),
                ("empty", b""),
            ):
                with self.subTest(alg=alg, name=name), self.assertRaises(InvalidKeyData):
                    load(data)

    def test_private_key_with_a_pkcs8_traditional_key_raises_invalid_key_data(self):
        """GIVEN composite private keys whose RSA or EC half is a PKCS #8 structure.
        WHEN they are loaded.
        THEN InvalidKeyData: the half MUST be an RSAPrivateKey or an ECPrivateKey, which loads.
        """
        for alg in self.RSA_ALGS + self.EC_ALGS:
            key = generate_key(alg)
            trad_key = self._crypto_key(key)
            der = trad_key.private_bytes(Encoding.DER, PrivateFormat.TraditionalOpenSSL, NoEncryption())
            structure = prepare_one_asymmetric_key(key, version="v1")
            pq_bytes = structure["privateKey"].asOctets()[: self._seed_size(alg)]
            structure["privateKey"] = univ.OctetString(pq_bytes + der)
            self.assertEqual(load_private_key_from_one_asym_key(structure), key)
            pkcs8 = trad_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
            structure["privateKey"] = univ.OctetString(pq_bytes + pkcs8)
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(structure)

    def test_private_key_with_explicit_curve_parameters_raises_invalid_key_data(self):
        """GIVEN composite private keys whose EC half has explicit P-256 parameters (openssl ec -param_enc explicit).
        WHEN they are loaded.
        THEN InvalidKeyData: the parameters MUST be the OID of the curve.
        """
        for alg in self.EC_ALGS:
            key = generate_key(alg)
            structure = prepare_one_asymmetric_key(key, version="v1")
            pq_bytes = structure["privateKey"].asOctets()[: self._seed_size(alg)]
            structure["privateKey"] = univ.OctetString(pq_bytes + _P256_EXPLICIT_PARAMETERS)
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(structure)


class TestOidOfACompositeKeyWithRsa(unittest.TestCase):
    """The key data is the same for RSASSA-PSS and PKCS #1 v1.5: only the OID tells them apart (RFC 10073 Section 6)."""

    @classmethod
    def setUpClass(cls):
        cls.oids = {name: oid for name, oid in COMPOSITE_SIG_NAME_TO_OID.items() if "-rsa" in name}
        cls.keys = {name: generate_key(name) for name in cls.oids}

    def _assert_oid(self, key, oid):
        """Assert that every encoding of the private key and of its public key has the OID."""
        for version in ("v1", "v2"):
            exported = prepare_one_asymmetric_key(key, version=version)
            self.assertEqual(exported["privateKeyAlgorithm"]["algorithm"], oid)
        der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        self.assertEqual(try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())[0]["privateKeyAlgorithm"]["algorithm"], oid)
        self.assertEqual(key.public_key().to_spki()["algorithm"]["algorithm"], oid)
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(try_decode_pyasn1(der, rfc5280.SubjectPublicKeyInfo())[0]["algorithm"]["algorithm"], oid)

    def test_generated_key_has_the_oid_of_its_name(self):
        """GIVEN the names of the 8 algorithms with RSA.
        WHEN a key is generated for each of them, by its name and by its OID.
        THEN the key is encoded with the OID of the name.
        """
        self.assertEqual(len(self.keys), 8)
        for name, key in self.keys.items():
            with self.subTest(alg=name):
                self._assert_oid(key, self.oids[name])
        name = "composite-sig-ml-dsa-44-rsa2048"
        self._assert_oid(generate_key_based_on_alg_id(_alg_id(self.oids[name])), self.oids[name])

    def test_loaded_key_keeps_its_oid(self):
        """GIVEN an encoded private and public key of each of the 8 algorithms.
        WHEN they are loaded and encoded again.
        THEN they have the same OID, also after they were saved to a file.
        """
        for name, key in self.keys.items():
            with self.subTest(alg=name), tempfile.TemporaryDirectory() as tmp:
                structure = prepare_one_asymmetric_key(key)
                structure["privateKeyAlgorithm"]["algorithm"] = self.oids[name]
                loaded = load_private_key_from_one_asym_key(structure)
                self._assert_oid(loaded, self.oids[name])
                path = os.path.join(tmp, "key.pem")
                save_key(loaded, path)
                self._assert_oid(load_private_key_from_file(path), self.oids[name])
                spki = prepare_spki(key.public_key(), use_rsa_pss=name.endswith("-pss"))
                self.assertEqual(encode_to_der(load_public_key_from_spki(spki).to_spki()), encode_to_der(spki))

    def test_key_from_two_halves_is_for_rsassa_pss_unless_told_otherwise(self):
        """GIVEN an ML-DSA and an RSA key.
        WHEN a composite key is built from them, without and with use_pss=False.
        THEN it is encoded with the OID for RSASSA-PSS, and for PKCS #1 v1.5.
        """
        name = "composite-sig-ml-dsa-44-rsa2048"
        halves = self.keys[name].pq_key, self.keys[name].trad_key
        self._assert_oid(CompositeSigPrivateKey(*halves), self.oids[name + "-pss"])
        self._assert_oid(CompositeSigPrivateKey(*halves, use_pss=False), self.oids[name])

    def test_name_without_pss_generates_ml_dsa_87_with_rsa(self):
        """GIVEN ML-DSA-87 with RSA, which is registered for RSASSA-PSS only.
        WHEN a key is generated by its key.name, which has no "-pss".
        THEN it is encoded with the OID for RSASSA-PSS.
        """
        key = self.keys["composite-sig-ml-dsa-87-rsa3072-pss"]
        self.assertEqual(key.name, "composite-sig-ml-dsa-87-rsa3072")
        self._assert_oid(generate_key(key.name), self.oids["composite-sig-ml-dsa-87-rsa3072-pss"])

    def test_other_spellings_of_a_name_have_its_oid(self):
        """GIVEN names of ML-DSA-44 with RSA-2048 that generate_key accepts, but that are not the registered name.
        WHEN a key is generated by them.
        THEN "-pss" in the name decides the OID.
        """
        name = "composite-sig-ml-dsa-44-rsa2048"
        for spelling, expected in (
            ("composite-sig-ml-dsa-44-rsa-2048", name),
            ("composite-sig-ml-dsa-44-rsa", name),
            ("Composite-Sig-ML-DSA-44-RSA2048", name),
            ("composite-sig-ml-dsa-44-rsa-2048-pss", name + "-pss"),
        ):
            with self.subTest(name=spelling):
                self._assert_oid(generate_key(spelling), self.oids[expected])

    def test_public_key_with_the_other_oid_matches_the_private_key(self):
        """GIVEN a private key and its public key, loaded from an SPKI with the OID for the other padding.
        WHEN the private key is encoded together with the public key.
        THEN the public key is accepted, as its data is the same, and the OID is that of the private key.
        """
        for name in ("composite-sig-ml-dsa-44-rsa2048", "composite-sig-ml-dsa-44-rsa2048-pss"):
            with self.subTest(alg=name):
                key = self.keys[name]
                other = load_public_key_from_spki(prepare_spki(key, use_rsa_pss=not name.endswith("-pss")))
                exported = prepare_one_asymmetric_key(key, public_key=other)
                self.assertEqual(exported["privateKeyAlgorithm"]["algorithm"], self.oids[name])
        with self.assertRaises(InvalidKeyData):
            prepare_one_asymmetric_key(key, public_key=self.keys["composite-sig-ml-dsa-44-rsa2048"].public_key())

    def test_padding_of_a_signature_does_not_follow_the_key(self):
        """GIVEN a key for RSASSA-PSS.
        WHEN it signs without use_pss.
        THEN the signature is PKCS #1 v1.5, the documented default, and verifies with it only.
        """
        key = self.keys["composite-sig-ml-dsa-44-rsa2048-pss"]
        signature = sign_data(b"data", key)
        verify_signature(key.public_key(), signature, b"data")
        verify_signature(key.public_key(), signature, b"data", use_pss=False)
        with self.assertRaises(InvalidSignature):
            verify_signature(key.public_key(), signature, b"data", use_pss=True)

    def test_different_public_key_has_the_same_oid(self):
        """GIVEN a key for RSASSA-PSS and one for PKCS #1 v1.5.
        WHEN a different public key is generated for them.
        THEN it has the OID of the given key.
        """
        for name in ("composite-sig-ml-dsa-44-rsa2048", "composite-sig-ml-dsa-44-rsa2048-pss"):
            with self.subTest(alg=name):
                other = generate_different_public_key(self.keys[name])
                self.assertEqual(other.to_spki()["algorithm"]["algorithm"], self.oids[name])


class TestCompositeSignatureAlgorithmIdentifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ecdsa_key = generate_key("composite-sig-ml-dsa-44-ecdsa-secp256r1")
        cls.rsa_key = generate_key("composite-sig-ml-dsa-44-rsa2048")
        cls.other_oids = (
            COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-ed25519"],
            PQ_NAME_2_OID["ml-dsa-44"],
        )

    def test_rsa_oid_selects_the_padding(self):
        """GIVEN a composite key with an RSA half and its two OIDs, for PKCS#1 v1.5 and for RSASSA-PSS.
        WHEN data is signed under each OID.
        THEN the signature uses the padding of that OID and verifies under it.
        """
        for name, use_pss in (
            ("composite-sig-ml-dsa-44-rsa2048", False),
            ("composite-sig-ml-dsa-44-rsa2048-pss", True),
        ):
            with self.subTest(name=name):
                alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[name])
                signature = sign_with_alg_id(self.rsa_key, alg_id, b"data")
                verify_signature_with_alg_id(self.rsa_key.public_key(), alg_id, b"data", signature)
                self.rsa_key.public_key().verify(b"data", signature, use_pss=use_pss)

    def test_signing_under_another_oid_raises_bad_sig_alg_id(self):
        """GIVEN a composite key and the OIDs of another composite combination and of ML-DSA.
        WHEN data is signed under one of them.
        THEN BadSigAlgID.
        """
        for oid in self.other_oids:
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                sign_with_alg_id(self.ecdsa_key, _alg_id(oid), b"data")

    def test_verifying_under_another_oid_raises_bad_sig_alg_id(self):
        """GIVEN a valid composite signature and the OIDs of another composite combination and of ML-DSA.
        WHEN it is verified under one of them.
        THEN BadSigAlgID.
        """
        signature = self.ecdsa_key.sign(b"data")
        for oid in self.other_oids:
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                verify_signature_with_alg_id(self.ecdsa_key.public_key(), _alg_id(oid), b"data", signature)


class TestVerifyCompositeSignatureWithKeys(unittest.TestCase):
    def test_verifies_registered_component_keys_in_either_order(self):
        """GIVEN separate public components from EdDSA and RSA composites.
        WHEN signatures are verified under their exact composite OIDs in either key order.
        THEN both orders work and each RSA OID uses its own padding.
        """
        for name, signature_names in (
            ("composite-sig-ml-dsa-44-ed25519", ("composite-sig-ml-dsa-44-ed25519",)),
            (
                "composite-sig-ml-dsa-44-rsa2048",
                ("composite-sig-ml-dsa-44-rsa2048", "composite-sig-ml-dsa-44-rsa2048-pss"),
            ),
        ):
            key = generate_key(name)
            public = key.public_key()
            for signature_name in signature_names:
                alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[signature_name])
                signature = sign_with_alg_id(key, alg_id, b"message")
                for first, second in ((public.pq_key, public.trad_key), (public.trad_key, public.pq_key)):
                    with self.subTest(signature_name=signature_name, first=type(first).__name__):
                        self.assertIsNone(
                            keys.verify_composite_signature_with_keys(b"message", signature, alg_id, first, second)
                        )

    def test_requires_both_component_signatures_to_verify(self):
        """GIVEN a valid signature and a replacement public key for either half.
        WHEN verifying with one correct key and one wrong key of the correct type.
        THEN neither half can make verification succeed on its own.
        """
        name = "composite-sig-ml-dsa-44-ed25519"
        key = generate_key(name)
        alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[name])
        public = key.public_key()
        signature = sign_with_alg_id(key, alg_id, b"message")
        for first, second in (
            (generate_key("ml-dsa-44").public_key(), public.trad_key),
            (public.pq_key, ed25519.Ed25519PrivateKey.generate().public_key()),
        ):
            with self.subTest(first=type(first).__name__), self.assertRaises(InvalidSignature):
                keys.verify_composite_signature_with_keys(b"message", signature, alg_id, first, second)

    def test_rejects_mismatched_oid_parameters_and_component_types(self):
        """GIVEN a valid signature, wrong algorithm identifiers, and two PQ keys.
        WHEN verifying with invalid algorithm or key inputs.
        THEN the exact validation stage supplies the expected error.
        """
        name = "composite-sig-ml-dsa-44-ed25519"
        key = generate_key(name)
        alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[name])
        public = key.public_key()
        signature = sign_with_alg_id(key, alg_id, b"message")
        with self.assertRaises(InvalidKeyCombination):
            keys.verify_composite_signature_with_keys(b"message", signature, alg_id, public.pq_key, public.pq_key)
        for oid in (PQ_NAME_2_OID["ml-dsa-44"], COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-rsa2048"]):
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                keys.verify_composite_signature_with_keys(
                    b"message", signature, _alg_id(oid), public.pq_key, public.trad_key
                )
        alg_id["parameters"] = univ.Null("")
        with self.assertRaises(BadSigAlgIDParams):
            keys.verify_composite_signature_with_keys(b"message", signature, alg_id, public.pq_key, public.trad_key)


class TestSaveCompositeKey(unittest.TestCase):
    def test_only_the_seed_form_is_saved(self):
        """GIVEN a composite ML-DSA key and a composite ML-KEM key.
        WHEN each is saved with every save_type.
        THEN the seed form loads again, and the other two raise ValueError and write no file.
        """
        with tempfile.TemporaryDirectory() as tmp:
            for alg in ("composite-sig-ml-dsa-44-ed25519", "composite-kem-ml-kem-768-x25519"):
                key = generate_key(alg)
                path = os.path.join(tmp, f"{alg}.pem")
                for save_type in ("raw", "seed_and_raw"):
                    with self.subTest(alg=alg, save_type=save_type), self.assertRaisesRegex(ValueError, save_type):
                        keys.save_key(key, path, save_type=save_type)
                    self.assertFalse(os.path.exists(path))
                keys.save_key(key, path, save_type="seed")
                self.assertEqual(keys.load_private_key_from_file(path), key)


if __name__ == "__main__":
    unittest.main()

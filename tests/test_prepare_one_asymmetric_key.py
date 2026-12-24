# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Check RFC 5958 framing and the per-algorithm private-key representation."""

import unittest

import keyutils_py as keys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from keyutils_py.asn1utils import try_decode_pyasn1
from keyutils_py.exceptions import InvalidKeyData, MissingOQSDependencyError
from keyutils_py.types import DHPrivateKey
from pyasn1.codec.der.encoder import encode
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280, rfc5958


class TestPrepareOneAsymmetricKey(unittest.TestCase):
    def test_finite_field_dh_builder_and_private_value(self):
        """GIVEN an upstream finite-field DH private key with subgroup parameters.
        WHEN extracting its scalar and round-tripping both versions of OneAsymmetricKey.
        THEN the original key, domain and outer public-key policy are preserved.
        """
        domain = DHPrivateKey.generate()
        key = DHPrivateKey(domain.p, domain.g, 42, q=domain.q)
        self.assertTrue(keys.private_key_to_private_numbers(key) == b"\x2a")
        for version in (0, 1):
            with self.subTest(version=version):
                value = keys.prepare_one_asymmetric_key(key, version=version)
                self.assertEqual(value["publicKey"].isValue, bool(version))
                restored = keys.load_private_key_from_one_asym_key(encode(value))
                self.assertTrue(keys.check_public_key_is_not_unique(key.public_key(), restored.public_key()))

    def test_traditional_keys_keep_pkcs8_fields_and_outer_public_bits(self):
        """GIVEN RSA, named-curve EC, EdDSA and XDH keys and the backend's PKCS#8 and SPKI.
        WHEN each key is prepared as v1 and v2 and decoded from DER.
        THEN the private value and algorithm are unchanged and only v2 contains the outer public key.
        """
        for private_key in (
            rsa.generate_private_key(65537, 2048),
            ec.generate_private_key(ec.SECP384R1()),
            ed25519.Ed25519PrivateKey.generate(),
            x25519.X25519PrivateKey.generate(),
        ):
            der = private_key.private_bytes(
                serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            expected, rest = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
            self.assertEqual(rest, b"")
            der_public = private_key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            expected_spki, rest = try_decode_pyasn1(der_public, rfc5280.SubjectPublicKeyInfo())
            self.assertEqual(rest, b"")
            for version, number in (("v1", 0), (1, 1)):
                with self.subTest(key=type(private_key).__name__, version=version):
                    value = keys.prepare_one_asymmetric_key(private_key, version=version)
                    parsed, rest = try_decode_pyasn1(encode(value), rfc5958.OneAsymmetricKey())
                    self.assertEqual(rest, b"")
                    self.assertEqual(parsed["version"], number)
                    self.assertTrue(parsed["privateKeyAlgorithm"] == expected["privateKeyAlgorithm"])
                    self.assertTrue(parsed["privateKey"] == expected["privateKey"])
                    self.assertEqual(parsed["publicKey"].isValue, bool(number))
                    if number:
                        self.assertEqual(
                            parsed["publicKey"].asOctets(),
                            expected_spki["subjectPublicKey"].asOctets(),
                        )
                    else:
                        public = serialization.load_der_private_key(encode(parsed), None).public_key()
                        self.assertTrue(keys.check_public_key_is_not_unique(private_key.public_key(), public))

    def test_rejects_invalid_version_inclusion_and_public_key(self):
        """GIVEN a private key, another public key, and contradictory version/inclusion choices.
        WHEN preparing a valid key package with each invalid input.
        THEN the builder refuses the input before returning an ASN.1 object.
        """
        key = ed25519.Ed25519PrivateKey.generate()
        for kwargs in (
            {"version": 2},
            {"version": False},
            {"version": "v1", "include_public_key": True},
            {"include_public_key": False},
            {"public_key": key.public_key(), "version": 0},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                keys.prepare_one_asymmetric_key(key, **kwargs)
        with self.assertRaises(InvalidKeyData):
            keys.prepare_one_asymmetric_key(key, ed25519.Ed25519PrivateKey.generate().public_key())
        self.assertTrue(keys.prepare_one_asymmetric_key(key, key.public_key())["publicKey"].isValue)

    def test_ml_key_formats_round_trip(self):
        """GIVEN an ML-DSA and an ML-KEM key with retained seeds.
        WHEN exporting each as seed, raw and seed-and-raw and loading from DER.
        THEN each export has the requested encoding and recovers the original public key.
        """
        for name, oid in (("ml-dsa-44", "2.16.840.1.101.3.4.3.17"), ("ml-kem-768", "2.16.840.1.101.3.4.4.2")):
            key = keys.generate_key(name)
            seen = set()
            for form in ("seed", "raw", "seed_and_raw"):
                with self.subTest(name=name, form=form):
                    value = keys.prepare_one_asymmetric_key(key, key_save_type=form)
                    self.assertEqual(value["privateKeyAlgorithm"]["algorithm"], univ.ObjectIdentifier(oid))
                    self.assertFalse(value["privateKeyAlgorithm"]["parameters"].isValue)
                    seen.add(value["privateKey"].asOctets())
                    recovered = keys.load_private_key_from_one_asym_key(encode(value))
                    self.assertTrue(keys.check_public_key_is_not_unique(key.public_key(), recovered.public_key()))
            self.assertEqual(len(seen), 3)

    def test_hybrid_and_stateful_exports_round_trip(self):
        """GIVEN an X-Wing key, a composite signing key and an HSS key used once.
        WHEN exporting and loading the keys without signing again with the loaded HSS key.
        THEN each public key matches and the HSS usage state is preserved.
        """
        for name, form in (("xwing", "seed"), ("composite-sig-ml-dsa-44-ed25519", "seed"), ("hss", "raw")):
            with self.subTest(name=name):
                private_key = keys.generate_key(name)
                if name == "hss":
                    keys.sign_data(b"one message", private_key)
                value = keys.prepare_one_asymmetric_key(private_key, key_save_type=form)
                recovered = keys.load_private_key_from_one_asym_key(encode(value))
                self.assertTrue(
                    keys.check_public_key_is_not_unique(private_key.public_key(), recovered.public_key(), strict=False)
                )
                if name == "hss":
                    self.assertTrue(
                        value["privateKey"]
                        == keys.prepare_one_asymmetric_key(recovered, key_save_type="raw")["privateKey"]
                    )

    def test_composite_private_format_requires_the_component_seed(self):
        """GIVEN an RFC 10073 composite private key and a request for expanded key material.
        WHEN preparing a OneAsymmetricKey.
        THEN only the standardized seed-based composite encoding is accepted.
        """
        key = keys.generate_key("composite-sig-ml-dsa-44-ed25519")
        for form in ("raw", "seed_and_raw"):
            with self.subTest(form=form), self.assertRaises(ValueError):
                keys.prepare_one_asymmetric_key(key, key_save_type=form)

    def test_frodokem_accepts_only_formats_the_loader_understands(self):
        """GIVEN a FrodoKEM key with a retained seed and expanded value.
        WHEN preparing each representation on its own or requesting a combined representation.
        THEN each supported format reloads and the combined request is refused before encoding.
        """
        try:
            key = keys.generate_key("frodokem-976-aes")
        except MissingOQSDependencyError:
            self.skipTest("FrodoKEM generation requires the optional liboqs backend")
        with self.assertRaisesRegex(ValueError, "seed_and_raw"):
            keys.prepare_one_asymmetric_key(key, key_save_type="seed_and_raw")
        for form in ("seed", "raw"):
            with self.subTest(form=form):
                value = keys.prepare_one_asymmetric_key(key, key_save_type=form)
                recovered = keys.load_private_key_from_one_asym_key(encode(value))
                self.assertTrue(keys.check_public_key_is_not_unique(key.public_key(), recovered.public_key()))

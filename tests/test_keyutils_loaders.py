# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Tests for the public key loaders exported by ``keyutils_py``."""

import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from keyutils_py import (
    generate_key,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_spki,
    save_key,
)
from keyutils_py.asn1utils import encode_to_der, prepare_bit_string
from keyutils_py.exceptions import BadAsn1Data, InvalidKeyData
from keyutils_py.utils import load_and_decode_pem_file, try_decode_pyasn1
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5958

ALGORITHMS = (
    "ml-kem-768",
    "ml-dsa-65",
    "hss_lms_sha256_m32_h5_lmots_sha256_n32_w8",
    "composite-sig-ml-dsa-44-ed25519",
    "xwing",
)


def _spki_der(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _saved_der(key) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "key.pem")
        save_key(key, path, password=None)
        return load_and_decode_pem_file(path)


class TestLoadPrivateKeyFromOneAsymKey(unittest.TestCase):
    def test_bytes_and_structure_round_trip(self):
        """GIVEN post-quantum, stateful-hash and hybrid private keys.
        WHEN each is loaded from DER bytes and from a decoded OneAsymmetricKey.
        THEN both loads give a key of the same type with the same public key.
        """
        for alg in ALGORITHMS:
            with self.subTest(alg=alg):
                key = generate_key(alg)
                der = _saved_der(key)
                structure, _ = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
                for data in (der, structure):
                    loaded = load_private_key_from_one_asym_key(data)
                    self.assertIs(type(loaded), type(key))
                    self.assertEqual(_spki_der(loaded.public_key()), _spki_der(key.public_key()))

    def test_garbage_raises_invalid_key_data(self):
        """GIVEN bytes that are not a OneAsymmetricKey.
        WHEN they are loaded.
        THEN InvalidKeyData.
        """
        with self.assertRaises(InvalidKeyData):
            load_private_key_from_one_asym_key(b"\x30\x03\x02\x01\x00")

    def test_trailing_data_raises_bad_asn1_data(self):
        """GIVEN a OneAsymmetricKey followed by one more byte.
        WHEN it is loaded.
        THEN BadAsn1Data.
        """
        der = _saved_der(generate_key("ml-kem-768"))
        with self.assertRaises(BadAsn1Data):
            load_private_key_from_one_asym_key(der + b"\x00")

    def test_composite_public_key_that_is_a_compressed_point_raises_invalid_key_data(self):
        """GIVEN composite ECDSA and ECDH private keys on P-256 whose publicKey field has a compressed EC point.
        WHEN they are loaded.
        THEN InvalidKeyData: the EC key MUST be the uncompressed point with the leading octet 0x04 (RFC 10073 Section 4).
        """
        for alg in ("composite-sig-ml-dsa-44-ecdsa-secp256r1", "composite-kem-ml-kem-768-ecdh-secp256r1"):
            key = generate_key(alg)
            structure, _ = try_decode_pyasn1(_saved_der(key), rfc5958.OneAsymmetricKey())
            key_bits = prepare_spki(key.public_key())["subjectPublicKey"].asOctets()
            pq_bits, point = key_bits[:-65], key_bits[-65:]  # the P-256 point 0x04 || x || y comes last
            structure["publicKey"] = prepare_bit_string(key_bits, structure["publicKey"])  # keeps the tag [1]
            load_private_key_from_one_asym_key(structure)  # the uncompressed point loads
            compressed = bytes([2 + (point[-1] & 1)]) + point[1:33]
            structure["publicKey"] = prepare_bit_string(pq_bits + compressed, structure["publicKey"])
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(structure)


class TestLoadPublicKeyFromSpki(unittest.TestCase):
    def test_bytes_and_structure_round_trip(self):
        """GIVEN post-quantum, stateful-hash and hybrid public keys.
        WHEN each is loaded from DER bytes and from a decoded SubjectPublicKeyInfo.
        THEN both loads give the same public key.
        """
        for alg in ALGORITHMS:
            with self.subTest(alg=alg):
                pub = generate_key(alg).public_key()
                for data in (_spki_der(pub), prepare_spki(pub)):
                    self.assertEqual(_spki_der(load_public_key_from_spki(data)), _spki_der(pub))

    def test_garbage_raises_invalid_key_data(self):
        """GIVEN bytes that are not a SubjectPublicKeyInfo.
        WHEN they are loaded.
        THEN InvalidKeyData.
        """
        with self.assertRaises(InvalidKeyData):
            load_public_key_from_spki(b"\x30\x03\x02\x01\x00")

    def test_trailing_data_raises_bad_asn1_data(self):
        """GIVEN an SPKI followed by one more byte.
        WHEN it is loaded.
        THEN BadAsn1Data.
        """
        der = _spki_der(generate_key("ml-kem-768").public_key())
        with self.assertRaises(BadAsn1Data):
            load_public_key_from_spki(der + b"\x00")

    def test_traditional_key_not_implemented(self):
        """GIVEN the SPKI of an EC key.
        WHEN it is loaded.
        THEN NotImplementedError, as in the file loader.
        """
        pub = ec.generate_private_key(ec.SECP256R1()).public_key()
        with self.assertRaises(NotImplementedError):
            load_public_key_from_spki(_spki_der(pub))

    def test_hybrid_spki_with_parameters_raises_invalid_key_data(self):
        """GIVEN the SPKIs of a composite signature, a composite KEM, a Chempat and an X-Wing key with NULL parameters.
        WHEN they are loaded as an object and as DER.
        THEN InvalidKeyData, as for a PQ key: a composite PUBLIC-KEY has "PARAMS ARE absent" (RFC 10073 Section 5.3).
        """
        for alg in (
            "composite-sig-ml-dsa-44-ed25519",
            "composite-kem-ml-kem-768-x25519",
            "chempat-ml-kem-768-x25519",
            "xwing",
        ):
            spki = prepare_spki(generate_key(alg).public_key())
            load_public_key_from_spki(spki)  # without the parameters the SPKI loads
            spki["algorithm"]["parameters"] = encode_to_der(univ.Null(""))
            for data in (spki, encode_to_der(spki)):
                with self.subTest(alg=alg, type=type(data).__name__), self.assertRaises(InvalidKeyData):
                    load_public_key_from_spki(data)

    def test_composite_ec_key_that_is_a_compressed_point_raises_invalid_key_data(self):
        """GIVEN the SPKIs of a composite ECDSA and a composite ECDH key on P-256 whose EC point is compressed.
        WHEN they are loaded.
        THEN InvalidKeyData: the EC key MUST be the uncompressed point with the leading octet 0x04 (RFC 10073 Section 4).
        """
        for alg in ("composite-sig-ml-dsa-44-ecdsa-secp256r1", "composite-kem-ml-kem-768-ecdh-secp256r1"):
            spki = prepare_spki(generate_key(alg).public_key())
            load_public_key_from_spki(spki)  # the uncompressed point loads
            key_bits = spki["subjectPublicKey"].asOctets()
            pq_bits, point = key_bits[:-65], key_bits[-65:]  # the P-256 point 0x04 || x || y comes last
            self.assertEqual(point[:1], b"\x04")
            compressed = bytes([2 + (point[-1] & 1)]) + point[1:33]
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(pq_bits + compressed)
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_public_key_from_spki(spki)


if __name__ == "__main__":
    unittest.main()

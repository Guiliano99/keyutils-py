# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Tests for the public key loaders exported by ``keyutils_py``."""

import base64
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from keyutils_py import (
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_spki,
    save_key,
)
from keyutils_py.asn1utils import encode_to_der, prepare_bit_string
from keyutils_py.exceptions import BadAsn1Data, InvalidKeyCombination, InvalidKeyData
from keyutils_py.utils import decode_pem_string, try_decode_pyasn1
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280, rfc5480, rfc5958, rfc8018

ALGORITHMS = (
    "ml-kem-768",
    "ml-dsa-65",
    "hss_lms_sha256_m32_h5_lmots_sha256_n32_w8",
    "composite-sig-ml-dsa-44-ed25519",
    "xwing",
)

ML_ALGORITHMS = (
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "ml-dsa-44-sha512",
    "ml-dsa-65-sha512",
    "ml-dsa-87-sha512",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
)


def _spki_der(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _saved_der(key) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "key.pem")
        save_key(key, path, password=None)
        with open(path, "rb") as file:
            return decode_pem_string(file.read())


def _trad_der(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )


def _composite_private_parts(alg):
    """Return the OneAsymmetricKey of a new composite key, its ML-DSA or ML-KEM seed and its traditional part."""
    structure, _ = try_decode_pyasn1(_saved_der(generate_key(alg)), rfc5958.OneAsymmetricKey())
    content = structure["privateKey"].asOctets()
    seed_size = 32 if alg.startswith("composite-sig") else 64
    return structure, content[:seed_size], content[seed_size:]


def _without_public_key(structure, content: bytes) -> rfc5958.OneAsymmetricKey:
    """Return a version 0 OneAsymmetricKey, so that no publicKey can cause a mismatch first."""
    new = rfc5958.OneAsymmetricKey()
    new["version"] = 0
    new["privateKeyAlgorithm"]["algorithm"] = structure["privateKeyAlgorithm"]["algorithm"]
    new["privateKey"] = univ.OctetString(content)
    return new


class TestPrivateBytesRoundTrip(unittest.TestCase):
    def _private_key_of_reloadable(self, key) -> bytes:
        """Load every ``private_bytes`` output of ``key`` again and return the ``privateKey`` octets."""
        pkcs8 = serialization.PrivateFormat.PKCS8
        der = key.private_bytes(serialization.Encoding.DER, pkcs8, serialization.NoEncryption())
        loaded = [load_private_key_from_one_asym_key(der)]
        with tempfile.TemporaryDirectory() as tmp:
            for password in (None, "secret"):
                encryption = (
                    serialization.NoEncryption()
                    if password is None
                    else serialization.BestAvailableEncryption(password.encode())
                )
                path = os.path.join(tmp, "key.pem")
                with open(path, "wb") as file:
                    file.write(key.private_bytes(serialization.Encoding.PEM, pkcs8, encryption))
                loaded.append(load_private_key_from_file(path, password=password))

        for other in loaded:
            self.assertIs(type(other), type(key))
            self.assertEqual(_spki_der(other.public_key()), _spki_der(key.public_key()))
        structure, _ = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
        return structure["privateKey"].asOctets()

    def test_ml_key_with_seed_writes_the_seed_choice(self):
        """GIVEN ML-DSA and ML-KEM private keys that have a seed.
        WHEN each is written with private_bytes as DER, PEM and encrypted PEM and loaded again.
        THEN every load gives the same key and privateKey is the seed [0] alternative.
        """
        for alg in ML_ALGORITHMS:
            with self.subTest(alg=alg):
                key = generate_key(alg)
                seed = key.private_numbers()
                self.assertEqual(self._private_key_of_reloadable(key), bytes([0x80, len(seed)]) + seed)

    def test_ml_key_without_seed_writes_the_expanded_key_choice(self):
        """GIVEN ML-DSA and ML-KEM private keys that were loaded without a seed.
        WHEN each is written with private_bytes as DER, PEM and encrypted PEM and loaded again.
        THEN every load gives the same key and privateKey is the expandedKey alternative.
        """
        for alg in ML_ALGORITHMS:
            with self.subTest(alg=alg):
                seeded = generate_key(alg)
                expanded = seeded.private_bytes_raw()
                key = type(seeded).from_private_bytes(data=expanded, name=seeded.name)
                content = self._private_key_of_reloadable(key)
                self.assertEqual(content, encode_to_der(univ.OctetString(expanded)))


class TestLoadPrivateKeyFromOneAsymKey(unittest.TestCase):
    def test_hss_key_with_a_wrong_level_count_raises_invalid_key_data(self):
        """GIVEN the data of an HSS private key with one level that states another number of levels.
        WHEN it is loaded.
        THEN InvalidKeyData is raised for the number itself: pyhsslms generates a new key for each level that the
        data does not have, so a large number would make the loader run for years.
        """
        structure, _ = try_decode_pyasn1(_saved_der(generate_key(ALGORITHMS[2])), rfc5958.OneAsymmetricKey())
        content = structure["privateKey"].asOctets()
        for levels in (0, 2, 9):
            malformed = _without_public_key(structure, levels.to_bytes(4, "big") + content[4:])
            with self.subTest(levels=levels), self.assertRaisesRegex(InvalidKeyData, f"states {levels} levels"):
                load_private_key_from_one_asym_key(malformed)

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

    def test_composite_traditional_key_of_the_wrong_form_raises_invalid_key_data(self):
        """GIVEN composite private keys whose traditional part has trailing data, another RSA size or is no key.
        WHEN they are loaded.
        THEN InvalidKeyData.
        """
        other_rsa = _trad_der(rsa.generate_private_key(public_exponent=65537, key_size=3072))
        for alg, change in (
            ("composite-sig-ml-dsa-44-ecdsa-secp256r1", lambda trad: trad + b"\x00"),
            ("composite-sig-ml-dsa-44-rsa2048", lambda trad: trad + b"\x00"),
            ("composite-sig-ml-dsa-44-rsa2048", lambda _: b"\x01\x02\x03"),
            ("composite-sig-ml-dsa-44-rsa2048", lambda _: other_rsa),
            ("composite-kem-ml-kem-768-rsa2048", lambda trad: trad + b"\x00"),
            ("composite-kem-ml-kem-768-rsa2048", lambda _: other_rsa),
        ):
            structure, seed, trad = _composite_private_parts(alg)
            load_private_key_from_one_asym_key(_without_public_key(structure, seed + trad))  # unchanged, it loads
            broken = _without_public_key(structure, seed + change(trad))
            with self.subTest(alg=alg, length=len(change(trad))), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(broken)

    def test_composite_public_key_field_of_the_wrong_form_raises_invalid_key_data(self):
        """GIVEN composite private keys whose publicKey field holds bytes that are no public key.
        WHEN they are loaded.
        THEN InvalidKeyData.
        """
        for alg in ("composite-sig-ml-dsa-44-ecdsa-secp256r1", "composite-kem-ml-kem-768-x25519"):
            structure, _, _ = _composite_private_parts(alg)
            structure["publicKey"] = prepare_bit_string(b"\x01" * 40, structure["publicKey"])
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(structure)

    def test_hybrid_private_key_with_parameters_raises_invalid_key_data(self):
        """GIVEN composite, Chempat and X-Wing private keys with NULL parameters in the algorithm identifier.
        WHEN they are loaded.
        THEN InvalidKeyData, as for the SPKI: "PARAMS ARE absent" (RFC 10073 Section 5.3).
        """
        for alg in (
            "composite-sig-ml-dsa-44-ed25519",
            "composite-kem-ml-kem-768-x25519",
            "chempat-ml-kem-768-x25519",
            "xwing",
        ):
            structure, _ = try_decode_pyasn1(_saved_der(generate_key(alg)), rfc5958.OneAsymmetricKey())
            structure["privateKeyAlgorithm"]["parameters"] = encode_to_der(univ.Null(""))
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(structure)


def _without_parameters(alg_id):
    """Return an AlgorithmIdentifier of the same type and OID that has no parameters."""
    bare = alg_id.clone()
    bare["algorithm"] = alg_id["algorithm"]
    return bare


def _write_encrypted(path, info):
    """Write an EncryptedPrivateKeyInfo as a PEM file."""
    body = base64.encodebytes(encode_to_der(info)).decode("ascii")
    with open(path, "w", encoding="ascii") as file:
        file.write(f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}-----END ENCRYPTED PRIVATE KEY-----\n")


class TestLoadEncryptedPrivateKeyFromFile(unittest.TestCase):
    """load_private_key_from_file with a damaged EncryptedPrivateKeyInfo."""

    def test_salt_from_another_source_raises_value_error(self):
        """
        GIVEN an encrypted key file whose PBKDF2 salt is otherSource, which is not supported
        WHEN it is loaded
        THEN ValueError is raised, as for any encryption that is not supported
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            save_key(generate_key("ml-kem-512"), path, password="pw")
            with open(path, "rb") as file:
                info, _ = try_decode_pyasn1(decode_pem_string(file.read()), rfc5958.EncryptedPrivateKeyInfo())
            pbes2, _ = try_decode_pyasn1(info["encryptionAlgorithm"]["parameters"], rfc8018.PBES2_params())
            pbkdf2, _ = try_decode_pyasn1(pbes2["keyDerivationFunc"]["parameters"], rfc8018.PBKDF2_params())
            pbkdf2["salt"]["otherSource"]["algorithm"] = univ.ObjectIdentifier("1.2.3")
            pbes2["keyDerivationFunc"]["parameters"] = univ.Any(encode_to_der(pbkdf2))
            info["encryptionAlgorithm"]["parameters"] = univ.Any(encode_to_der(pbes2))
            _write_encrypted(path, info)
            with self.assertRaisesRegex(ValueError, "salt"):
                load_private_key_from_file(path, password="pw")

    def test_absent_encryption_parameters_raise_bad_asn1_data(self):
        """
        GIVEN an encrypted key file without the parameters of PBES2, of PBKDF2 or of AES-256-CBC
        WHEN it is loaded with the right password
        THEN BadAsn1Data is raised, and the unchanged file loads
        """
        key = generate_key("ml-kem-512")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            save_key(key, path, password="pw")
            with open(path, "rb") as file:
                der = decode_pem_string(file.read())
            for absent in (None, "encryptionAlgorithm", "keyDerivationFunc", "encryptionScheme"):
                info, _ = try_decode_pyasn1(der, rfc5958.EncryptedPrivateKeyInfo())
                pbes2, _ = try_decode_pyasn1(info["encryptionAlgorithm"]["parameters"], rfc8018.PBES2_params())
                if absent == "encryptionAlgorithm":
                    info[absent] = _without_parameters(info[absent])
                elif absent:
                    pbes2[absent] = _without_parameters(pbes2[absent])
                    info["encryptionAlgorithm"]["parameters"] = univ.Any(encode_to_der(pbes2))
                _write_encrypted(path, info)
                with self.subTest(absent=absent):
                    if absent is None:
                        self.assertEqual(load_private_key_from_file(path, password="pw"), key)
                        continue
                    with self.assertRaises(BadAsn1Data):
                        load_private_key_from_file(path, password="pw")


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

    def test_unknown_algorithm_not_implemented(self):
        """GIVEN the SPKI of an EC key with id-ecDH as its algorithm, for which the package has no key.
        WHEN it is loaded.
        THEN NotImplementedError, as in the file loader.
        """
        spki = prepare_spki(ec.generate_private_key(ec.SECP256R1()).public_key())
        spki["algorithm"]["algorithm"] = rfc5480.id_ecDH
        with self.assertRaises(NotImplementedError):
            load_public_key_from_spki(spki)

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

    def test_composite_spki_with_truncated_key_raises_invalid_key_data(self):
        """GIVEN composite SPKIs whose key is only 40 octets long.
        WHEN they are loaded.
        THEN InvalidKeyData.
        """
        for alg in ("composite-sig-ml-dsa-44-ecdsa-secp256r1", "composite-kem-ml-kem-768-x25519"):
            spki = prepare_spki(generate_key(alg).public_key())
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(b"\x01" * 40)
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyData):
                load_public_key_from_spki(spki)

    def test_composite_spki_with_another_rsa_size_raises_invalid_key_combination(self):
        """GIVEN composite SPKIs of an rsa2048 combination that carry a 3072-bit RSA key.
        WHEN they are loaded.
        THEN InvalidKeyCombination.
        """
        other_rsa = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
        rsa_bytes = other_rsa.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        for alg, pq_size in (("composite-sig-ml-dsa-44-rsa2048", 1312), ("composite-kem-ml-kem-768-rsa2048", 1184)):
            spki = prepare_spki(generate_key(alg).public_key())
            wrong = rfc5280.SubjectPublicKeyInfo()
            wrong["algorithm"]["algorithm"] = spki["algorithm"]["algorithm"]
            pq_bytes = spki["subjectPublicKey"].asOctets()[:pq_size]
            wrong["subjectPublicKey"] = univ.BitString.fromOctetString(pq_bytes + rsa_bytes)
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyCombination):
                load_public_key_from_spki(wrong)


if __name__ == "__main__":
    unittest.main()

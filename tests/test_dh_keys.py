# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Finite-field DH keys held as integers: OpenSSL interop, round trips and input checks."""

import base64
import os
import subprocess
import sys
import tempfile
import unittest
import warnings
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    KeySerializationEncryption,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.utils import CryptographyDeprecationWarning
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc5280, rfc5958, rfc8018

from keyutils_py import (
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_file,
    load_public_key_from_spki,
    save_key,
)
from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import BadAlg, InvalidKeyData
from keyutils_py.keys.key_pyasn1_utils import encrypt_private_key_pkcs8
from keyutils_py.keyutils import generate_key_based_on_alg_id, get_key_name, prepare_alg_id, prepare_spki
from keyutils_py.oids import dh_key_agreement
from keyutils_py.types import DHPrivateKey, DHPublicKey

PASSWORD = "11111"
FIXTURES = ("dh-ffdhe2048", "dhx-2048-256")


def _read(name: str) -> bytes:
    """Return the bytes of a DH fixture written by OpenSSL."""
    with open(os.path.join(KEYS_DIR, "trad_keys", name), "rb") as fh:
        return fh.read()


def _pem_der(pem: bytes) -> bytes:
    """Return the DER body of a one-block PEM."""
    return base64.b64decode(b"".join(pem.splitlines()[1:-1]))


def _spki_der(p: int, g: int, q: int, y: int) -> bytes:
    """Build a dhpublicnumber SubjectPublicKeyInfo with pyasn1."""
    params = rfc3279.DomainParameters()
    params["p"], params["g"], params["q"] = p, g, q
    spki = rfc5280.SubjectPublicKeyInfo()
    spki["algorithm"]["algorithm"] = rfc3279.dhpublicnumber
    spki["algorithm"]["parameters"] = univ.Any(encoder.encode(params))
    spki["subjectPublicKey"] = univ.BitString.fromOctetString(encoder.encode(univ.Integer(y)))
    return encoder.encode(spki)


def _decode(der: bytes, spec):
    """Decode ``der`` into a fresh ``spec`` object."""
    return decoder.decode(der, spec)[0]


def _malformed_public() -> dict:
    """Return public key encodings with one defect each, built from the OpenSSL fixtures with pyasn1."""
    samples = {}
    for name in FIXTURES:
        good = _read(f"public-key-{name}.pem")
        spki = _decode(_pem_der(good), rfc5280.SubjectPublicKeyInfo())
        octets = spki["subjectPublicKey"].asOctets()
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(octets + b"\x00")
        samples[f"{name} trailing data after y"] = encoder.encode(spki)
        spki = _decode(_pem_der(good), rfc5280.SubjectPublicKeyInfo())
        spki["algorithm"]["parameters"] = univ.Any(bytes(spki["algorithm"]["parameters"]) + b"\x00")
        samples[f"{name} trailing byte inside AlgorithmIdentifier"] = encoder.encode(spki)
        spki = _decode(_pem_der(good), rfc5280.SubjectPublicKeyInfo())
        spki["algorithm"]["algorithm"] = rfc3279.id_dsa
        samples[f"{name} DSA algorithm OID"] = encoder.encode(spki)
        samples[f"{name} wrong PEM label"] = good.replace(b"PUBLIC KEY", b"CERTIFICATE")
        samples[f"{name} END label of another kind"] = good.replace(b"END PUBLIC KEY", b"END CERTIFICATE")
        samples[f"{name} no END line"] = good.replace(b"-----END PUBLIC KEY-----\n", b"")
        samples[f"{name} BEGIN label of another kind"] = good.replace(b"BEGIN PUBLIC KEY", b"BEGIN CERTIFICATE")
        samples[f"{name} second block appended"] = good + good
        samples[f"{name} text after END"] = good + b"junk\n"
        samples[f"{name} base64 after the padding"] = good.replace(b"\n-----END", b"AAAA\n-----END")
        samples[f"{name} non-base64 character in the body"] = good.replace(b"-----\nMI", b"-----\nM!I", 1)
    samples["PEM with bad base64 padding"] = b"-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n"
    samples["PEM with a non-ASCII body"] = b"-----BEGIN PUBLIC KEY-----\n\xff\xfe\n-----END PUBLIC KEY-----\n"
    return samples


def _malformed_private() -> dict:
    """Return PKCS #8 encodings with one defect each, built from the OpenSSL fixtures with pyasn1."""
    samples = {}
    for name in FIXTURES:
        good = _read(f"private-key-{name}.pem")

        def load():
            return _decode(_pem_der(good), rfc5958.OneAsymmetricKey())

        key = load()
        key["privateKey"] = rfc5958.PrivateKey(key["privateKey"].asOctets() + b"\x00")
        samples[f"{name} trailing data after x"] = encoder.encode(key)
        key = load()
        key["privateKeyAlgorithm"]["parameters"] = univ.Any(bytes(key["privateKeyAlgorithm"]["parameters"]) + b"\x00")
        samples[f"{name} trailing byte inside AlgorithmIdentifier"] = encoder.encode(key)
        key = load()
        key["privateKeyAlgorithm"]["algorithm"] = rfc3279.id_dsa
        samples[f"{name} DSA algorithm OID"] = encoder.encode(key)
        key = load()
        key["version"] = 2
        samples[f"{name} PKCS #8 version 2"] = encoder.encode(key)
        key = load()
        key["publicKey"] = key["publicKey"].clone(univ.BitString.fromOctetString(encoder.encode(univ.Integer(5))))
        key["version"] = 1
        samples[f"{name} wrong public key"] = encoder.encode(key)
        key = load()
        y = DHPrivateKey.load(good).y  # a matching public key, so only the version is wrong
        key["publicKey"] = key["publicKey"].clone(univ.BitString.fromOctetString(encoder.encode(univ.Integer(y))))
        samples[f"{name} public key in a version 0 key"] = encoder.encode(key)
        samples[f"{name} wrong PEM label"] = good.replace(b"PRIVATE KEY", b"CERTIFICATE")
        samples[f"{name} END label of another kind"] = good.replace(b"END PRIVATE KEY", b"END CERTIFICATE")
        samples[f"{name} no END line"] = good.replace(b"-----END PRIVATE KEY-----\n", b"")
        samples[f"{name} BEGIN label of another kind"] = good.replace(b"BEGIN PRIVATE KEY", b"BEGIN CERTIFICATE")
        samples[f"{name} second block appended"] = good + good
        samples[f"{name} text after END"] = good + b"junk\n"
    samples["PEM with bad base64 padding"] = b"-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n"
    samples["PEM with a non-ASCII body"] = b"-----BEGIN PRIVATE KEY-----\n\xff\xfe\n-----END PRIVATE KEY-----\n"
    return samples


def _oversized_numbers() -> tuple:
    """Return ``(p, g, q, y)`` with an 8193-bit modulus and values that are valid apart from the size.

    ``p = 2^8193 - 1`` is odd, ``q = (p - 1) / 2 = 2^8192 - 1`` is divisible by 3 and ``y = 2^2731`` has order 3, so
    ``y^q = 1 mod p`` and, without the size limit, a key built from them would load.
    """
    p = 2**8193 - 1
    return p, 2, (p - 1) // 2, 2**2731


def _pkcs8_der(p: int, g: int, q: int, x: int) -> bytes:
    """Build an unencrypted dhpublicnumber PKCS #8 key with pyasn1."""
    params = rfc3279.DomainParameters()
    params["p"], params["g"], params["q"] = p, g, q
    key = rfc5958.OneAsymmetricKey()
    key["version"] = 0
    key["privateKeyAlgorithm"]["algorithm"] = rfc3279.dhpublicnumber
    key["privateKeyAlgorithm"]["parameters"] = univ.Any(encoder.encode(params))
    key["privateKey"] = rfc5958.PrivateKey(encoder.encode(univ.Integer(x)))
    return encoder.encode(key)


def _encrypted_with_pbkdf2(change) -> bytes:
    """Return the encrypted OpenSSL fixture with ``change(pbkdf2_params)`` applied to its PBKDF2 parameters."""
    encrypted = _decode(_pem_der(_read("private-key-dh-ffdhe2048-encrypted.pem")), rfc5958.EncryptedPrivateKeyInfo())
    pbes2 = _decode(encrypted["encryptionAlgorithm"]["parameters"], rfc8018.PBES2_params())
    pbkdf2 = _decode(pbes2["keyDerivationFunc"]["parameters"], rfc8018.PBKDF2_params())
    change(pbkdf2)
    pbes2["keyDerivationFunc"]["parameters"] = univ.Any(encoder.encode(pbkdf2))
    encrypted["encryptionAlgorithm"]["parameters"] = univ.Any(encoder.encode(pbes2))
    return encoder.encode(encrypted)


class TestDHKeys(unittest.TestCase):
    """Loading, serialising and validating DH keys."""

    @classmethod
    def setUpClass(cls):
        cls.dh = DHPrivateKey.load(_read("private-key-dh-ffdhe2048.pem"))
        cls.dhx = DHPrivateKey.load(_read("private-key-dhx-2048-256.pem"))
        cls.keys = {"dh-ffdhe2048": cls.dh, "dhx-2048-256": cls.dhx}

    def test_load_pkcs3_private_key(self):
        """
        GIVEN a PKCS #3 key written by OpenSSL.
        WHEN loaded,
        THEN q is unset and the numbers agree.
        """
        key = self.dh
        self.assertIsNone(key.q)
        self.assertEqual(key.key_size, 2048)
        self.assertEqual(key.y, pow(key.g, key.x, key.p))
        self.assertEqual(key.public_key(), DHPublicKey.load(_read("public-key-dh-ffdhe2048.pem")))

    def test_load_x942_private_key(self):
        """
        GIVEN an X9.42 key written by OpenSSL.
        WHEN loaded,
        THEN q is set and y is in the subgroup.
        """
        key = self.dhx
        self.assertIsNotNone(key.q)
        self.assertTrue(0 < key.x < key.q)
        self.assertEqual(pow(key.y, key.q, key.p), 1)
        self.assertEqual(key.public_key(), DHPublicKey.load(_read("public-key-dhx-2048-256.pem")))

    def test_reencoding_is_byte_identical(self):
        """
        GIVEN the OpenSSL fixtures.
        WHEN loaded and written as PEM,
        THEN the bytes equal the files.
        """
        for name in FIXTURES:
            with self.subTest(name=name):
                private = _read(f"private-key-{name}.pem")
                public = _read(f"public-key-{name}.pem")
                key = DHPrivateKey.load(private)
                self.assertEqual(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()), private)
                self.assertEqual(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo), public)

    def test_load_encrypted_fixture(self):
        """
        GIVEN encrypted OpenSSL fixtures.
        WHEN loaded with the password,
        THEN the plain key results.
        """
        for name, plain in self.keys.items():
            with self.subTest(name=name):
                encrypted = _read(f"private-key-{name}-encrypted.pem")
                self.assertEqual(DHPrivateKey.load(encrypted, password=PASSWORD), plain)
                for password in (None, "wrong"):
                    with self.assertRaises(InvalidKeyData):
                        DHPrivateKey.load(encrypted, password=password)

    def test_private_round_trip(self):
        """
        GIVEN both key kinds.
        WHEN written and reloaded,
        THEN the key and q survive.
        """
        for name, key in self.keys.items():
            for encoding in (Encoding.DER, Encoding.PEM):
                for encryption in (NoEncryption(), BestAvailableEncryption(b"pw")):
                    with self.subTest(name=name, encoding=encoding, encrypted=type(encryption).__name__):
                        data = key.private_bytes(encoding, PrivateFormat.PKCS8, encryption)
                        password = "pw" if isinstance(encryption, BestAvailableEncryption) else None
                        if encoding == Encoding.DER:
                            self.assertFalse(data.startswith(b"-----"))
                            spec = rfc5958.EncryptedPrivateKeyInfo() if password else rfc5958.OneAsymmetricKey()
                            _decode(data, spec)
                        reloaded = DHPrivateKey.load(data, password=password)
                        self.assertEqual(reloaded, key)
                        self.assertEqual(reloaded.q, key.q)
                        if encoding == Encoding.PEM and password:
                            self.assertTrue(data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))

    def test_public_round_trip(self):
        """
        GIVEN both public keys.
        WHEN written and reloaded,
        THEN equal, with the OID that fits q.
        """
        expected = {"dh-ffdhe2048": dh_key_agreement, "dhx-2048-256": rfc3279.dhpublicnumber}
        for name, key in self.keys.items():
            for encoding in (Encoding.DER, Encoding.PEM):
                with self.subTest(name=name, encoding=encoding):
                    public = key.public_key()
                    data = public.public_bytes(encoding, PublicFormat.SubjectPublicKeyInfo)
                    self.assertEqual(DHPublicKey.load(data), public)
                    der = data if encoding == Encoding.DER else _pem_der(data)
                    spki, _ = decoder.decode(der, rfc5280.SubjectPublicKeyInfo())
                    self.assertEqual(spki["algorithm"]["algorithm"], expected[name])

    def test_unknown_encryption_fails_closed(self):
        """
        GIVEN an unknown encryption object.
        WHEN private_bytes,
        THEN ValueError and no plaintext.
        """

        class Unknown(KeySerializationEncryption):
            """Encryption type the writer does not know."""

        for encoding in (Encoding.PEM, Encoding.DER):
            with self.subTest(encoding=encoding):
                with self.assertRaises(ValueError):
                    self.dh.private_bytes(encoding, PrivateFormat.PKCS8, Unknown())

    def test_unsupported_format_or_encoding(self):
        """
        GIVEN unsupported format or encoding.
        WHEN serialising,
        THEN ValueError.
        """
        public = self.dh.public_key()
        with self.assertRaises(ValueError):
            self.dh.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())
        with self.assertRaises(ValueError):
            self.dh.private_bytes(Encoding.Raw, PrivateFormat.PKCS8, NoEncryption())
        with self.assertRaises(ValueError):
            public.public_bytes(Encoding.PEM, PublicFormat.PKCS1)
        with self.assertRaises(ValueError):
            public.public_bytes(Encoding.Raw, PublicFormat.SubjectPublicKeyInfo)

    def test_equality_and_hash(self):
        """
        GIVEN a key and its reload.
        WHEN put in a set,
        THEN one element; private != public.
        """
        reloaded = DHPrivateKey.load(_read("private-key-dh-ffdhe2048.pem"))
        self.assertEqual(len({self.dh, reloaded}), 1)
        self.assertNotEqual(self.dh, self.dh.public_key())
        self.assertNotEqual(self.dh, self.dhx)
        self.assertNotEqual(self.dh, object())
        p, g, q = self.dhx.p, self.dhx.g, self.dhx.q
        first, second = DHPrivateKey(p, g, 5, q), DHPrivateKey(p, g, 7, q)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first.public_key(), second.public_key())

    def test_equality_and_hash_include_q(self):
        """
        GIVEN a key and the same numbers with a forged q' = (p - 1) / 2.
        WHEN compared,
        THEN they differ.
        """
        p, g, y = self.dhx.p, self.dhx.g, self.dhx.y
        forged = DHPublicKey(p, g, y, (p - 1) // 2)  # y^q' = 1 as well, so the subgroup check cannot tell
        self.assertNotEqual(forged, self.dhx.public_key())
        self.assertEqual(len({forged, self.dhx.public_key()}), 2)
        self.assertNotEqual(hash(forged), hash(self.dhx.public_key()))
        self.assertEqual(DHPublicKey(p, g, y, self.dhx.q), self.dhx.public_key())
        self.assertNotEqual(DHPrivateKey(p, g, self.dhx.x, (p - 1) // 2), self.dhx)

    def test_private_hash_is_the_public_key_hash(self):
        """
        GIVEN a private key.
        WHEN hashed,
        THEN the hash is that of its public key, so x does not enter it.
        """
        for name, key in self.keys.items():
            with self.subTest(name=name):
                self.assertEqual(hash(key), hash(key.public_key()))

    def test_pem_with_crlf_line_ends_loads(self):
        """
        GIVEN PEM files with CRLF line ends.
        WHEN loaded,
        THEN they equal the keys read from the LF files.
        """
        crlf = lambda data: data.replace(b"\n", b"\r\n")
        self.assertEqual(DHPublicKey.load(crlf(_read("public-key-dh-ffdhe2048.pem"))), self.dh.public_key())
        self.assertEqual(DHPrivateKey.load(crlf(_read("private-key-dh-ffdhe2048.pem"))), self.dh)
        encrypted = crlf(_read("private-key-dh-ffdhe2048-encrypted.pem"))
        self.assertEqual(DHPrivateKey.load(encrypted, password=PASSWORD), self.dh)

    def test_encrypted_pem_must_be_one_block(self):
        """
        GIVEN an encrypted PEM with a second block, text after END or a wrong label.
        WHEN loading,
        THEN error.
        """
        encrypted = _read("private-key-dh-ffdhe2048-encrypted.pem")
        samples = {
            "second block appended": encrypted + encrypted,
            "text after END": encrypted + b"junk\n",
            "BEGIN label of another kind": encrypted.replace(b"BEGIN ENCRYPTED PRIVATE KEY", b"BEGIN CERTIFICATE"),
            "base64 after the padding": encrypted.replace(b"\n-----END", b"AAAA\n-----END"),
            "plain label with a password": _read("private-key-dh-ffdhe2048.pem"),
        }
        for name, sample in samples.items():
            with self.subTest(sample=name), self.assertRaisesRegex(InvalidKeyData, "labelled|Malformed"):
                DHPrivateKey.load(sample, password=PASSWORD)

    def test_password_with_plain_pem_names_the_label(self):
        """
        GIVEN a plain PEM and a password.
        WHEN loading,
        THEN the error names the label an encrypted key has.
        """
        with self.assertRaisesRegex(InvalidKeyData, "ENCRYPTED PRIVATE KEY"):
            DHPrivateKey.load(_read("private-key-dh-ffdhe2048.pem"), password=PASSWORD)

    def test_malformed_input_raises_invalid_key_data(self):
        """
        GIVEN malformed input.
        WHEN loading,
        THEN InvalidKeyData, never another exception.
        """
        private = _read("private-key-dh-ffdhe2048.pem")
        public = _read("public-key-dh-ffdhe2048.pem")
        ec_spki = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )
        common = (b"", b"\x30\x00", b"not a key", b"-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----\n")
        cases = (
            ("public", DHPublicKey.load, public, _malformed_public()),
            ("private", DHPrivateKey.load, private, _malformed_private()),
        )
        for label, loader, good, defects in cases:
            samples = {sample[:20].hex(): sample for sample in common}
            samples.update({"truncated": good[:200], "trailing data": _pem_der(good) + b"\x00", "EC SPKI": ec_spki})
            samples.update(defects)
            for name, sample in samples.items():
                with self.subTest(loader=label, sample=name):
                    with self.assertRaises(InvalidKeyData):
                        loader(sample)
        with self.assertRaises(InvalidKeyData):
            DHPrivateKey.load(public)

    def test_pkcs8_version_and_public_key(self):
        """
        GIVEN a version 1 PKCS #8 key.
        WHEN it carries the matching public key,
        THEN it loads.
        """
        key = _decode(_pem_der(_read("private-key-dhx-2048-256.pem")), rfc5958.OneAsymmetricKey())
        key["version"] = 1
        key["publicKey"] = key["publicKey"].clone(univ.BitString.fromOctetString(encoder.encode(univ.Integer(self.dhx.y))))
        self.assertEqual(DHPrivateKey.load(encoder.encode(key)), self.dhx)

    def test_encrypted_key_with_excessive_pbkdf2_iterations(self):
        """
        GIVEN an encrypted key with iterationCount 2**64.
        WHEN loading,
        THEN InvalidKeyData (iteration bound).
        """

        def excessive(pbkdf2):
            pbkdf2["iterationCount"] = 2**64

        with self.assertRaises(InvalidKeyData):
            DHPrivateKey.load(_encrypted_with_pbkdf2(excessive), password=PASSWORD)

    def test_encrypted_key_with_other_source_salt(self):
        """
        GIVEN an encrypted key whose PBKDF2 salt is otherSource.
        WHEN loading,
        THEN InvalidKeyData.
        """

        def other_source(pbkdf2):
            pbkdf2["salt"]["otherSource"]["algorithm"] = univ.ObjectIdentifier("1.2.3")

        with self.assertRaises(InvalidKeyData):
            DHPrivateKey.load(_encrypted_with_pbkdf2(other_source), password=PASSWORD)

    def test_encrypted_key_without_pbes2_parameters(self):
        """
        GIVEN an encrypted key whose PBES2 AlgorithmIdentifier has no parameters.
        WHEN loading,
        THEN InvalidKeyData.
        """
        encrypted = _decode(_pem_der(_read("private-key-dh-ffdhe2048-encrypted.pem")), rfc5958.EncryptedPrivateKeyInfo())
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id["algorithm"] = rfc8018.id_PBES2
        encrypted["encryptionAlgorithm"] = alg_id
        with self.assertRaises(InvalidKeyData):
            DHPrivateKey.load(encoder.encode(encrypted), password=PASSWORD)

    def test_input_of_the_wrong_type(self):
        """
        GIVEN data or a password of the wrong type.
        WHEN loading,
        THEN InvalidKeyData, not TypeError.
        """
        pem = _read("private-key-dh-ffdhe2048.pem")
        for bad in (None, pem.decode("ascii"), bytearray(pem), memoryview(pem), 7):
            for loader in (DHPublicKey.load, DHPrivateKey.load):
                with self.subTest(loader=loader.__qualname__, data=type(bad).__name__), self.assertRaises(InvalidKeyData):
                    loader(bad)
        with self.assertRaises(InvalidKeyData):
            DHPrivateKey.load(_read("private-key-dh-ffdhe2048-encrypted.pem"), password=12345)

    def test_out_of_range_values(self):
        """
        GIVEN out-of-range numbers.
        WHEN constructing,
        THEN InvalidKeyData.
        """
        p, g, q, y = self.dhx.p, self.dhx.g, self.dhx.q, self.dhx.y
        for bad_y in (0, 1, p - 1):
            with self.subTest(y=bad_y), self.assertRaises(InvalidKeyData):
                DHPublicKey(p, g, bad_y, q)
        for bad_g in (1, p - 1):
            with self.subTest(g=bad_g), self.assertRaises(InvalidKeyData):
                DHPublicKey(p, bad_g, y, q)
        for bad_x in (-1, 0, q, q + 1, p - 1):
            with self.subTest(x=bad_x), self.assertRaises(InvalidKeyData):
                DHPrivateKey(p, g, bad_x, q)
        with self.assertRaises(InvalidKeyData):
            DHPrivateKey(p, g, self.dhx.x, q, y=y + 1)

    def test_out_of_range_values_without_q(self):
        """
        GIVEN a PKCS #3 key's p.
        WHEN y or x reaches p - 1 or p,
        THEN InvalidKeyData.
        """
        p = self.dh.p
        for bad_y in (p - 1, p):
            with self.subTest(y=bad_y), self.assertRaises(InvalidKeyData):
                DHPublicKey(p, 2, bad_y)
        with self.assertRaises(InvalidKeyData):
            DHPrivateKey(p, 2, p)  # pow(2, p, p) = 2 is in range, x itself is not
        with self.assertRaises(InvalidKeyData):
            DHPublicKey(p - 1, 2, 3)  # even modulus

    def test_subgroup_order_must_divide_p_minus_1(self):
        """
        GIVEN a q that is no divisor of p - 1 in range.
        WHEN constructing,
        THEN InvalidKeyData.
        """
        p, g, q, y = self.dhx.p, self.dhx.g, self.dhx.q, self.dhx.y
        cofactor = (p - 1) // q
        factor = next(m for m in range(2, 50) if cofactor % m)
        for bad_q in (0, 1, p, p + 1, p - 1, q * factor):
            with self.subTest(q=bad_q), self.assertRaises(InvalidKeyData):
                DHPublicKey(p, g, y, bad_q)  # y^bad_q = 1 holds for q * factor and p - 1

    def test_generator_must_have_order_q(self):
        """
        GIVEN a g of another order than q.
        WHEN constructing or loading,
        THEN InvalidKeyData.
        """
        p, q = self.dhx.p, self.dhx.q
        self.assertNotEqual(pow(2, q, p), 1)
        with self.assertRaisesRegex(InvalidKeyData, "order q"):
            DHPublicKey(p, 2, self.dhx.y, q)
        with self.assertRaisesRegex(InvalidKeyData, "order q"):
            DHPublicKey.load(_spki_der(p, 2, q, self.dhx.y))

    def test_public_value_outside_subgroup(self):
        """
        GIVEN y outside the subgroup of order q.
        WHEN constructing or loading,
        THEN InvalidKeyData.
        """
        p, g, q = self.dhx.p, self.dhx.g, self.dhx.q
        self.assertNotEqual(pow(2, q, p), 1)
        with self.assertRaises(InvalidKeyData):
            DHPublicKey(p, g, 2, q)
        with self.assertRaises(InvalidKeyData):
            DHPublicKey.load(_spki_der(p, g, q, 2))

    def test_oversized_p_refused(self):
        """
        GIVEN valid-looking numbers with an 8193-bit p.
        WHEN constructing or loading,
        THEN the size is refused.
        """
        p, g, q, y = _oversized_numbers()
        pkcs8 = _pkcs8_der(p, g, q, 5)
        attempts = {
            "public constructor": lambda: DHPublicKey(p, g, y, q),
            "private constructor": lambda: DHPrivateKey(p, g, 5, q),
            "public load": lambda: DHPublicKey.load(_spki_der(p, g, q, y)),
            "private load": lambda: DHPrivateKey.load(pkcs8),
        }
        for name, attempt in attempts.items():
            with self.subTest(path=name), self.assertRaisesRegex(InvalidKeyData, "at most 8192"):
                attempt()
        # Every failed load of an encrypted key raises the same error.
        encrypted = encrypt_private_key_pkcs8(pkcs8, PASSWORD, iterations=1)
        with self.assertRaisesRegex(InvalidKeyData, "Cannot decrypt the private key"):
            DHPrivateKey.load(encrypted, password=PASSWORD)

    def test_oversized_p_checked_before_other_values(self):
        """
        GIVEN an 8193-bit p and other values that are wrong too.
        WHEN loading,
        THEN the size is reported first.
        """
        p, g, q, _ = _oversized_numbers()
        attempts = {
            "public load": lambda: DHPublicKey.load(_spki_der(p, g, q, 3)),  # 3 is outside the subgroup
            "private load": lambda: DHPrivateKey.load(_pkcs8_der(p, g, q, p)),  # x out of range
        }
        for name, attempt in attempts.items():
            with self.subTest(path=name), self.assertRaisesRegex(InvalidKeyData, "at most 8192"):
                attempt()

    def test_largest_p_is_accepted(self):
        """
        GIVEN an 8192-bit p.
        WHEN constructing the public key,
        THEN it is accepted, so the limit is 8192 bits.
        """
        self.assertEqual(DHPublicKey(2**8192 - 1, 2, 3).key_size, 8192)

    def test_missing_parameters(self):
        """
        GIVEN a dhpublicnumber SPKI without parameters.
        WHEN loading,
        THEN InvalidKeyData.
        """
        spki = rfc5280.SubjectPublicKeyInfo()
        spki["algorithm"]["algorithm"] = rfc3279.dhpublicnumber
        spki["subjectPublicKey"] = univ.BitString.fromOctetString(encoder.encode(univ.Integer(3)))
        with self.assertRaisesRegex(InvalidKeyData, "without parameters"):
            DHPublicKey.load(encoder.encode(spki))


class TestDHGeneration(unittest.TestCase):
    """Generation and the wiring of DH keys."""

    def test_length_selects_rfc7919_group(self):
        """
        GIVEN each RFC 7919 size.
        WHEN generating by length only,
        THEN that group with a full-range x.
        """
        ffdhe2048_p = DHPublicKey.load(_read("public-key-dh-ffdhe2048.pem")).p
        for length in (2048, 3072, 4096, 6144, 8192):
            with self.subTest(length=length):
                key = DHPrivateKey.generate(key_size=length)
                self.assertIsInstance(key, DHPrivateKey)
                self.assertEqual(key.key_size, length)
                self.assertEqual(key.g, 2)
                self.assertEqual(key.q, (key.p - 1) // 2)
                self.assertTrue(1 <= key.x <= key.q - 1)
                self.assertGreater(key.x.bit_length(), key.q.bit_length() - 64)  # not a shortened exponent
                self.assertEqual(key.y, pow(2, key.x, key.p))
                if length == 2048:
                    self.assertEqual(key.p, ffdhe2048_p)

    def test_unsupported_length_raises_value_error(self):
        """
        GIVEN a size without an RFC 7919 group.
        WHEN generating,
        THEN ValueError.
        """
        for length in (512, 1024, 2047):
            with self.subTest(length=length), self.assertRaises(ValueError):
                DHPrivateKey.generate(key_size=length)
        with self.assertRaises(ValueError):
            DHPrivateKey.generate(key_size=2048, g=5)

    def test_explicit_p_below_512_bits_raises_value_error(self):
        """
        GIVEN an explicit p below 512 bits.
        WHEN generating,
        THEN ValueError; at 512 bits it is accepted.
        """
        for p in (3, 2**256 - 1, 2**511 - 1):
            with self.subTest(bits=p.bit_length()), self.assertRaisesRegex(ValueError, "512"):
                DHPrivateKey.generate(p=p, g=2)
        # 2 has order 512 modulo 2**512 - 1, so a random x would give y = 1 once in about 512 runs.
        self.assertEqual(DHPrivateKey.generate(p=2**512 - 1, g=2, secret_scalar=2).key_size, 512)

    def test_explicit_p_and_g_are_checked_before_x_is_drawn(self):
        """
        GIVEN an oversized p or an invalid g.
        WHEN generating,
        THEN InvalidKeyData, with no number drawn.
        """
        attempts = {
            "oversized p": {"p": 2**8193 - 1, "g": 2},
            "g = 1": {"p": 2**512 - 1, "g": 1},
            "even p": {"p": 2**512, "g": 2},
        }
        for name, params in attempts.items():
            with self.subTest(case=name), mock.patch("secrets.randbelow", side_effect=AssertionError("drawn")):
                with self.assertRaises(InvalidKeyData):
                    DHPrivateKey.generate(**params)

    def test_explicit_p_and_g(self):
        """
        GIVEN explicit p and g.
        WHEN generating,
        THEN they are kept, q is unset and x is in range.
        """
        dhx = DHPrivateKey.load(_read("private-key-dhx-2048-256.pem"))
        key = DHPrivateKey.generate(p=dhx.p, g=dhx.g)
        self.assertEqual((key.p, key.g), (dhx.p, dhx.g))
        self.assertIsNone(key.q)
        self.assertTrue(2 <= key.x <= key.p - 2)
        self.assertGreater(key.x.bit_length(), key.p.bit_length() - 64)  # not a shortened exponent
        self.assertEqual(key.y, pow(key.g, key.x, key.p))
        spki, _ = decoder.decode(
            key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
            rfc5280.SubjectPublicKeyInfo(),
        )
        self.assertEqual(spki["algorithm"]["algorithm"], dh_key_agreement)

    def test_secret_scalar(self):
        """
        GIVEN p and a secret scalar.
        WHEN generating,
        THEN x is that scalar; without p, ValueError.
        """
        p = DHPublicKey.load(_read("public-key-dh-ffdhe2048.pem")).p
        key = DHPrivateKey.generate(p=p, g=2, secret_scalar=12345)
        self.assertEqual(key.x, 12345)
        self.assertEqual(key.y, pow(2, 12345, p))
        with self.assertRaises(ValueError):
            DHPrivateKey.generate(secret_scalar=12345)

    def test_generated_key_round_trip(self):
        """
        GIVEN a generated key.
        WHEN written encrypted and reloaded,
        THEN equal, q kept, dhpublicnumber.
        """
        key = DHPrivateKey.generate(key_size=2048)
        data = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"pw"))
        reloaded = DHPrivateKey.load(data, password="pw")
        self.assertEqual(reloaded, key)
        self.assertEqual(reloaded.q, key.q)
        spki, _ = decoder.decode(
            key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
            rfc5280.SubjectPublicKeyInfo(),
        )
        self.assertEqual(spki["algorithm"]["algorithm"], rfc3279.dhpublicnumber)

    def test_get_key_name(self):
        """
        GIVEN a DH key.
        WHEN naming it,
        THEN dh for the private and the public key.
        """
        key = DHPrivateKey.generate(key_size=2048)
        self.assertEqual(get_key_name(key), "dh")
        self.assertEqual(get_key_name(key.public_key()), "dh")

    def test_prepare_spki(self):
        """
        GIVEN a DH public key.
        WHEN preparing its SPKI,
        THEN it encodes to the key's own SPKI.
        """
        public = DHPrivateKey.generate(key_size=2048).public_key()
        self.assertEqual(
            encoder.encode(prepare_spki(public)), public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )

    def test_prepare_spki_from_private_key(self):
        """
        GIVEN a DH private key.
        WHEN preparing its SPKI,
        THEN it equals the SPKI of the public key.
        """
        key = DHPrivateKey.generate(key_size=2048)
        self.assertEqual(encoder.encode(prepare_spki(key)), encoder.encode(prepare_spki(key.public_key())))

    def test_dh_paths_emit_no_ffdh_deprecation_warning(self):
        """
        GIVEN the FFDH deprecation as an error.
        WHEN using the DH paths,
        THEN nothing is raised.
        """
        pem = _read("private-key-dh-ffdhe2048.pem")
        public = _read("public-key-dh-ffdhe2048.pem")
        with warnings.catch_warnings():
            warnings.filterwarnings("error", category=CryptographyDeprecationWarning, message="Diffie-Hellman")
            key = DHPrivateKey.generate(key_size=2048)
            key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"pw"))
            DHPrivateKey.load(pem)
            DHPublicKey.load(public)
            get_key_name(key)
            prepare_spki(key.public_key())

    def test_import_emits_no_ffdh_deprecation_warning(self):
        """
        GIVEN the FFDH deprecation as an error.
        WHEN importing the package,
        THEN the import succeeds.
        """
        code = (
            "import warnings\n"
            "from cryptography.utils import CryptographyDeprecationWarning\n"
            "warnings.filterwarnings('error', category=CryptographyDeprecationWarning, message='Diffie-Hellman')\n"
            "import keyutils_py, keyutils_py.types\n"
        )
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)


class TestDHLoading(unittest.TestCase):
    """DH keys through the package loaders and ``save_key``."""

    def test_file_loaders_read_the_openssl_fixtures(self):
        """
        GIVEN the DH and DHX key files written by OpenSSL.
        WHEN loading them with the file loaders,
        THEN the private key and its public key are DH keys that match.
        """
        for name in FIXTURES:
            public = load_public_key_from_file(os.path.join(KEYS_DIR, "trad_keys", f"public-key-{name}.pem"))
            self.assertIsInstance(public, DHPublicKey)
            for suffix in ("", "-encrypted"):
                with self.subTest(name=name + suffix):
                    path = os.path.join(KEYS_DIR, "trad_keys", f"private-key-{name}{suffix}.pem")
                    key = load_private_key_from_file(path, password=PASSWORD if suffix else None)
                    self.assertIsInstance(key, DHPrivateKey)
                    self.assertEqual(key.public_key(), public)

    def test_der_loaders_read_both_key_algorithms(self):
        """
        GIVEN the DER of a DH and a DHX key pair.
        WHEN loading it as SubjectPublicKeyInfo and OneAsymmetricKey,
        THEN DH keys that match are returned.
        """
        for name in FIXTURES:
            with self.subTest(name=name):
                public = load_public_key_from_spki(_pem_der(_read(f"public-key-{name}.pem")))
                key = load_private_key_from_one_asym_key(_pem_der(_read(f"private-key-{name}.pem")))
                self.assertIsInstance(public, DHPublicKey)
                self.assertIsInstance(key, DHPrivateKey)
                self.assertEqual(key.public_key(), public)

    def test_cut_der_raises_invalid_key_data(self):
        """
        GIVEN DH key DER with the last byte removed.
        WHEN loading it,
        THEN InvalidKeyData is raised.
        """
        with self.assertRaises(InvalidKeyData):
            load_public_key_from_spki(_pem_der(_read("public-key-dh-ffdhe2048.pem"))[:-1])
        with self.assertRaises(InvalidKeyData):
            load_private_key_from_one_asym_key(_pem_der(_read("private-key-dh-ffdhe2048.pem"))[:-1])

    def test_save_key_round_trip(self):
        """
        GIVEN a DH private key.
        WHEN saving it with and without a password and loading the file,
        THEN the same key is returned.
        """
        key = DHPrivateKey.generate(key_size=2048)
        with tempfile.TemporaryDirectory() as tmp:
            for password in (PASSWORD, None):
                with self.subTest(password=password):
                    path = os.path.join(tmp, "dh.pem")
                    save_key(key, path, password=password)
                    self.assertEqual(load_private_key_from_file(path, password=password), key)

    def test_generate_based_on_alg_id_is_refused(self):
        """
        GIVEN a DH key algorithm.
        WHEN generating a key based on it,
        THEN BadAlg is raised.
        """
        for oid in (rfc3279.dhpublicnumber, dh_key_agreement):
            with self.subTest(oid=str(oid)), self.assertRaises(BadAlg):
                generate_key_based_on_alg_id(prepare_alg_id(oid))


if __name__ == "__main__":
    unittest.main()

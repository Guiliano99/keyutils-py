# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0

"""Tests for the pycryptodome-backed DSA wrapper in ``keyutils_py.keys.trad_keys``."""

import base64
import os
import secrets
import tempfile
import time
import unittest
import warnings

from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from Crypto.Util import number
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat
from cryptography.utils import CryptographyDeprecationWarning
from keyutils_py.compute import (
    compute_ecdh,
    sign_data,
    sign_with_alg_id,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import BadAlg, BadAsn1Data, InvalidKeyData
from keyutils_py.keys.key_pyasn1_utils import MAX_PBKDF2_ITERATIONS
from keyutils_py.keys.trad_keys import MAX_DSA_KEY_BITS
from keyutils_py.keyutils import (
    generate_key_based_on_alg_id,
    get_key_name,
    load_private_key_from_file,
    load_public_key_from_file,
    prepare_alg_id,
    prepare_sig_alg_id,
    prepare_spki,
    save_key,
)
from keyutils_py.security import estimate_key_security_strength
from keyutils_py.types import DSAPrivateKey, DSAPublicKey
from keyutils_py.utils import decode_pem_string, encode_to_der, try_decode_pyasn1
from pyasn1.type import tag, univ
from pyasn1_alt_modules import rfc3279, rfc5208, rfc5280, rfc5480, rfc5958, rfc8018, rfc9480

KEY_DIR = os.path.join(KEYS_DIR, "trad_keys")
FIXTURE = os.path.join(KEY_DIR, "private-key-dsa-2048.pem")
DATA = b"keyutils-py dsa wrapper"  # the message the OpenSSL signature fixtures were made over


def _read(name: str) -> bytes:
    with open(os.path.join(KEY_DIR, name), "rb") as fh:
        return fh.read()


def _fixture_key() -> DSAPrivateKey:
    return DSAPrivateKey.load(_read("private-key-dsa-2048.pem"))


def _dss_params(p: int, q: int, g: int) -> univ.Any:
    params = rfc3279.Dss_Parms()
    params["p"], params["q"], params["g"] = p, q, g
    return univ.Any(encode_to_der(params))


def _dsa_numbers(q_bits: int, p_bits: int = 1024) -> tuple[int, int, int, int, int]:
    """Return fresh DSA numbers ``(p, q, g, y, x)`` with a q of ``q_bits`` bits and a p of about ``p_bits`` bits."""
    q = number.getPrime(q_bits)
    while True:
        k = number.getRandomNBitInteger(p_bits - q_bits) & ~1  # p = k * q + 1 is odd only for an even k
        p = k * q + 1
        if number.isPrime(p):
            break
    g = pow(2, (p - 1) // q, p)
    x = 1 + secrets.randbelow(q - 1)
    return p, q, g, pow(g, x, p), x


def _spki(p: int, q: int, g: int, y: int, with_params: bool = True, oid=rfc5480.id_dsa) -> bytes:
    """Build a DSA ``SubjectPublicKeyInfo`` from raw numbers."""
    spki = rfc5280.SubjectPublicKeyInfo()
    spki["algorithm"]["algorithm"] = oid
    if with_params:
        spki["algorithm"]["parameters"] = _dss_params(p, q, g)
    spki["subjectPublicKey"] = univ.BitString.fromOctetString(encode_to_der(rfc3279.DSAPublicKey(y)))
    return encode_to_der(spki)


def _pkcs8(p: int, q: int, g: int, x: int, y: int | None = None, with_params: bool = True, oid=rfc5480.id_dsa) -> bytes:
    """Build a DSA PKCS#8 ``OneAsymmetricKey`` (version 2 when ``y`` is given)."""
    oak = rfc5958.OneAsymmetricKey()
    oak["version"] = 1 if y is not None else 0
    oak["privateKeyAlgorithm"]["algorithm"] = oid
    if with_params:
        oak["privateKeyAlgorithm"]["parameters"] = _dss_params(p, q, g)
    oak["privateKey"] = univ.OctetString(encode_to_der(univ.Integer(x)))
    if y is not None:
        oak["publicKey"] = univ.BitString.fromOctetString(encode_to_der(rfc3279.DSAPublicKey(y))).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1)
        )
    return encode_to_der(oak)


class TestFixtureLoad(unittest.TestCase):
    """The bundled keys must load as-is."""

    def test_load_private_key(self):
        """GIVEN the cryptography-written PKCS#8 PEM / WHEN loaded / THEN a 2048-bit wrapper key."""
        key = _fixture_key()
        self.assertIsInstance(key, DSAPrivateKey)
        self.assertEqual(key.key_size, 2048)
        self.assertEqual(key.public_key().q.bit_length(), 256)

    def test_load_openssl_public_key(self):
        """GIVEN an OpenSSL-written SPKI PEM / WHEN loaded / THEN equals the private key's public key."""
        pub = DSAPublicKey.load(_read("public-key-dsa-2048.pem"))
        self.assertEqual(pub, _fixture_key().public_key())

    def test_load_private_key_from_file(self):
        """GIVEN the fixture path / WHEN loaded via keyutils / THEN the DSA branch is taken."""
        key = load_private_key_from_file(FIXTURE, password=None)
        self.assertIsInstance(key, DSAPrivateKey)
        self.assertEqual(key.x, _fixture_key().x)

    def test_load_encrypted_private_key_from_file(self):
        """GIVEN a saved, encrypted PEM / WHEN loaded via keyutils' default password / THEN same key."""
        key = _fixture_key()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "dsa.enc.pem")
            with open(path, "wb") as fh:
                fh.write(
                    key.private_bytes(
                        Encoding.PEM, PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"11111")
                    )
                )
            loaded = load_private_key_from_file(path)  # default password "11111"
        self.assertIsInstance(loaded, DSAPrivateKey)
        self.assertEqual(loaded, key)

    def test_load_public_key_from_file(self):
        """GIVEN SPKI PEM files, one from OpenSSL / WHEN loaded via keyutils / THEN equal to the fixture's key."""
        pub = _fixture_key().public_key()
        self.assertEqual(load_public_key_from_file(os.path.join(KEY_DIR, "public-key-dsa-2048.pem")), pub)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "dsa.pub.pem")
            with open(path, "wb") as fh:
                fh.write(pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            self.assertEqual(load_public_key_from_file(path), pub)

    def test_get_key_name(self):
        """GIVEN the wrapper key / WHEN named / THEN resolves to ``dsa`` via the class-name mapping."""
        key = _fixture_key()
        self.assertEqual(get_key_name(key), "dsa")
        self.assertEqual(get_key_name(key.public_key()), "dsa")


class TestSignVerify(unittest.TestCase):
    """Sign / verify go through pycryptodome and accept both hash spellings."""

    @classmethod
    def setUpClass(cls):
        """Load the fixture key once per class."""
        cls.key = _fixture_key()

    def test_str_hash(self):
        """GIVEN ``"sha256"`` / WHEN signing and verifying / THEN verify passes."""
        sig = self.key.sign(DATA, "sha256")
        self.key.public_key().verify(sig, DATA, "sha256")

    def test_hash_algorithm_instance(self):
        """GIVEN ``hashes.SHA256()`` / WHEN signing / THEN the str-named verify accepts it and vice versa."""
        sig = self.key.sign(DATA, hashes.SHA256())
        self.key.public_key().verify(sig, DATA, "sha256")
        self.key.public_key().verify(self.key.sign(DATA), DATA, hashes.SHA256())

    def test_tampered_raises_invalid_signature(self):
        """GIVEN a bit-flipped message / WHEN verifying / THEN cryptography's InvalidSignature."""
        sig = self.key.sign(DATA)
        with self.assertRaises(InvalidSignature):
            self.key.public_key().verify(sig, DATA + b"x")

    def test_compute_dispatch(self):
        """GIVEN sign_data / verify_signature / WHEN given the wrapper / THEN both dispatch to it."""
        sig = sign_data(DATA, self.key)
        verify_signature(self.key.public_key(), sig, DATA)
        with self.assertRaises(InvalidSignature):
            verify_signature(self.key.public_key(), sig, DATA, hash_alg="sha1")  # wrong hash

    def test_sign_with_alg_id_verifies_only_through_key_dispatch(self):
        """
        GIVEN a DSA signature produced using an AlgorithmIdentifier.
        WHEN verifying by key or by AlgorithmIdentifier,
        THEN key-driven verification succeeds and AlgorithmIdentifier-driven verification raises BadAlg.
        """
        alg_id = prepare_sig_alg_id(self.key, "sha256")
        signature = sign_with_alg_id(self.key, alg_id, DATA)
        verify_signature(self.key.public_key(), signature, DATA)
        with self.assertRaises(BadAlg):
            verify_signature_with_alg_id(self.key.public_key(), alg_id, DATA, signature)

    def test_unsupported_hash_rejected(self):
        """GIVEN a hash outside SHA-1 / SHA-2 (SHA-224 to SHA-512) / WHEN verifying / THEN ValueError."""
        sig = self.key.sign(DATA)
        for hash_alg in ("shake128", "md5", hashes.SHA3_256(), hashes.SHA512_256()):
            with self.subTest(hash_alg=hash_alg):
                with self.assertRaises(ValueError):
                    self.key.public_key().verify(sig, DATA, hash_alg)

    def test_verify_accepts_other_hashes(self):
        """GIVEN OpenSSL signatures with SHA-1/224/256/384/512 / WHEN verifying / THEN they verify."""
        pub = self.key.public_key()
        for name in ("sha1", "sha224", "sha256", "sha384", "sha512"):
            with self.subTest(hash_alg=name):
                pub.verify(_read(f"dsa-2048-{name}.sig"), DATA, name)
                verify_signature(pub, _read(f"dsa-2048-{name}.sig"), DATA, hash_alg=name)

    def test_signing_only_sha256(self):
        """GIVEN any hash but SHA-256 / WHEN signing / THEN ValueError."""
        for hash_alg in ("sha1", "sha224", "sha384", "sha512", hashes.SHA384(), "shake128"):
            with self.subTest(hash_alg=hash_alg):
                with self.assertRaises(ValueError):
                    self.key.sign(DATA, hash_alg)
                with self.assertRaises(ValueError):
                    sign_data(DATA, self.key, hash_alg=hash_alg)

    def test_legacy_key_verifies_but_does_not_sign(self):
        """GIVEN a 1024-bit OpenSSL key / WHEN used / THEN its SHA-1 signature verifies but it refuses to sign."""
        key = DSAPrivateKey.load(_read("private-key-dsa-1024.pem"))
        self.assertEqual(key.key_size, 1024)
        key.public_key().verify(_read("dsa-1024-sha1.sig"), DATA, "sha1")
        with self.assertRaises(ValueError):
            key.sign(DATA)

    def test_verify_4096_bit_key(self):
        """GIVEN a 4096-bit OpenSSL key / WHEN verifying its SHA-256 signature / THEN it verifies."""
        pub = DSAPublicKey.load(_read("public-key-dsa-4096.pem"))
        self.assertEqual(pub.key_size, 4096)
        pub.verify(_read("dsa-4096-sha256.sig"), DATA, "sha256")

    def test_verify_small_q_keys(self):
        """GIVEN OpenSSL keys with a 160-bit q (1024 and 2048 bits) and a 224-bit q / WHEN verifying / THEN they verify."""
        pub = DSAPublicKey.load(_read("public-key-dsa-1024.pem"))
        self.assertEqual((pub.key_size, pub.q.bit_length()), (1024, 160))
        pub.verify(_read("dsa-1024-sha1.sig"), DATA, "sha1")
        pub = DSAPublicKey.load(_read("public-key-dsa-2048-q224.pem"))
        self.assertEqual((pub.key_size, pub.q.bit_length()), (2048, 224))
        pub.verify(_read("dsa-2048-q224-sha224.sig"), DATA, "sha224")
        # The (L, N) pair 2048/160 is not one FIPS 186 lists, and OpenSSL still makes and checks such keys.
        pub = DSAPublicKey.load(_read("public-key-dsa-2048-q160.pem"))
        self.assertEqual((pub.key_size, pub.q.bit_length()), (2048, 160))
        pub.verify(_read("dsa-2048-q160-sha1.sig"), DATA, "sha1")

    def test_q_of_another_size_cannot_verify(self):
        """GIVEN a valid signature under a key whose q has 159, 192, 257 or 512 bits / WHEN verifying / THEN refused."""
        for q_bits in (159, 192, 257, 512):
            p, q, g, y, x = _dsa_numbers(q_bits, 1100)
            self.assertEqual(q.bit_length(), q_bits)
            private = DSA.construct((y, g, p, q, x))
            sig = DSS.new(private, "deterministic-rfc6979", encoding="der").sign(SHA256.new(DATA))
            with self.subTest(q_bits=q_bits):
                # The control: the signature is good for pycryptodome itself, so only the size rule can refuse it.
                DSS.new(private.public_key(), "deterministic-rfc6979", encoding="der").verify(SHA256.new(DATA), sig)
                with self.assertRaises(InvalidSignature):
                    DSAPublicKey.load(_spki(p, q, g, y)).verify(sig, DATA)

    def test_p_below_1024_bits_cannot_verify(self):
        """GIVEN a valid signature under a key whose p has 512 or 1023 bits / WHEN verifying / THEN InvalidSignature."""
        # The 512-bit key's domain parameters come from OpenSSL (which refuses to make a key of that size), x, y and
        # the SHA-1 signature from pycryptodome; the OpenSSL CLI verifies the signature under the public key.
        pub = DSAPublicKey.load(_read("public-key-dsa-512.pem"))
        self.assertEqual((pub.key_size, pub.q.bit_length()), (512, 160))
        sig = _read("dsa-512-sha1.sig")
        # The control: the signature is good for pycryptodome itself, so only the size rule can refuse it.
        DSS.new(DSA.import_key(_read("public-key-dsa-512.pem")), "deterministic-rfc6979", encoding="der").verify(
            SHA1.new(DATA), sig
        )
        with self.assertRaises(InvalidSignature):
            pub.verify(sig, DATA, "sha1")
        p, q, g, y, x = _dsa_numbers(160, 1023)
        while p.bit_length() != 1023:
            p, q, g, y, x = _dsa_numbers(160, 1023)
        private = DSA.construct((y, g, p, q, x))
        sig = DSS.new(private, "deterministic-rfc6979", encoding="der").sign(SHA256.new(DATA))
        DSS.new(private.public_key(), "deterministic-rfc6979", encoding="der").verify(SHA256.new(DATA), sig)
        with self.assertRaises(InvalidSignature):
            DSAPublicKey.load(_spki(p, q, g, y)).verify(sig, DATA)

    def test_data_must_be_bytes_like(self):
        """GIVEN data that is not bytes-like / WHEN signing or verifying / THEN TypeError, never an empty message."""
        sig = self.key.sign(DATA)
        for data in (None, "keyutils-py dsa wrapper", 5):
            with self.subTest(data=data):
                with self.assertRaises(TypeError):
                    self.key.public_key().verify(sig, data)  # type: ignore[arg-type]
                with self.assertRaises(TypeError):
                    self.key.sign(data)  # type: ignore[arg-type]

    def test_signature_must_be_bytes_like(self):
        """GIVEN a signature as bytearray or memoryview / WHEN verifying / THEN it verifies; None, str and int are a TypeError."""
        pub = self.key.public_key()
        sig = self.key.sign(DATA)
        pub.verify(bytearray(sig), DATA)
        pub.verify(memoryview(sig), DATA)
        for bad in (None, "signature", 5):
            with self.subTest(signature=bad):
                with self.assertRaises(TypeError):
                    pub.verify(bad, DATA)  # type: ignore[arg-type]


class TestSerialization(unittest.TestCase):
    """cryptography-style ``*_bytes`` with DER / PEM / encrypted round-trips."""

    @classmethod
    def setUpClass(cls):
        """Load the fixture key once per class."""
        cls.key = _fixture_key()

    def test_pkcs8_roundtrip(self):
        """GIVEN PKCS#8 DER and PEM / WHEN reloaded / THEN same private value."""
        for enc in (Encoding.DER, Encoding.PEM):
            data = self.key.private_bytes(enc, PrivateFormat.PKCS8, serialization.NoEncryption())
            self.assertEqual(DSAPrivateKey.load(data).x, self.key.x)
        self.assertTrue(self.key.private_bytes().endswith(b"-----END PRIVATE KEY-----\n"))

    def test_traditional_openssl_pem(self):
        """GIVEN TraditionalOpenSSL / WHEN exported / THEN a ``DSA PRIVATE KEY`` block, which is write-only."""
        data = self.key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL)
        self.assertTrue(data.startswith(b"-----BEGIN DSA PRIVATE KEY-----"))
        with self.assertRaises(InvalidKeyData):
            DSAPrivateKey.load(data)

    def test_encrypted_pem_roundtrip(self):
        """GIVEN BestAvailableEncryption / WHEN reloaded with the password / THEN same key."""
        data = self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw"))
        self.assertTrue(data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertEqual(DSAPrivateKey.load(data, password=b"pw").x, self.key.x)
        with self.assertRaises(InvalidKeyData):
            DSAPrivateKey.load(data)  # no password
        with self.assertRaises(InvalidKeyData):
            DSAPrivateKey.load(data, password=b"wrong")
        with self.assertRaises(ValueError):
            self.key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw"))

    def test_unknown_encryption_fails_closed(self):
        """GIVEN an unsupported encryption object / WHEN serialising / THEN ValueError, never plaintext."""

        class _Other(serialization.KeySerializationEncryption):
            pass

        for encoding in (Encoding.PEM, Encoding.DER):
            with self.assertRaises(ValueError):
                self.key.private_bytes(encoding, PrivateFormat.PKCS8, _Other())

    def test_spki_roundtrip(self):
        """GIVEN SPKI DER and PEM / WHEN reloaded / THEN equal and carries id-dsa."""
        pub = self.key.public_key()
        der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(DSAPublicKey.load(der), pub)
        self.assertEqual(DSAPublicKey.load(pub.public_bytes(Encoding.PEM)), pub)
        self.assertTrue(pub.public_bytes().endswith(b"-----END PUBLIC KEY-----\n"))  # cryptography's trailing newline
        spki, _ = try_decode_pyasn1(der, rfc5280.SubjectPublicKeyInfo())
        self.assertEqual(spki["algorithm"]["algorithm"], rfc5480.id_dsa)

    def test_unsupported_encoding_or_format(self):
        """GIVEN an unsupported encoding or format / WHEN serialising the public key / THEN ValueError."""
        pub = self.key.public_key()
        with self.assertRaises(ValueError):
            pub.public_bytes(Encoding.OpenSSH)
        with self.assertRaises(ValueError):
            pub.public_bytes(Encoding.PEM, PublicFormat.PKCS1)

    def test_equality(self):
        """GIVEN a reloaded copy and another key / WHEN compared / THEN only the copy is equal, with the same hash."""
        pub = self.key.public_key()
        other = DSAPublicKey.load(_read("public-key-dsa-4096.pem"))
        copy = DSAPublicKey.load(pub.public_bytes())
        self.assertEqual((pub, hash(pub)), (copy, hash(copy)))
        self.assertNotEqual(pub, other)
        self.assertNotEqual(pub, pub.public_bytes())

    def test_private_key_hash_leaves_out_the_private_value(self):
        """GIVEN a private key and a reloaded copy / WHEN hashed / THEN equal keys hash alike, as their public key does."""
        copy = DSAPrivateKey.load(self.key.private_bytes())
        self.assertEqual(self.key, copy)
        self.assertEqual(hash(self.key), hash(copy))
        self.assertEqual(hash(self.key), hash(self.key.public_key()))  # an int hash of x would reveal x modulo 2**61 - 1

    def test_wrong_kind_of_pycryptodome_key_refused(self):
        """GIVEN a private key for DSAPublicKey or a public key for DSAPrivateKey / WHEN wrapped / THEN ValueError."""
        private = DSA.construct((pow(4, 3, 23), 4, 23, 11, 3))
        with self.assertRaises(ValueError):
            DSAPublicKey(private)  # public_bytes would otherwise export the private key
        with self.assertRaises(ValueError):
            DSAPrivateKey(private.public_key())

    def test_public_cannot_masquerade_as_private(self):
        """GIVEN a public PEM / WHEN loaded as private / THEN InvalidKeyData."""
        with self.assertRaises(InvalidKeyData):
            DSAPrivateKey.load(self.key.public_key().public_bytes())


class TestMalformed(unittest.TestCase):
    """Untrusted key bytes must fail with ``InvalidKeyData`` and nothing else."""

    @classmethod
    def setUpClass(cls):
        """Collect the numbers of the fixture key once."""
        key = _fixture_key()
        pub = key.public_key()
        cls.p, cls.q, cls.g, cls.y, cls.x = pub.p, pub.q, pub.g, pub.y, key.x
        cls.spki = _spki(cls.p, cls.q, cls.g, cls.y)
        cls.pkcs8 = _pkcs8(cls.p, cls.q, cls.g, cls.x)

    def test_builders_make_loadable_keys(self):
        """GIVEN the test builders / WHEN fed the fixture numbers / THEN the keys load (builders are sound)."""
        self.assertEqual(DSAPublicKey.load(self.spki), _fixture_key().public_key())
        self.assertEqual(DSAPrivateKey.load(self.pkcs8).x, self.x)
        self.assertEqual(DSAPrivateKey.load(_pkcs8(self.p, self.q, self.g, self.x, self.y)).x, self.x)

    def test_malformed_input_is_invalid_key_data(self):
        """GIVEN broken or inconsistent key bytes / WHEN loaded as public or private key / THEN InvalidKeyData."""
        ec_spki = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )
        cases = {
            "empty": b"",
            "truncated header": b"\x30\x03\x02\x01",
            "truncated spki": self.spki[:-5],
            "trailing data": self.spki + b"\x00",
            "bad pem body": b"-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----\n",
            "p is zero": _spki(0, self.q, self.g, self.y),
            "p is negative": _spki(-23, self.q, self.g, self.y),
            "q is zero": _spki(self.p, 0, self.g, self.y),
            "q is zero (private)": _pkcs8(self.p, 0, self.g, self.x),
            "y is one": _spki(self.p, self.q, self.g, 1),
            "y is p - 1 (outside the subgroup)": _spki(self.p, self.q, self.g, self.p - 1),
            "y is p - 1 (order 2)": _spki(23, 2, 22, 22),
            "y outside the subgroup": _spki(self.p, self.q, self.g, 2),
            "wrong algorithm, valid Dss-Parms": _spki(
                self.p, self.q, self.g, self.y, oid=rfc5480.id_dsa_with_sha256
            ),
            "wrong algorithm, valid Dss-Parms (private)": _pkcs8(
                self.p, self.q, self.g, self.x, oid=rfc5480.id_dsa_with_sha256
            ),
            "not a dsa key": ec_spki,
            "x equals q": _pkcs8(self.p, self.q, self.g, self.q),
            "public value does not match": _pkcs8(self.p, self.q, self.g, self.x, self.y + 1),
        }
        for name, data in cases.items():
            for loader in (DSAPublicKey.load, DSAPrivateKey.load):
                with self.subTest(case=name, loader=loader.__qualname__):
                    with self.assertRaises(InvalidKeyData):
                        loader(data)

    def test_pem_must_be_one_block_with_the_right_label(self):
        """GIVEN PEM with another label, mismatched lines, extra data or non-base64 text / WHEN loaded / THEN InvalidKeyData."""
        pem = _read("public-key-dsa-1024.pem")  # its base64 ends in a "=" padding character
        self.assertEqual(DSAPublicKey.load(pem), DSAPublicKey.load(pem.replace(b"\n", b"\r\n")))
        cases = {
            "wrong BEGIN label": pem.replace(b"BEGIN PUBLIC KEY", b"BEGIN PRIVATE KEY"),
            "wrong END label": pem.replace(b"END PUBLIC KEY", b"END PRIVATE KEY"),
            "second block appended": pem + pem,
            "data after the padding": pem.replace(b"=\n-----END", b"=AAAA\n-----END"),
            "non-base64 character in the body": pem.replace(b"\n", b"\n!\n", 1),
            "text after END": pem + b"trailing\n",
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(InvalidKeyData):
                    DSAPublicKey.load(data)

    def test_private_pem_must_be_one_block_with_the_right_label(self):
        """GIVEN plain or encrypted PEM with another label, extra data or non-base64 text / WHEN loaded / THEN InvalidKeyData."""
        plain = _read("private-key-dsa-2048.pem")
        encrypted = _fixture_key().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")
        )
        for name, pem, password, label in (
            ("plain", plain, None, b"PRIVATE KEY"),
            ("encrypted", encrypted, b"pw", b"ENCRYPTED PRIVATE KEY"),
        ):
            self.assertEqual(DSAPrivateKey.load(pem, password=password).x, self.x)
            cases = {
                "wrong BEGIN label": pem.replace(b"BEGIN " + label, b"BEGIN PUBLIC KEY"),
                "wrong END label": pem.replace(b"END " + label, b"END PUBLIC KEY"),
                "second block appended": pem + pem,
                "block of the other kind first": (encrypted if name == "plain" else plain) + pem,
                "non-base64 character in the body": pem.replace(b"\n", b"\n!\n", 1),
                "text after END": pem + b"trailing\n",
            }
            for case, data in cases.items():
                with self.subTest(kind=name, case=case):
                    with self.assertRaises(InvalidKeyData):
                        DSAPrivateKey.load(data, password=password)
        with self.assertRaises(InvalidKeyData):  # an encrypted block needs the password, a plain one must not get one
            DSAPrivateKey.load(encrypted)
        with self.assertRaises(InvalidKeyData):
            DSAPrivateKey.load(plain, password=b"pw")

    def test_encrypted_der_loads_with_password(self):
        """GIVEN an encrypted PKCS#8 in DER form / WHEN loaded with the password / THEN the same key."""
        pem = _fixture_key().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")
        )
        der = decode_pem_string(pem)
        self.assertEqual(DSAPrivateKey.load(der, password=b"pw").x, self.x)
        with self.assertRaises(InvalidKeyData):
            DSAPrivateKey.load(der, password=b"wrong")

    def test_absent_parameters_refused(self):
        """GIVEN an id-dsa SPKI or PKCS#8 without domain parameters / WHEN loaded / THEN InvalidKeyData saying so."""
        with self.assertRaisesRegex(InvalidKeyData, "absent"):
            DSAPublicKey.load(_spki(self.p, self.q, self.g, self.y, with_params=False))
        with self.assertRaisesRegex(InvalidKeyData, "absent"):
            DSAPrivateKey.load(_pkcs8(self.p, self.q, self.g, self.x, with_params=False))

    def test_non_bytes_input_is_invalid_key_data(self):
        """GIVEN None, str or int instead of bytes / WHEN loaded / THEN InvalidKeyData."""
        for data in (None, "-----BEGIN PUBLIC KEY-----", 5, 2**40):  # an int must be refused before any allocation
            for loader in (DSAPublicKey.load, DSAPrivateKey.load):
                with self.subTest(data=data, loader=loader.__qualname__):
                    with self.assertRaises(InvalidKeyData):
                        loader(data)  # type: ignore[arg-type]

    def test_hash_name_must_be_a_string(self):
        """GIVEN hash_alg None / WHEN signing or verifying / THEN ValueError, not AttributeError."""
        key = _fixture_key()
        with self.assertRaises(ValueError):
            key.sign(DATA, None)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            key.public_key().verify(b"\x30\x00", DATA, None)  # type: ignore[arg-type]

    def test_toy_key_cannot_verify(self):
        """GIVEN a loaded 5-bit key (q = 11) / WHEN any (r, s) is verified / THEN InvalidSignature, never a forgery."""
        pub = DSAPublicKey.load(_spki(23, 11, 4, pow(4, 3, 23)))
        for r in range(1, 11):
            for s in range(1, 11):
                dss_sig = rfc3279.Dss_Sig_Value()
                dss_sig["r"] = r
                dss_sig["s"] = s
                sig = encode_to_der(dss_sig)
                with self.subTest(r=r, s=s):
                    with self.assertRaises(InvalidSignature):
                        pub.verify(sig, DATA)

    def test_oversized_component_refused(self):
        """GIVEN a p, q, g, y or x of 4097 bits / WHEN loaded / THEN the size limit refuses it first."""
        # x is bounded too: pow(g, x, p) would otherwise run for seconds on a 122 KiB file.
        big = 2**MAX_DSA_KEY_BITS + 1
        for name, loader, data in (
            ("p", DSAPublicKey.load, _spki(big, self.q, self.g, self.y)),
            ("q", DSAPublicKey.load, _spki(self.p, big, self.g, self.y)),
            ("g", DSAPublicKey.load, _spki(self.p, self.q, big, self.y)),
            ("y", DSAPublicKey.load, _spki(self.p, self.q, self.g, big)),
            ("x", DSAPrivateKey.load, _pkcs8(self.p, self.q, self.g, big)),
        ):
            with self.subTest(component=name):
                with self.assertRaisesRegex(InvalidKeyData, "larger than 4096 bits"):
                    loader(data)

    def test_huge_prime_refused_fast(self):
        """GIVEN a huge prime as p or q / WHEN loaded / THEN InvalidKeyData before the slow primality test."""
        huge = 2**19937 - 1  # a Mersenne prime: pycryptodome's Miller-Rabin would run for many seconds
        for name, numbers in (("p", (huge, self.q, self.g, self.y)), ("q", (self.p, huge, self.g, self.y))):
            with self.subTest(component=name):
                start = time.monotonic()
                with self.assertRaisesRegex(InvalidKeyData, "larger than 4096 bits"):
                    DSAPublicKey.load(_spki(*numbers))
                self.assertLess(time.monotonic() - start, 0.5)

    def test_unchecked_pycryptodome_key_refused(self):
        """GIVEN a weak y or a 4097-bit component in a pycryptodome key / WHEN wrapped / THEN InvalidKeyData."""
        for y in (1, self.p - 1, 2):
            with self.subTest(y=y):
                with self.assertRaises(InvalidKeyData):
                    DSAPublicKey(DSA.construct((y, self.g, self.p, self.q), consistency_check=False))
                with self.assertRaises(InvalidKeyData):
                    DSAPrivateKey(DSA.construct((y, self.g, self.p, self.q, 5), consistency_check=False))
        # A private value that is out of range or does not belong to y is refused as well.
        for x in (self.x + 1, self.q + self.x):
            with self.subTest(x=x):
                with self.assertRaisesRegex(InvalidKeyData, "private value"):
                    DSAPrivateKey(DSA.construct((self.y, self.g, self.p, self.q, x), consistency_check=False))
        big = 2**MAX_DSA_KEY_BITS + 1
        for name, numbers in (
            ("p", (2, 2, big, 3)),
            ("q", (2, 2, 23, big)),
            ("g", (2, big, 23, 3)),
            ("y", (big, 2, 23, 3)),
        ):
            with self.subTest(component=name):
                with self.assertRaisesRegex(InvalidKeyData, "larger than 4096 bits"):
                    DSAPublicKey(DSA.construct(numbers, consistency_check=False))
                with self.assertRaisesRegex(InvalidKeyData, "larger than 4096 bits"):
                    DSAPrivateKey(DSA.construct((*numbers, 2), consistency_check=False))


def _tamper_pbkdf2(pem: bytes, iterations=None, key_length=None) -> bytes:
    """Rewrite the PBKDF2 parameters inside a PBES2 ``ENCRYPTED PRIVATE KEY`` PEM."""
    enc_pki, _ = try_decode_pyasn1(decode_pem_string(pem), rfc5208.EncryptedPrivateKeyInfo())
    pbes2, _ = try_decode_pyasn1(enc_pki["encryptionAlgorithm"]["parameters"], rfc8018.PBES2_params())
    kdf = pbes2["keyDerivationFunc"]
    params, _ = try_decode_pyasn1(kdf["parameters"], rfc8018.PBKDF2_params())
    if iterations is not None:
        params["iterationCount"] = iterations
    if key_length is not None:
        params["keyLength"] = key_length
    kdf["parameters"] = univ.Any(encode_to_der(params))
    enc_pki["encryptionAlgorithm"]["parameters"] = univ.Any(encode_to_der(pbes2))
    body = base64.encodebytes(encode_to_der(enc_pki)).decode("ascii")
    return f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}-----END ENCRYPTED PRIVATE KEY-----\n".encode("ascii")


class TestPbkdf2Limits(unittest.TestCase):
    """Untrusted PBKDF2 parameters must be rejected before any key derivation runs."""

    @classmethod
    def setUpClass(cls):
        """Encrypt the fixture key once."""
        cls.enc = _fixture_key().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")
        )

    def test_untampered_file_loads(self):
        """GIVEN the unmodified encrypted PEM / WHEN loaded / THEN it loads (the helper is sound)."""
        self.assertEqual(DSAPrivateKey.load(_tamper_pbkdf2(self.enc), password=b"pw").x, _fixture_key().x)

    def test_dsa_load_uses_same_limits(self):
        """GIVEN a tampered encrypted DSA PEM / WHEN loaded with a password / THEN InvalidKeyData."""
        bad = _tamper_pbkdf2(self.enc, iterations=MAX_PBKDF2_ITERATIONS + 1)
        with self.assertRaisesRegex(InvalidKeyData, "iteration count"):
            DSAPrivateKey.load(bad, password=b"pw")
        bad = _tamper_pbkdf2(self.enc, key_length=16)
        with self.assertRaisesRegex(InvalidKeyData, "keyLength"):
            DSAPrivateKey.load(bad, password=b"pw")


class TestGenerate(unittest.TestCase):
    """Generation goes through pycryptodome and offers only 2048 and 3072 bits."""

    def test_generate_sizes(self):
        """GIVEN 2048 and 3072 bits / WHEN generating / THEN N is 224 and 256 and the key signs."""
        for bits, q_bits in ((2048, 224), (3072, 256)):
            with self.subTest(bits=bits):
                key = DSAPrivateKey.generate(bits)
                self.assertEqual(key.key_size, bits)
                self.assertEqual(key.public_key().q.bit_length(), q_bits)
                key.public_key().verify(key.sign(DATA), DATA)

    def test_unsupported_size(self):
        """GIVEN 1024, 1536 or 4096 bits / WHEN generating / THEN ValueError."""
        for bits in (1024, 1536, 4096):
            with self.subTest(bits=bits):
                with self.assertRaises(ValueError):
                    DSAPrivateKey.generate(bits)


class TestGenerateKeyBasedOnAlgId(unittest.TestCase):
    """Generating a key from an AlgorithmIdentifier covers DSA."""

    def test_id_dsa_without_parameters(self):
        """GIVEN id-dsa without parameters / WHEN generating / THEN a fresh 2048-bit DSAPrivateKey each time."""
        first = generate_key_based_on_alg_id(prepare_alg_id(rfc5480.id_dsa))
        second = generate_key_based_on_alg_id(prepare_alg_id(rfc5480.id_dsa))
        self.assertIsInstance(first, DSAPrivateKey)
        self.assertEqual(first.key_size, 2048)
        self.assertNotEqual(first, second)

    def test_id_dsa_with_sha256(self):
        """GIVEN id-dsa-with-sha256 / WHEN generating / THEN a DSAPrivateKey."""
        key = generate_key_based_on_alg_id(prepare_alg_id(rfc5480.id_dsa_with_sha256))
        self.assertIsInstance(key, DSAPrivateKey)

    def test_id_dsa_with_parameters_refused(self):
        """GIVEN id-dsa with domain parameters / WHEN generating / THEN BadAlg, the parameters are not ignored."""
        key = _fixture_key().public_key()
        params = _dss_params(key.p, key.q, key.g)
        with self.assertRaisesRegex(BadAlg, "domain parameters"):
            generate_key_based_on_alg_id(prepare_alg_id(rfc5480.id_dsa, value=params))

    def test_id_dsa_with_sha256_with_parameters_refused(self):
        """GIVEN id-dsa-with-sha256 carrying parameters / WHEN generating / THEN BadAlg."""
        key = _fixture_key().public_key()
        params = _dss_params(key.p, key.q, key.g)
        with self.assertRaises(BadAlg):
            generate_key_based_on_alg_id(prepare_alg_id(rfc5480.id_dsa_with_sha256, value=params))

    def test_other_dsa_signature_oid_refused(self):
        """GIVEN id-dsa-with-sha1 / WHEN generating / THEN BadAlg as before."""
        with self.assertRaises(BadAlg):
            generate_key_based_on_alg_id(prepare_alg_id(rfc3279.id_dsa_with_sha1))


class TestSaveKey(unittest.TestCase):
    """save_key writes a DSA private key that load_private_key_from_file reads back."""

    def setUp(self):
        """Use the fixture key and a scratch directory."""
        self.key = _fixture_key()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "dsa.pem")

    def _header(self) -> str:
        with open(self.path, encoding="ascii") as fh:
            return fh.readline().strip()

    def test_roundtrip_encrypted(self):
        """GIVEN a DSA key and a password / WHEN saved and loaded / THEN an equal key, in an encrypted file."""
        save_key(self.key, self.path, password="secret")
        self.assertEqual(self._header(), "-----BEGIN ENCRYPTED PRIVATE KEY-----")
        loaded = load_private_key_from_file(self.path, password="secret")
        self.assertIsInstance(loaded, DSAPrivateKey)
        self.assertEqual(loaded, self.key)
        self.assertEqual(loaded.public_key(), self.key.public_key())

    def test_roundtrip_default_password(self):
        """GIVEN a DSA key saved with the default password / WHEN loaded with the default / THEN an equal key."""
        save_key(self.key, self.path)
        self.assertEqual(self._header(), "-----BEGIN ENCRYPTED PRIVATE KEY-----")
        self.assertEqual(load_private_key_from_file(self.path), self.key)

    def test_roundtrip_plain(self):
        """GIVEN a DSA key and no password / WHEN saved and loaded / THEN an equal key, in a plain file."""
        save_key(self.key, self.path, password=None)
        self.assertEqual(self._header(), "-----BEGIN PRIVATE KEY-----")
        loaded = load_private_key_from_file(self.path, password=None)
        self.assertEqual(loaded, self.key)
        self.assertEqual(loaded.public_key(), self.key.public_key())

    def test_empty_password_is_plain(self):
        """GIVEN an empty password / WHEN saved / THEN the file is plain, as for the other key types."""
        save_key(self.key, self.path, password="")
        self.assertEqual(self._header(), "-----BEGIN PRIVATE KEY-----")

    def test_encrypted_file_needs_the_password(self):
        """GIVEN an encrypted file / WHEN loaded without or with a wrong password / THEN it raises."""
        save_key(self.key, self.path, password="secret")
        with self.assertRaises(ValueError):
            load_private_key_from_file(self.path, password=None)
        # A wrong password fails on the padding, or (in 1 of 256 cases) later on the decoded structure.
        with self.assertRaises((ValueError, InvalidKeyData, BadAsn1Data)):
            load_private_key_from_file(self.path, password="wrong")

    def test_save_type_is_ignored(self):
        """GIVEN any save_type / WHEN saving a DSA key / THEN the key still loads back equal."""
        save_key(self.key, self.path, password=None, save_type="raw")
        self.assertEqual(load_private_key_from_file(self.path, password=None), self.key)

    def test_rsa_key_still_not_saved(self):
        """GIVEN an RSA key / WHEN saved / THEN NotImplementedError and no file."""
        with self.assertRaises(NotImplementedError):
            save_key(rsa.generate_private_key(public_exponent=65537, key_size=2048), self.path)
        self.assertFalse(os.path.exists(self.path))


def _write_pem(directory: str, name: str, der: bytes, label: str) -> str:
    """Write ``der`` as a PEM file with the block ``label`` and return its path."""
    path = os.path.join(directory, name)
    with open(path, "w", encoding="ascii") as fh:
        fh.write(f"-----BEGIN {label}-----\n{base64.encodebytes(der).decode('ascii')}-----END {label}-----\n")
    return path


class TestLoadCraftedFiles(unittest.TestCase):
    """The file loaders hand DSA keys to the factory, which applies the PKCS#8 version rules and refuses other keys."""

    @classmethod
    def setUpClass(cls):
        """Collect the numbers of the fixture key once."""
        key = _fixture_key()
        pub = key.public_key()
        cls.p, cls.q, cls.g, cls.y, cls.x = pub.p, pub.q, pub.g, pub.y, key.x

    def _load_private(self, y: int | None = None, version: int | None = None) -> DSAPrivateKey:
        """Load a PKCS#8 file of the fixture key with public value ``y`` and, if given, a replaced version."""
        one_asym_key, _ = try_decode_pyasn1(_pkcs8(self.p, self.q, self.g, self.x, y), rfc5958.OneAsymmetricKey())
        if version is not None:
            one_asym_key["version"] = version
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_pem(tmp, "dsa.pem", encode_to_der(one_asym_key), "PRIVATE KEY")
            return load_private_key_from_file(path, password=None)

    def test_load_private_key_with_matching_public_key(self):
        """GIVEN a version 1 PKCS#8 file with the matching public key / WHEN loaded / THEN the fixture key."""
        key = self._load_private(self.y)
        self.assertIsInstance(key, DSAPrivateKey)
        self.assertEqual(key.x, self.x)
        self.assertEqual(key.public_key(), _fixture_key().public_key())

    def test_load_private_key_with_other_public_key_refused(self):
        """GIVEN a version 1 PKCS#8 file with another public key / WHEN loaded / THEN InvalidKeyData."""
        with self.assertRaisesRegex(InvalidKeyData, "does not match"):
            self._load_private(self.y + 1)

    def test_pkcs8_version_rules(self):
        """GIVEN version 2, or version 0 with a public key / WHEN loaded / THEN InvalidKeyData."""
        for name, y, version in (("version 2", None, 2), ("public key in version 0", self.y, 0)):
            with self.subTest(case=name):
                with self.assertRaisesRegex(InvalidKeyData, "PKCS#8 version"):
                    self._load_private(y, version)

    def test_other_traditional_keys_not_implemented(self):
        """GIVEN RSA and EC key files / WHEN loaded as private and public key / THEN NotImplementedError."""
        for key in (rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1())):
            private_der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, serialization.NoEncryption())
            public_der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            with self.subTest(key=type(key).__name__), tempfile.TemporaryDirectory() as tmp:
                private_path = _write_pem(tmp, "key.pem", private_der, "PRIVATE KEY")
                public_path = _write_pem(tmp, "key.pub.pem", public_der, "PUBLIC KEY")
                with self.assertRaisesRegex(NotImplementedError, "Other traditional keys"):
                    load_private_key_from_file(private_path, password=None)
                with self.assertRaisesRegex(NotImplementedError, "Other traditional keys"):
                    load_public_key_from_file(public_path)


class TestWiring(unittest.TestCase):
    """The exposed API handles the wrapper without touching cryptography's deprecated DSA support."""

    @classmethod
    def setUpClass(cls):
        """Load the fixture key and build a certificate shell that carries its SPKI."""
        cls.key = _fixture_key()
        cls.spki_der = encode_to_der(prepare_spki(cls.key))
        spki, _ = try_decode_pyasn1(cls.spki_der, rfc5280.SubjectPublicKeyInfo())
        cls.cert = rfc9480.CMPCertificate()
        cls.cert["tbsCertificate"]["subjectPublicKeyInfo"] = spki

    def test_prepare_spki(self):
        """GIVEN a DSA private key / WHEN building its SPKI / THEN id-dsa with parameters and the same public key."""
        spki = prepare_spki(self.key)
        self.assertEqual(spki["algorithm"]["algorithm"], rfc5480.id_dsa)
        self.assertTrue(spki["algorithm"]["parameters"].isValue)
        self.assertEqual(DSAPublicKey.load(encode_to_der(spki)), self.key.public_key())

    def test_compute_ecdh_rejects_dsa_certificate(self):
        """GIVEN a certificate with a DSA key / WHEN used for ECDH / THEN ValueError naming ECDH."""
        with self.assertRaisesRegex(ValueError, "ECDH"):
            compute_ecdh(ec.generate_private_key(ec.SECP256R1()), self.cert)

    def test_compute_ecdh_checks_dsa_certificate_key_with_the_wrapper(self):
        """GIVEN a certificate whose DSA key is invalid (y = p) / WHEN used for ECDH / THEN InvalidKeyData."""
        pub = self.key.public_key()
        spki, _ = try_decode_pyasn1(_spki(pub.p, pub.q, pub.g, pub.p), rfc5280.SubjectPublicKeyInfo())
        cert = rfc9480.CMPCertificate()
        cert["tbsCertificate"]["subjectPublicKeyInfo"] = spki
        with self.assertRaises(InvalidKeyData):
            compute_ecdh(ec.generate_private_key(ec.SECP256R1()), cert)

    def test_dsa_paths_emit_no_cryptography_deprecation_warning(self):
        """
        GIVEN DSA deprecation warnings configured as errors.
        WHEN exercising the public DSA API,
        THEN no DSA deprecation warning is raised.
        """
        sig = _read("dsa-2048-sha256.sig")
        with tempfile.TemporaryDirectory() as tmp:
            priv_path = os.path.join(tmp, "dsa.pem")
            pub_path = os.path.join(tmp, "dsa.pub.pem")
            with open(priv_path, "wb") as fh:
                fh.write(self.key.private_bytes())
            with open(pub_path, "wb") as fh:
                fh.write(self.key.public_key().public_bytes())
            with warnings.catch_warnings():
                warnings.filterwarnings("error", message="DSA", category=CryptographyDeprecationWarning)
                key = load_private_key_from_file(priv_path, password=None)
                pub = load_public_key_from_file(pub_path)
                verify_signature(pub, sig, DATA)
                verify_signature(pub, sign_data(DATA, key), DATA)
                prepare_spki(key)
                get_key_name(key)
                estimate_key_security_strength(pub)
                alg_id = prepare_sig_alg_id(key, "sha256")
                verify_signature(pub, sign_with_alg_id(key, alg_id, DATA), DATA)
                with self.assertRaises(BadAlg):
                    verify_signature_with_alg_id(pub, alg_id, DATA, sig)
                with self.assertRaises(ValueError):
                    compute_ecdh(ec.generate_private_key(ec.SECP256R1()), self.cert)


if __name__ == "__main__":
    unittest.main()

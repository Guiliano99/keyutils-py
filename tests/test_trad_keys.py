# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0

"""Tests for the pycryptodome-backed DSA wrapper in ``keyutils_py.keys.trad_keys``."""

import os
import secrets
import time
import unittest

from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from Crypto.Util import number
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.keys.trad_keys import MAX_DSA_KEY_BITS, DSAPublicKey
from keyutils_py.utils import encode_to_der, try_decode_pyasn1
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc5280, rfc5480

KEY_DIR = os.path.join(KEYS_DIR, "trad_keys")
DATA = b"keyutils-py dsa wrapper"  # the message the OpenSSL signature fixtures were made over


def _read(name: str) -> bytes:
    with open(os.path.join(KEY_DIR, name), "rb") as fh:
        return fh.read()


def _fixture_public_key() -> DSAPublicKey:
    return DSAPublicKey.load(_read("public-key-dsa-2048.pem"))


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


class TestFixtureLoad(unittest.TestCase):
    """The bundled public keys were written by OpenSSL and must load as-is."""

    def test_load_openssl_public_key(self):
        """GIVEN an OpenSSL-written SPKI PEM / WHEN loaded / THEN a 2048-bit wrapper key with a 256-bit q."""
        pub = _fixture_public_key()
        self.assertIsInstance(pub, DSAPublicKey)
        self.assertEqual(pub.key_size, 2048)
        self.assertEqual(pub.q.bit_length(), 256)


class TestVerify(unittest.TestCase):
    """Verification goes through pycryptodome and accepts both hash spellings."""

    def test_verify_openssl_signature(self):
        """GIVEN an OpenSSL SHA-256 signature / WHEN verifying with a str or a cryptography hash / THEN it passes."""
        pub = _fixture_public_key()
        pub.verify(_read("dsa-2048-sha256.sig"), DATA)
        pub.verify(_read("dsa-2048-sha256.sig"), DATA, hashes.SHA256())

    def test_tampered_raises_invalid_signature(self):
        """GIVEN a bit-flipped message / WHEN verifying / THEN cryptography's InvalidSignature."""
        pub = _fixture_public_key()
        with self.assertRaises(InvalidSignature):
            pub.verify(_read("dsa-2048-sha256.sig"), DATA + b"x")

    def test_verify_accepts_other_hashes(self):
        """GIVEN OpenSSL signatures with SHA-1/224/256/384/512 / WHEN verifying / THEN they verify."""
        pub = _fixture_public_key()
        for name in ("sha1", "sha224", "sha256", "sha384", "sha512"):
            with self.subTest(hash_alg=name):
                pub.verify(_read(f"dsa-2048-{name}.sig"), DATA, name)

    def test_unsupported_hash_rejected(self):
        """GIVEN a hash outside SHA-1 / SHA-2 (SHA-224 to SHA-512) / WHEN verifying / THEN ValueError."""
        pub = _fixture_public_key()
        for hash_alg in ("shake128", "md5", hashes.SHA3_256(), hashes.SHA512_256()):
            with self.subTest(hash_alg=hash_alg):
                with self.assertRaises(ValueError):
                    pub.verify(_read("dsa-2048-sha256.sig"), DATA, hash_alg)

    def test_hash_name_must_be_a_string(self):
        """GIVEN hash_alg None / WHEN verifying / THEN ValueError, not AttributeError."""
        pub = _fixture_public_key()
        with self.assertRaises(ValueError):
            pub.verify(b"\x30\x00", DATA, None)  # type: ignore[arg-type]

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
        """GIVEN data that is not bytes-like / WHEN verifying / THEN TypeError, never a check against an empty message."""
        pub = _fixture_public_key()
        for data in (None, "keyutils-py dsa wrapper", 5):
            with self.subTest(data=data):
                with self.assertRaises(TypeError):
                    pub.verify(_read("dsa-2048-sha256.sig"), data)  # type: ignore[arg-type]

    def test_signature_must_be_bytes_like(self):
        """GIVEN a signature as bytearray or memoryview / WHEN verifying / THEN it verifies; None, str and int are a TypeError."""
        pub = _fixture_public_key()
        sig = _read("dsa-2048-sha256.sig")
        pub.verify(bytearray(sig), DATA)
        pub.verify(memoryview(sig), DATA)
        for bad in (None, "signature", 5):
            with self.subTest(signature=bad):
                with self.assertRaises(TypeError):
                    pub.verify(bad, DATA)  # type: ignore[arg-type]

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


class TestSerialization(unittest.TestCase):
    """cryptography-style ``public_bytes`` with DER / PEM round-trips."""

    def test_spki_roundtrip(self):
        """GIVEN SPKI DER and PEM / WHEN reloaded / THEN equal and carries id-dsa."""
        pub = _fixture_public_key()
        der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(DSAPublicKey.load(der), pub)
        self.assertEqual(DSAPublicKey.load(pub.public_bytes(Encoding.PEM)), pub)
        self.assertTrue(pub.public_bytes().endswith(b"-----END PUBLIC KEY-----\n"))  # cryptography's trailing newline
        spki, _ = try_decode_pyasn1(der, rfc5280.SubjectPublicKeyInfo())
        self.assertEqual(spki["algorithm"]["algorithm"], rfc5480.id_dsa)

    def test_unsupported_encoding_or_format(self):
        """GIVEN an unsupported encoding or format / WHEN serialising / THEN ValueError."""
        pub = _fixture_public_key()
        with self.assertRaises(ValueError):
            pub.public_bytes(Encoding.OpenSSH)
        with self.assertRaises(ValueError):
            pub.public_bytes(Encoding.PEM, PublicFormat.PKCS1)

    def test_equality(self):
        """GIVEN two different keys and a reloaded copy / WHEN compared / THEN only the copy is equal, with the same hash."""
        pub = _fixture_public_key()
        other = DSAPublicKey.load(_read("public-key-dsa-4096.pem"))
        copy = DSAPublicKey.load(pub.public_bytes())
        self.assertEqual((pub, hash(pub)), (copy, hash(copy)))
        self.assertNotEqual(pub, other)
        self.assertNotEqual(pub, pub.public_bytes())

    def test_private_pycryptodome_key_refused(self):
        """GIVEN a private pycryptodome key / WHEN wrapped as DSAPublicKey / THEN ValueError, so public_bytes never exports it."""
        with self.assertRaises(ValueError):
            DSAPublicKey(DSA.construct((pow(4, 3, 23), 4, 23, 11, 3)))


class TestMalformed(unittest.TestCase):
    """Untrusted key bytes must fail with ``InvalidKeyData`` and nothing else."""

    @classmethod
    def setUpClass(cls):
        """Collect the numbers of the fixture key once."""
        pub = _fixture_public_key()
        cls.p, cls.q, cls.g, cls.y = pub.p, pub.q, pub.g, pub.y
        cls.spki = _spki(cls.p, cls.q, cls.g, cls.y)

    def test_builder_makes_loadable_key(self):
        """GIVEN the test builder / WHEN fed the fixture numbers / THEN the key loads (the builder is sound)."""
        self.assertEqual(DSAPublicKey.load(self.spki), _fixture_public_key())

    def test_malformed_input_is_invalid_key_data(self):
        """GIVEN broken or inconsistent key bytes / WHEN loaded / THEN InvalidKeyData."""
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
            "y is one": _spki(self.p, self.q, self.g, 1),
            "y is p - 1 (outside the subgroup)": _spki(self.p, self.q, self.g, self.p - 1),
            "y is p - 1 (order 2)": _spki(23, 2, 22, 22),
            "y outside the subgroup": _spki(self.p, self.q, self.g, 2),
            "wrong algorithm, valid Dss-Parms": _spki(
                self.p, self.q, self.g, self.y, oid=rfc5480.id_dsa_with_sha256
            ),
            "not a dsa key": ec_spki,
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(InvalidKeyData):
                    DSAPublicKey.load(data)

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

    def test_absent_parameters_refused(self):
        """GIVEN an id-dsa SPKI without domain parameters / WHEN loaded / THEN InvalidKeyData saying so."""
        with self.assertRaisesRegex(InvalidKeyData, "absent"):
            DSAPublicKey.load(_spki(self.p, self.q, self.g, self.y, with_params=False))

    def test_non_bytes_input_is_invalid_key_data(self):
        """GIVEN None, str or int instead of bytes / WHEN loaded / THEN InvalidKeyData."""
        for data in (None, "-----BEGIN PUBLIC KEY-----", 5, 2**40):  # an int must be refused before any allocation
            with self.subTest(data=data):
                with self.assertRaises(InvalidKeyData):
                    DSAPublicKey.load(data)  # type: ignore[arg-type]

    def test_oversized_component_refused(self):
        """GIVEN a p, q, g or y of 4097 bits / WHEN loaded / THEN the size limit refuses it, before any other check."""
        big = 2**MAX_DSA_KEY_BITS + 1
        for name, numbers in (
            ("p", (big, self.q, self.g, self.y)),
            ("q", (self.p, big, self.g, self.y)),
            ("g", (self.p, self.q, big, self.y)),
            ("y", (self.p, self.q, self.g, big)),
        ):
            with self.subTest(component=name):
                with self.assertRaisesRegex(InvalidKeyData, "larger than 4096 bits"):
                    DSAPublicKey.load(_spki(*numbers))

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
        """GIVEN a pycryptodome key with y = 1, y = p - 1, y outside the subgroup, or a 4097-bit component / WHEN wrapped / THEN InvalidKeyData."""
        for y in (1, self.p - 1, 2):
            with self.subTest(y=y):
                with self.assertRaises(InvalidKeyData):
                    DSAPublicKey(DSA.construct((y, self.g, self.p, self.q), consistency_check=False))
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


if __name__ == "__main__":
    unittest.main()

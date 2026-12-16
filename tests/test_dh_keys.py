# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Finite-field DH public keys held as integers: OpenSSL interop, round trips and input checks."""

import base64
import os
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc5280

from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.keys.trad_keys import DHPublicKey
from keyutils_py.oids import dh_key_agreement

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


def _oversized_numbers() -> tuple:
    """Return ``(p, g, q, y)`` with an 8193-bit modulus and values that are valid apart from the size.

    ``p = 2^8193 - 1`` is odd, ``q = (p - 1) / 2 = 2^8192 - 1`` is divisible by 3 and ``y = 2^2731`` has order 3, so
    ``y^q = 1 mod p`` and, without the size limit, a key built from them would load.
    """
    p = 2**8193 - 1
    return p, 2, (p - 1) // 2, 2**2731


class TestDHKeys(unittest.TestCase):
    """Loading, serialising and validating DH public keys."""

    @classmethod
    def setUpClass(cls):
        cls.dh = DHPublicKey.load(_read("public-key-dh-ffdhe2048.pem"))
        cls.dhx = DHPublicKey.load(_read("public-key-dhx-2048-256.pem"))
        cls.keys = {"dh-ffdhe2048": cls.dh, "dhx-2048-256": cls.dhx}

    def test_reencoding_is_byte_identical(self):
        """
        GIVEN the OpenSSL fixtures.
        WHEN loaded and written as PEM,
        THEN the bytes equal the files.
        """
        for name in FIXTURES:
            with self.subTest(name=name):
                public = _read(f"public-key-{name}.pem")
                key = DHPublicKey.load(public)
                self.assertEqual(key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo), public)

    def test_public_round_trip(self):
        """
        GIVEN both public keys.
        WHEN written and reloaded,
        THEN equal, with the OID that fits q.
        """
        expected = {"dh-ffdhe2048": dh_key_agreement, "dhx-2048-256": rfc3279.dhpublicnumber}
        for name, public in self.keys.items():
            for encoding in (Encoding.DER, Encoding.PEM):
                with self.subTest(name=name, encoding=encoding):
                    data = public.public_bytes(encoding, PublicFormat.SubjectPublicKeyInfo)
                    self.assertEqual(DHPublicKey.load(data), public)
                    der = data if encoding == Encoding.DER else _pem_der(data)
                    spki, _ = decoder.decode(der, rfc5280.SubjectPublicKeyInfo())
                    self.assertEqual(spki["algorithm"]["algorithm"], expected[name])

    def test_unsupported_format_or_encoding(self):
        """
        GIVEN unsupported format or encoding.
        WHEN serialising,
        THEN ValueError.
        """
        with self.assertRaises(ValueError):
            self.dh.public_bytes(Encoding.PEM, PublicFormat.PKCS1)
        with self.assertRaises(ValueError):
            self.dh.public_bytes(Encoding.Raw, PublicFormat.SubjectPublicKeyInfo)

    def test_equality_and_hash(self):
        """
        GIVEN a key and its reload.
        WHEN put in a set,
        THEN one element; a key with another y differs.
        """
        reloaded = DHPublicKey.load(_read("public-key-dh-ffdhe2048.pem"))
        self.assertEqual(len({self.dh, reloaded}), 1)
        self.assertNotEqual(self.dh, self.dhx)
        self.assertNotEqual(self.dh, object())
        p, g, q, y = self.dhx.p, self.dhx.g, self.dhx.q, self.dhx.y
        self.assertNotEqual(DHPublicKey(p, g, y, q), DHPublicKey(p, g, pow(y, 2, p), q))

    def test_equality_and_hash_include_q(self):
        """
        GIVEN a key and the same numbers with a forged q' = (p - 1) / 2.
        WHEN compared,
        THEN they differ.
        """
        p, g, q, y = self.dhx.p, self.dhx.g, self.dhx.q, self.dhx.y
        forged = DHPublicKey(p, g, y, (p - 1) // 2)  # y^q' = 1 as well, so the subgroup check cannot tell
        self.assertNotEqual(forged, self.dhx)
        self.assertEqual(len({forged, self.dhx}), 2)
        self.assertNotEqual(hash(forged), hash(self.dhx))
        self.assertEqual(DHPublicKey(p, g, y, q), self.dhx)

    def test_pem_with_crlf_line_ends_loads(self):
        """
        GIVEN a PEM with CRLF line ends.
        WHEN loaded,
        THEN it equals the key read from the LF file.
        """
        pem = _read("public-key-dh-ffdhe2048.pem")
        self.assertEqual(DHPublicKey.load(pem.replace(b"\n", b"\r\n")), self.dh)

    def test_malformed_input_raises_invalid_key_data(self):
        """
        GIVEN malformed input.
        WHEN loading,
        THEN InvalidKeyData, never another exception.
        """
        public = _read("public-key-dh-ffdhe2048.pem")
        ec_spki = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )
        common = (b"", b"\x30\x00", b"not a key", b"-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----\n")
        samples = {sample[:20].hex(): sample for sample in common}
        samples.update({"truncated": public[:200], "trailing data": _pem_der(public) + b"\x00", "EC SPKI": ec_spki})
        samples.update(_malformed_public())
        for name, sample in samples.items():
            with self.subTest(sample=name), self.assertRaises(InvalidKeyData):
                DHPublicKey.load(sample)

    def test_input_of_the_wrong_type(self):
        """
        GIVEN data of the wrong type.
        WHEN loading,
        THEN InvalidKeyData, not TypeError.
        """
        pem = _read("public-key-dh-ffdhe2048.pem")
        for bad in (None, pem.decode("ascii"), bytearray(pem), memoryview(pem), 7):
            with self.subTest(data=type(bad).__name__), self.assertRaises(InvalidKeyData):
                DHPublicKey.load(bad)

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

    def test_out_of_range_values_without_q(self):
        """
        GIVEN a PKCS #3 key's p.
        WHEN y reaches p - 1 or p, or the modulus is even,
        THEN InvalidKeyData.
        """
        p = self.dh.p
        for bad_y in (p - 1, p):
            with self.subTest(y=bad_y), self.assertRaises(InvalidKeyData):
                DHPublicKey(p, 2, bad_y)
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
        attempts = {
            "constructor": lambda: DHPublicKey(p, g, y, q),
            "load": lambda: DHPublicKey.load(_spki_der(p, g, q, y)),
        }
        for name, attempt in attempts.items():
            with self.subTest(path=name), self.assertRaisesRegex(InvalidKeyData, "at most 8192"):
                attempt()

    def test_oversized_p_checked_before_other_values(self):
        """
        GIVEN an 8193-bit p and a y outside the subgroup.
        WHEN loading,
        THEN the size is reported first.
        """
        p, g, q, _ = _oversized_numbers()
        with self.assertRaisesRegex(InvalidKeyData, "at most 8192"):
            DHPublicKey.load(_spki_der(p, g, q, 3))  # 3 is outside the subgroup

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


if __name__ == "__main__":
    unittest.main()

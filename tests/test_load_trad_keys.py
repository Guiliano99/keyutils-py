# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""Loading RSA, EC, EdDSA, X25519 and X448 keys from structures and files."""

import base64
import os
import tempfile
import unittest

from Crypto.PublicKey import ECC, RSA
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, NoEncryption, PrivateFormat
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import tag, univ
from pyasn1_alt_modules import rfc4055, rfc4211, rfc5280, rfc5480, rfc5958, rfc5990, rfc9480, rfc9481

from keyutils_py import (
    compute_ecdh,
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_file,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
    prepare_spki,
)
from keyutils_py.exceptions import BadAlg, BadAsn1Data, InvalidKeyData, MismatchingKey
from keyutils_py.keys.trad_kem_keys import RSADecapKey, RSAEncapKey
from keyutils_py.types import (
    DSAPrivateKey,
    Ed448PrivateKey,
    Ed448PublicKey,
    Ed25519PrivateKey,
    Ed25519PublicKey,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    RSAPrivateKey,
    RSAPublicKey,
    X448PrivateKey,
    X448PublicKey,
    X25519PrivateKey,
    X25519PublicKey,
)

KEY_TYPES = {
    "rsa": (RSAPrivateKey, RSAPublicKey),
    "ecdsa": (EllipticCurvePrivateKey, EllipticCurvePublicKey),
    "ed25519": (Ed25519PrivateKey, Ed25519PublicKey),
    "ed448": (Ed448PrivateKey, Ed448PublicKey),
    "x25519": (X25519PrivateKey, X25519PublicKey),
    "x448": (X448PrivateKey, X448PublicKey),
}
UNKNOWN_CURVE = univ.ObjectIdentifier("1.2.3")
# RFC 8410 Sections 10.1 and 10.3: a public key, its private key, and that key with an attribute and the public key.
RFC8410_PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="
RFC8410_PRIVATE = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC"
RFC8410_PRIVATE_V2 = (
    "MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhCoB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hh"
    "aXJzgSEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="
)


def _spki(key) -> rfc5280.SubjectPublicKeyInfo:
    """Return the SPKI of ``key`` as it is received: encoded and decoded again."""
    return decoder.decode(encoder.encode(prepare_spki(key)), rfc5280.SubjectPublicKeyInfo())[0]


def _pkcs8(key, public=None, version=0) -> rfc5958.OneAsymmetricKey:
    """Return the PKCS#8 structure of ``key``, with the public key bytes ``public`` if there are any."""
    der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    one_asym_key = decoder.decode(der, rfc5958.OneAsymmetricKey())[0]
    one_asym_key["version"] = version
    if public is not None:
        one_asym_key["publicKey"] = univ.BitString.fromOctetString(public).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1)
        )
    return one_asym_key


def _set_alg_id(structure, field, oid, parameters=None):
    """Replace the algorithm of an SPKI or a PKCS#8 structure and return the structure."""
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    if parameters is not None:
        alg_id["parameters"] = univ.Any(encoder.encode(parameters))
    structure[field] = alg_id
    return structure


class TestLoadTradKeys(unittest.TestCase):
    """The structures: valid keys, the version rules and malformed keys."""

    @classmethod
    def setUpClass(cls):
        """Generate one key of each kind, and a second one."""
        cls.keys = {name: generate_key(name) for name in KEY_TYPES}
        cls.others = {name: generate_key(name) for name in KEY_TYPES}

    def test_keys_load_as_their_type(self):
        """
        GIVEN the SPKI and the PKCS#8 structure of each kind of key, as DER and decoded,
        WHEN they are loaded,
        THEN the same key of its type comes back, and the structure of the caller is unchanged.
        """
        for name, (private_type, public_type) in KEY_TYPES.items():
            key = self.keys[name]
            for load, structure, key_type in (
                (load_public_key_from_spki, _spki(key), public_type),
                (load_private_key_from_one_asym_key, _pkcs8(key), private_type),
            ):
                der = encoder.encode(structure)
                for data in (der, structure):
                    with self.subTest(name=name, load=load.__name__, data=type(data).__name__):
                        loaded = load(data)
                        self.assertIsInstance(loaded, key_type)
                        self.assertEqual(_spki(loaded), _spki(key))
                self.assertEqual(encoder.encode(structure), der)

    def test_keys_of_another_implementation(self):
        """
        GIVEN RSA, EC and Ed25519 key files written by pycryptodome, the EC public key also as a compressed point,
        WHEN they are loaded,
        THEN the numbers are those of pycryptodome.
        """
        rsa_key, ec_key, ed_key = RSA.generate(2048), ECC.generate(curve="P-384"), ECC.generate(curve="Ed25519")
        with tempfile.TemporaryDirectory() as tmp:

            def load(function, pem, **kwargs):
                path = os.path.join(tmp, "key.pem")
                with open(path, "w", encoding="ascii") as file:
                    file.write(pem)
                return function(path, **kwargs)

            private = load(load_private_key_from_file, rsa_key.export_key(pkcs=8).decode(), password=None)
            public = load(load_public_key_from_file, rsa_key.public_key().export_key().decode())
            self.assertEqual(private.private_numbers().d, rsa_key.d)
            self.assertEqual((public.public_numbers().n, public.public_numbers().e), (rsa_key.n, rsa_key.e))

            private = load(load_private_key_from_file, ec_key.export_key(format="PEM"), password=None)
            self.assertEqual(private.private_numbers().private_value, int(ec_key.d))
            for compress in (False, True):
                public = load(
                    load_public_key_from_file, ec_key.public_key().export_key(format="PEM", compress=compress)
                )
                numbers = public.public_numbers()
                self.assertEqual((numbers.x, numbers.y), (int(ec_key.pointQ.x), int(ec_key.pointQ.y)))

            private = load(load_private_key_from_file, ed_key.export_key(format="PEM"), password=None)
            self.assertEqual(private.private_bytes_raw(), ed_key.seed)

    def test_rfc8410_examples(self):
        """
        GIVEN the Ed25519 keys of RFC 8410 Section 10, one with an attribute and the public key,
        WHEN they are loaded,
        THEN both private keys belong to the public key.
        """
        public = load_public_key_from_spki(base64.b64decode(RFC8410_PUBLIC))
        for text in (RFC8410_PRIVATE, RFC8410_PRIVATE_V2):
            self.assertEqual(load_private_key_from_one_asym_key(base64.b64decode(text)).public_key(), public)

    def test_encrypted_file(self):
        """
        GIVEN encrypted PKCS#8 files,
        WHEN they are loaded with the right and with a wrong password,
        THEN the key comes back, or InvalidKeyData is raised.
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            for name, key in self.keys.items():
                with self.subTest(name):
                    with open(path, "wb") as file:
                        encryption = BestAvailableEncryption(b"secret")
                        file.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, encryption))
                    self.assertEqual(_spki(load_private_key_from_file(path, password="secret")), _spki(key))
                    with self.assertRaises(InvalidKeyData):
                        load_private_key_from_file(path, password="wrong")

    def test_public_key_in_the_private_key_structure(self):
        """
        GIVEN PKCS#8 structures with the own, another or a malformed public key, and one in version 0,
        WHEN they are loaded,
        THEN only the own public key in version 1 is accepted (RFC 5958 Section 2).
        """
        for name, key in self.keys.items():
            own = _spki(key)["subjectPublicKey"].asOctets()
            other = _spki(self.others[name])["subjectPublicKey"].asOctets()
            with self.subTest(name):
                self.assertEqual(_spki(load_private_key_from_one_asym_key(_pkcs8(key, own, 1))), _spki(key))
                with self.assertRaises(MismatchingKey):
                    load_private_key_from_one_asym_key(_pkcs8(key, other, 1))
                with self.assertRaises(InvalidKeyData):
                    load_private_key_from_one_asym_key(_pkcs8(key, own + b"\x00", 1))
                with self.assertRaisesRegex(InvalidKeyData, "version 0"):
                    load_private_key_from_one_asym_key(_pkcs8(key, own, 0))

    def test_public_key_in_a_cert_template(self):
        """
        GIVEN a public key of each kind, and a DSA key, in the publicKey field of a decoded CertTemplate (RFC 4211),
        WHEN the field, which has the tag of the CertTemplate, is loaded,
        THEN the key comes back.
        """
        for name, key in {**self.keys, "dsa": DSAPrivateKey.generate()}.items():
            template = rfc4211.CertTemplate()
            for field, value in prepare_spki(key).items():
                template["publicKey"][field] = value
            template = decoder.decode(encoder.encode(template), rfc4211.CertTemplate())[0]
            with self.subTest(name):
                self.assertEqual(_spki(load_public_key_from_spki(template["publicKey"])), _spki(key))

    def test_empty_public_key_in_the_private_key_structure(self):
        """
        GIVEN a PKCS#8 structure of each kind of key, and of a DSA key, with an empty public key,
        WHEN it is loaded,
        THEN InvalidKeyData is raised.
        """
        for name, key in {**self.keys, "dsa": DSAPrivateKey.generate()}.items():
            with self.subTest(name), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(_pkcs8(key, b"", 1))

    def test_malformed_keys(self):
        """
        GIVEN keys that are cut, empty or followed by an octet, inside the structure and after it,
        WHEN they are loaded,
        THEN InvalidKeyData names the ValueError as its cause, and an octet after the structure is BadAsn1Data.
        """
        for name, key in self.keys.items():
            for load, structure, field in (
                (load_public_key_from_spki, _spki(key), "subjectPublicKey"),
                (load_private_key_from_one_asym_key, _pkcs8(key), "privateKey"),
            ):
                with self.subTest(name=name, field=field), self.assertRaises(BadAsn1Data):
                    load(encoder.encode(structure) + b"\x00")
                octets = structure[field].asOctets()
                for case, value in (("cut", octets[:-1]), ("empty", b""), ("trailing", octets + b"\x00")):
                    structure[field] = univ.BitString.fromOctetString(value) if field == "subjectPublicKey" else value
                    with self.subTest(name=name, field=field, case=case):
                        with self.assertRaises(InvalidKeyData) as context:
                            load(structure)
                        self.assertIsInstance(context.exception.__cause__, ValueError)

    def test_public_key_with_unused_bits(self):
        """
        GIVEN PKCS#8 structures of EC and ML-DSA keys whose public key starts with zero bits, which are left out,
        WHEN they are loaded,
        THEN InvalidKeyData is raised, although the bits that are left are right.
        """
        ec_key, pq_key = self.keys["ecdsa"], generate_key("ml-dsa-44")
        while _spki(pq_key)["subjectPublicKey"][0]:
            pq_key = generate_key("ml-dsa-44")
        for key, structure in ((ec_key, _pkcs8(ec_key)), (pq_key, prepare_one_asymmetric_key(pq_key))):
            bits = tuple(_spki(key)["subjectPublicKey"])
            structure["version"] = 1
            structure["publicKey"] = univ.BitString(bits[1:]).subtype(
                implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1)
            )
            with self.subTest(type(key).__name__), self.assertRaisesRegex(InvalidKeyData, "unused bits"):
                load_private_key_from_one_asym_key(encoder.encode(structure))

    def test_curve_that_is_not_supported(self):
        """
        GIVEN an EC key with an unknown curve, as a structure and as a file,
        WHEN it is loaded,
        THEN BadAlg is raised.
        """
        spki = _set_alg_id(_spki(self.keys["ecdsa"]), "algorithm", rfc5480.id_ecPublicKey, UNKNOWN_CURVE)
        pkcs8 = _set_alg_id(_pkcs8(self.keys["ecdsa"]), "privateKeyAlgorithm", rfc5480.id_ecPublicKey, UNKNOWN_CURVE)
        for load, load_file, structure in (
            (load_public_key_from_spki, load_public_key_from_file, spki),
            (load_private_key_from_one_asym_key, load_private_key_from_file, pkcs8),
        ):
            with self.subTest(load.__name__), self.assertRaises(BadAlg):
                load(structure)
            with self.subTest(load_file.__name__), tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "key.pem")
                with open(path, "wb") as file:
                    file.write(base64.encodebytes(encoder.encode(structure)))  # a file with the base64 text alone
                with self.assertRaises(BadAlg):
                    load_file(path)

    def test_certificate_with_a_malformed_key(self):
        """
        GIVEN certificates with an EC point off the curve, a short X25519 key and an unknown curve,
        WHEN a shared secret is computed with them,
        THEN the errors are those of the loaders.
        """
        off_curve = _spki(self.keys["ecdsa"])
        off_curve["subjectPublicKey"] = univ.BitString.fromOctetString(b"\x04" + b"\x01" * 64)
        short = _spki(self.keys["x25519"])
        short["subjectPublicKey"] = univ.BitString.fromOctetString(bytes(31))
        unknown = _set_alg_id(_spki(self.keys["ecdsa"]), "algorithm", rfc5480.id_ecPublicKey, UNKNOWN_CURVE)
        for name, spki, error in (
            ("ecdsa", off_curve, InvalidKeyData),
            ("x25519", short, InvalidKeyData),
            ("ecdsa", unknown, BadAlg),
        ):
            certificate = rfc9480.CMPCertificate()
            certificate["tbsCertificate"]["subjectPublicKeyInfo"] = spki
            with self.subTest(name=name, error=error.__name__), self.assertRaises(error):
                compute_ecdh(self.keys[name], certificate)

    def test_rsassa_pss_key(self):
        """
        GIVEN an RSA key with id-RSASSA-PSS, without and with parameters (RFC 4055 Section 1.2),
        WHEN it is loaded,
        THEN it is an RSA key: the parameters are not kept.
        """
        for parameters in (None, rfc4055.rSASSA_PSS_SHA256_Params):
            with self.subTest(parameters=parameters is not None):
                key = self.keys["rsa"]
                spki = _set_alg_id(_spki(key), "algorithm", rfc9481.id_RSASSA_PSS, parameters)
                pkcs8 = _set_alg_id(_pkcs8(key), "privateKeyAlgorithm", rfc9481.id_RSASSA_PSS, parameters)
                self.assertEqual(load_public_key_from_spki(spki), key.public_key())
                private = load_private_key_from_one_asym_key(pkcs8)
                self.assertEqual(private.private_numbers(), key.private_numbers())


class TestLoadRsaKemKeys(unittest.TestCase):
    """RSA keys with ``id-rsa-kem-spki`` as the key algorithm."""

    @classmethod
    def setUpClass(cls):
        """Generate an RSA key."""
        cls.key = generate_key("rsa")

    def _load_both(self, oid, parameters=None):
        """Load the public and the private key with ``oid`` as the key algorithm."""
        return (
            load_public_key_from_spki(_set_alg_id(_spki(self.key), "algorithm", oid, parameters)),
            load_private_key_from_one_asym_key(_set_alg_id(_pkcs8(self.key), "privateKeyAlgorithm", oid, parameters)),
        )

    def test_rsa_kem_key(self):
        """
        GIVEN an RSA key with id-rsa-kem-spki, without parameters and with GenericHybridParameters (RFC 9690, 2.3),
        WHEN it is loaded,
        THEN it is an RSA-KEM key: what the public key encapsulates, the private key decapsulates.
        """
        hybrid = rfc5990.GenericHybridParameters()
        hybrid["kem"]["algorithm"] = rfc5990.id_kem_rsa
        hybrid["dem"]["algorithm"] = rfc9481.id_aes128_wrap
        for parameters in (None, hybrid):
            with self.subTest(parameters=parameters is not None):
                public, private = self._load_both(rfc5990.id_rsa_kem, parameters)
                self.assertIsInstance(public, RSAEncapKey)
                self.assertIsInstance(private, RSADecapKey)
                shared_secret, ciphertext = public.encaps(use_oaep=False)
                self.assertEqual(private.decaps(ciphertext, use_oaep=False), shared_secret)

    def test_other_parameters_of_an_rsa_kem_key(self):
        """
        GIVEN decoded structures of an RSA-KEM key whose parameters are NULL, no DER, or followed by an octet,
        WHEN they are loaded,
        THEN InvalidKeyData is raised.
        """
        for parameters in (univ.Null(""), univ.Any(b"\xff\xff"), univ.Any(b"\x05\x00\x00")):
            with self.subTest(parameters=bytes(encoder.encode(parameters)).hex()):
                with self.assertRaises(InvalidKeyData):
                    load_public_key_from_spki(_set_alg_id(_spki(self.key), "algorithm", rfc5990.id_rsa_kem, parameters))
                structure = _set_alg_id(_pkcs8(self.key), "privateKeyAlgorithm", rfc5990.id_rsa_kem, parameters)
                with self.assertRaises(InvalidKeyData):
                    load_private_key_from_one_asym_key(structure)

    def test_mismatching_public_key(self):
        """
        GIVEN an RSA-KEM private key with the public key of another RSA key,
        WHEN it is loaded,
        THEN MismatchingKey is raised, and with its own public key it is loaded.
        """
        for key, matches in ((self.key, True), (generate_key("rsa"), False)):
            public = _spki(key)["subjectPublicKey"].asOctets()
            structure = _set_alg_id(_pkcs8(self.key, public, 1), "privateKeyAlgorithm", rfc5990.id_rsa_kem)
            with self.subTest(matches=matches):
                if matches:
                    self.assertIsInstance(load_private_key_from_one_asym_key(structure), RSADecapKey)
                else:
                    with self.assertRaises(MismatchingKey):
                        load_private_key_from_one_asym_key(structure)

    def test_structure_of_the_caller_is_not_changed(self):
        """
        GIVEN the decoded SPKI of an RSA-KEM key,
        WHEN it is loaded,
        THEN it still has id-rsa-kem-spki as its algorithm.
        """
        spki = _set_alg_id(_spki(self.key), "algorithm", rfc5990.id_rsa_kem)
        der = encoder.encode(spki)
        for load in (load_public_key_from_spki, RSAEncapKey.from_spki):
            with self.subTest(load.__qualname__):
                load(spki)
                self.assertEqual(encoder.encode(spki), der)


if __name__ == "__main__":
    unittest.main()

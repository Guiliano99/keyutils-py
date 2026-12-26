# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for `check_consistency_sig_alg_id_and_key`: which signature algorithm identifiers fit which key."""

import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from keyutils_py import (
    SIG_ALG_OID_2_INFO,
    MissingOQSDependencyError,
    check_consistency_sig_alg_id_and_key,
    generate_key,
    sign_with_alg_id,
    verify_signature_with_alg_id,
)
from keyutils_py.exceptions import BadAlg, BadSigAlgID, BadSigAlgIDParams
from keyutils_py.keys.composite_sig import CompositeSigPrivateKey
from keyutils_py.keyutils import prepare_alg_id, prepare_rsa_pss_alg_id
from keyutils_py.types import DSAPrivateKey, Ed448PrivateKey, Ed25519PrivateKey, X25519PrivateKey
from keyutils_py.utils import OQS_AVAILABLE
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280, rfc8017, rfc9481

DATA = b"algorithm identifier and key"
HSS = "hss_lms_sha256_m32_h5_lmots_sha256_n32_w1"

_SHA2_AND_SHA3 = ("sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512")
# The names of the identifiers that fit a key, written out and not derived from the code under test.
_RSA_NAMES = {"rsa-encryption", "rsa-sha1", "rsassa_pss-sha256", "rsassa_pss-shake128", "rsassa_pss-shake256"} | {
    f"rsa-{hash_alg}" for hash_alg in _SHA2_AND_SHA3
}
_ECDSA_NAMES = {f"ecdsa-{hash_alg}" for hash_alg in (*_SHA2_AND_SHA3, "shake128", "shake256")}
_GENERATED_KEY_NAMES = {
    "ml-dsa-44": {"ml-dsa-44", "ml-dsa-44-sha512"},
    "ml-dsa-87": {"ml-dsa-87", "ml-dsa-87-sha512"},
    "slh-dsa-sha2-128f": {"slh-dsa-sha2-128f", "slh-dsa-sha2-128f-sha256"},
    "slh-dsa-shake-192f": {"slh-dsa-shake-192f", "slh-dsa-shake-192f-shake256"},
    HSS: {"hss"},
    "composite-sig-ml-dsa-44-ed25519": {"composite-sig-ml-dsa-44-ed25519"},
    "composite-sig-ml-dsa-65-ecdsa-secp256r1": {"composite-sig-ml-dsa-65-ecdsa-secp256r1"},
    "composite-sig-ml-dsa-44-rsa2048": {"composite-sig-ml-dsa-44-rsa2048", "composite-sig-ml-dsa-44-rsa2048-pss"},
    "composite-sig-ml-dsa-87-rsa3072-pss": {"composite-sig-ml-dsa-87-rsa3072-pss"},
}
_OQS_KEY_NAMES = {
    "falcon-512": {"falcon-512"},
    "falcon-padded-1024": {"falcon-padded-1024"},
    "xmss-sha2_10_256": {"xmss"},
    "xmssmt-sha2_20/4_256": {"xmssmt"},
}


def _alg_id(oid: univ.ObjectIdentifier) -> rfc5280.AlgorithmIdentifier:
    """Build the identifier of a signature OID with the parameters that `sign_with_alg_id` asks for."""
    if oid == rfc9481.id_RSASSA_PSS:
        return prepare_rsa_pss_alg_id("sha256")
    null_wanted = SIG_ALG_OID_2_INFO[oid].family == "rsa"
    return prepare_alg_id(oid, univ.Null("") if null_wanted else None)


def _fits(alg_id: rfc5280.AlgorithmIdentifier, key) -> bool:
    """Return whether the check passes; any exception other than BadSigAlgID fails the test."""
    try:
        check_consistency_sig_alg_id_and_key(alg_id, key)
    except BadSigAlgID:
        return False
    return True


class TestCheckConsistencySigAlgIdAndKey(unittest.TestCase):
    """The check for every key family against every signature OID that the package knows."""

    @classmethod
    def setUpClass(cls):
        """Generate one private key per family, with the names of the identifiers that fit it."""
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec_key = ec.generate_private_key(ec.SECP256R1())
        cls.keys = {
            "rsa": (cls.rsa_key, _RSA_NAMES),
            "ec-p256": (cls.ec_key, _ECDSA_NAMES),
            "ec-p521": (ec.generate_private_key(ec.SECP521R1()), _ECDSA_NAMES),
            "ed25519": (Ed25519PrivateKey.generate(), {"ed25519"}),
            "ed448": (Ed448PrivateKey.generate(), {"ed448"}),
            "dsa": (DSAPrivateKey.generate(2048), {"dsa-sha256"}),
        }
        names = {**_GENERATED_KEY_NAMES, **(_OQS_KEY_NAMES if OQS_AVAILABLE else {})}
        cls.keys.update({name: (generate_key(name), expected) for name, expected in names.items()})

    def test_only_the_identifiers_of_the_key_fit(self):
        """
        GIVEN a private and a public key of each family
        WHEN they are checked against every signature OID
        THEN exactly the identifiers of the key pass, and the others raise BadSigAlgID
        """
        for name, (key, expected) in self.keys.items():
            for side in (key, key.public_key()):
                with self.subTest(key=name, type=type(side).__name__):
                    fitting = {info.name for oid, info in SIG_ALG_OID_2_INFO.items() if _fits(_alg_id(oid), side)}
                    self.assertEqual(expected, fitting)

    def test_check_agrees_with_sign_and_verify(self):
        """
        GIVEN a key of each family and an identifier with valid parameters for every signature OID but rsaEncryption
        WHEN data is signed and an own signature is verified under the identifier
        THEN both raise BadSigAlgID where the check does, and work where it passes (DSA and RSA-SHA1 only sign)
        """
        for name, (key, _) in self.keys.items():
            for oid, info in SIG_ALG_OID_2_INFO.items():
                if oid == rfc8017.rsaEncryption:
                    continue
                alg_id, public_key = _alg_id(oid), key.public_key()
                with self.subTest(key=name, oid=info.name):
                    if _fits(alg_id, key):
                        signature = sign_with_alg_id(key, alg_id, DATA)
                        if info.name not in ("dsa-sha256", "rsa-sha1"):
                            verify_signature_with_alg_id(public_key, alg_id, DATA, signature)
                        continue
                    with self.assertRaises(BadSigAlgID):
                        sign_with_alg_id(key, alg_id, DATA)
                    # DSA is refused as an algorithm, before the key is matched.
                    with self.assertRaises(BadAlg if "dsa" in (name, info.family) else BadSigAlgID):
                        verify_signature_with_alg_id(public_key, alg_id, DATA, b"signature")

    def test_rsa_encryption_fits_but_does_not_sign(self):
        """
        GIVEN an RSA key and the identifier rsaEncryption, which names no hash
        WHEN it is checked, and data is signed with it
        THEN the check passes and signing raises BadAlg
        """
        alg_id = _alg_id(rfc8017.rsaEncryption)
        check_consistency_sig_alg_id_and_key(alg_id, self.rsa_key)
        check_consistency_sig_alg_id_and_key(alg_id, self.rsa_key.public_key())
        with self.assertRaises(BadAlg):
            sign_with_alg_id(self.rsa_key, alg_id, DATA)

    def test_parameters_are_not_looked_at(self):
        """
        GIVEN identifiers with wrong parameters: a NULL for ECDSA, none for RSASSA-PSS, random ones for RSA
        WHEN they are checked against a key of the family, and data is signed with them
        THEN the check passes and signing raises BadSigAlgIDParams
        """
        for alg_id, key in (
            (prepare_alg_id(rfc9481.ecdsa_with_SHA256, univ.Null("")), self.ec_key),
            (prepare_alg_id(rfc9481.id_RSASSA_PSS), self.rsa_key),
            (prepare_alg_id(rfc9481.sha256WithRSAEncryption, fill_random_params=True), self.rsa_key),
        ):
            with self.subTest(oid=str(alg_id["algorithm"])):
                check_consistency_sig_alg_id_and_key(alg_id, key)
                with self.assertRaises(BadSigAlgIDParams):
                    sign_with_alg_id(key, alg_id, DATA)

    def test_oid_that_is_no_signature_oid(self):
        """
        GIVEN a hash OID, a key agreement OID, an unknown OID and an identifier without an OID
        WHEN they are checked against an RSA key
        THEN BadSigAlgID is raised, not BadAlg
        """
        no_oid = rfc5280.AlgorithmIdentifier()
        for oid in (rfc8017.id_sha256, rfc9481.id_X25519, univ.ObjectIdentifier("1.2.3.4.5.99")):
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                check_consistency_sig_alg_id_and_key(prepare_alg_id(oid), self.rsa_key)
        with self.assertRaises(BadSigAlgID):
            check_consistency_sig_alg_id_and_key(no_oid, self.rsa_key)

    def test_key_that_is_no_signature_key(self):
        """
        GIVEN an X25519 key and an ML-KEM key
        WHEN they are checked against every signature OID
        THEN BadSigAlgID is raised for each of them
        """
        for key in (X25519PrivateKey.generate(), generate_key("ml-kem-512").public_key()):
            for oid, info in SIG_ALG_OID_2_INFO.items():
                with self.subTest(key=type(key).__name__, oid=info.name), self.assertRaises(BadSigAlgID):
                    check_consistency_sig_alg_id_and_key(_alg_id(oid), key)

    def test_composite_key_of_an_unregistered_combination(self):
        """
        GIVEN composite keys of ML-DSA-87 with RSA-2048 and of ML-DSA-44 with X25519, combinations without an OID
        WHEN they are checked against every signature OID
        THEN BadSigAlgID is raised for the private and the public key, not InvalidKeyCombination or ValueError
        """
        for pq_name, trad_key in (("ml-dsa-87", self.rsa_key), ("ml-dsa-44", X25519PrivateKey.generate())):
            key = CompositeSigPrivateKey(generate_key(pq_name), trad_key)
            for side in (key, key.public_key()):
                for oid, info in SIG_ALG_OID_2_INFO.items():
                    with self.subTest(pq=pq_name, type=type(side).__name__, oid=info.name):
                        with self.assertRaises(BadSigAlgID):
                            check_consistency_sig_alg_id_and_key(_alg_id(oid), side)

    @unittest.skipUnless(OQS_AVAILABLE, "The keys are generated with liboqs")
    def test_check_does_not_need_liboqs(self):
        """
        GIVEN Falcon and XMSS keys, and then no liboqs
        WHEN they are checked against their own OID, and data is signed with it
        THEN the check passes and signing raises MissingOQSDependencyError
        """
        oids = {info.name: oid for oid, info in SIG_ALG_OID_2_INFO.items()}
        with mock.patch("keyutils_py.utils.OQS_AVAILABLE", False):
            for name, oid_name in (("falcon-512", "falcon-512"), ("xmss-sha2_10_256", "xmss")):
                key, alg_id = self.keys[name][0], _alg_id(oids[oid_name])
                with self.subTest(key=name):
                    check_consistency_sig_alg_id_and_key(alg_id, key)
                    with self.assertRaises(MissingOQSDependencyError):
                        sign_with_alg_id(key, alg_id, DATA)


if __name__ == "__main__":
    unittest.main()

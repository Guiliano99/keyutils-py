# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for the hash names of the signature functions: any case, and no name that the hash table does not have."""

import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from keyutils_py import (
    generate_key,
    prepare_rsa_pss_alg_id,
    prepare_sig_alg_id,
    prepare_spki,
    sign_data,
    verify_signature,
)
from keyutils_py.compute import sign_data_rsa_pss
from keyutils_py.exceptions import BadAlg
from keyutils_py.oids import hash_name_to_instance
from keyutils_py.types import DSAPrivateKey, Ed25519PrivateKey
from pyasn1_alt_modules import rfc9481

DATA = b"names of hash algorithms"
UNKNOWN_NAMES = ("md5", "md5-sha256", "rsa-sha256", "sha-256", "")
# The pre-hash of each post-quantum key.
PRE_HASH = {"ml-dsa-44": "sha512", "slh-dsa-sha2-128f": "sha256"}


class TestHashNames(unittest.TestCase):
    """One key of each signature family that takes a hash name or ignores it."""

    @classmethod
    def setUpClass(cls):
        """Generate the keys."""
        cls.keys = {name: generate_key(name) for name in PRE_HASH}
        cls.keys["rsa"] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.keys["ecdsa"] = ec.generate_private_key(ec.SECP256R1())
        cls.keys["ed25519"] = Ed25519PrivateKey.generate()
        cls.keys["dsa"] = DSAPrivateKey.generate(2048)

    def test_upper_case_name_selects_the_pre_hash_mode(self):
        """
        GIVEN an ML-DSA and an SLH-DSA key,
        WHEN data is signed with the name of the pre-hash in capitals,
        THEN the signature is a pre-hash signature and not a pure one.
        """
        for name, hash_alg in PRE_HASH.items():
            key = self.keys[name]
            with self.subTest(name):
                signature = sign_data(DATA, key, hash_alg=hash_alg.upper())
                verify_signature(key.public_key(), signature, DATA, hash_alg=hash_alg)
                verify_signature(key.public_key(), signature, DATA, hash_alg=hash_alg.upper())
                with self.assertRaises(InvalidSignature):
                    verify_signature(key.public_key(), signature, DATA)

    def test_upper_case_name_with_traditional_keys(self):
        """
        GIVEN an RSA, an EC and a DSA key,
        WHEN data is signed with "SHA256", and with "SHAKE128" for RSASSA-PSS,
        THEN the signature verifies with the name in small letters.
        """
        cases = [("rsa", "sha256", {}), ("ecdsa", "sha256", {}), ("dsa", "sha256", {})]
        for name, hash_alg, options in [*cases, ("rsa", "shake128", {"use_rsa_pss": True})]:
            key = self.keys[name]
            with self.subTest(name, hash_alg=hash_alg):
                signature = sign_data(DATA, key, hash_alg=hash_alg.upper(), **options)
                verify_signature(key.public_key(), signature, DATA, hash_alg=hash_alg, **options)

    def test_unknown_name_is_refused_when_signing_and_verifying(self):
        """
        GIVEN keys that use a hash name and keys that ignore it,
        WHEN data is signed or verified with a name that is not in the hash table,
        THEN ValueError is raised.
        """
        for key_name, key in self.keys.items():
            signature = sign_data(DATA, key)
            for hash_alg in UNKNOWN_NAMES:
                with self.subTest(key_name, hash_alg=hash_alg):
                    with self.assertRaises(ValueError):
                        sign_data(DATA, key, hash_alg=hash_alg)
                    with self.assertRaises(ValueError):
                        verify_signature(key.public_key(), signature, DATA, hash_alg=hash_alg)

    def test_unknown_name_is_refused_for_rsassa_pss(self):
        """
        GIVEN an RSA key,
        WHEN sign_data_rsa_pss gets an unknown name as the first or the second hash,
        THEN ValueError is raised.
        """
        for hash_alg in UNKNOWN_NAMES:
            with self.subTest(hash_alg=hash_alg):
                with self.assertRaises(ValueError):
                    sign_data_rsa_pss(self.keys["rsa"], DATA, hash_alg)
                with self.assertRaises(ValueError):
                    sign_data_rsa_pss(self.keys["rsa"], DATA, "sha256", second_hash_alg=hash_alg)

    def test_known_hash_that_does_not_fit_is_ignored(self):
        """
        GIVEN an ML-DSA and an SLH-DSA key,
        WHEN data is signed with a known hash that is not the pre-hash of the key,
        THEN the signature is a pure one, as documented.
        """
        for name in PRE_HASH:
            key = self.keys[name]
            with self.subTest(name):
                verify_signature(key.public_key(), sign_data(DATA, key, hash_alg="sha384"), DATA)

    def test_algorithm_identifiers(self):
        """
        GIVEN keys of several families,
        WHEN an AlgorithmIdentifier or a SubjectPublicKeyInfo is built with a name in capitals,
        THEN it equals the one built with small letters.
        """
        for name, hash_alg in {**PRE_HASH, "rsa": "sha384", "ecdsa": "sha384"}.items():
            with self.subTest(name):
                key = self.keys[name]
                self.assertEqual(prepare_sig_alg_id(key, hash_alg.upper()), prepare_sig_alg_id(key, hash_alg))
                spki = prepare_spki(key.public_key(), hash_alg=hash_alg)
                self.assertEqual(prepare_spki(key.public_key(), hash_alg=hash_alg.upper()), spki)
        shake = prepare_rsa_pss_alg_id("SHAKE128")
        self.assertEqual(shake["algorithm"], rfc9481.id_RSASSA_PSS_SHAKE128)
        self.assertFalse(shake["parameters"].isValue)

    def test_unknown_name_is_refused_in_algorithm_identifiers(self):
        """
        GIVEN signature keys of all families,
        WHEN prepare_sig_alg_id gets a name that is not in the hash table,
        THEN BadAlg is raised.
        """
        for name, key in self.keys.items():
            for hash_alg in UNKNOWN_NAMES:
                with self.subTest(name, hash_alg=hash_alg), self.assertRaises(BadAlg):
                    prepare_sig_alg_id(key, hash_alg)

    def test_hash_name_to_instance_takes_only_the_name(self):
        """
        GIVEN names with a prefix, such as "rsa-sha256",
        WHEN hash_name_to_instance looks them up,
        THEN ValueError is raised, and "sha256" is found.
        """
        self.assertEqual(hash_name_to_instance("sha256").name, "sha256")
        for name in UNKNOWN_NAMES:
            with self.subTest(name), self.assertRaises(ValueError):
                hash_name_to_instance(name)


if __name__ == "__main__":
    unittest.main()

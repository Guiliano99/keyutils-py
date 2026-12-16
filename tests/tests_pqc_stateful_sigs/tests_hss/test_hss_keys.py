# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

import unittest

import os
import tempfile

from cryptography.hazmat.primitives import serialization
from pyasn1.codec.der import decoder
from pyasn1_alt_modules import rfc5280

from keyutils_py.keys.stateful_sig_keys import HSSPrivateKey, HSSPublicKey
from keyutils_py.factories.pq_stfl_factory import PQStatefulSigFactory
from keyutils_py import generate_key, load_private_key_from_file, save_key
from keyutils_py.types import PrivateKey
from keyutils_py.data import HSS_KEYS_DIR


class TestHSSKeys(unittest.TestCase):
    SHA256_ALG = "hss_lms_sha256_m32_h5_lmots_sha256_n32_w8"
    SHAKE_ALG = "hss_lms_shake_m24_h5_lmots_shake_n24_w4"
    # TODO fix if the implementation supports it.
    DIFF_HASH_ALG = "hss_lms_shake_m24_h10_lmots_shake_n24_w1"

    def _ensure_hss_private_key(self, key: PrivateKey) -> HSSPrivateKey:
        """Helper to assert and cast a PrivateKey to HSSPrivateKey."""
        self.assertIsInstance(key, HSSPrivateKey)
        return key

    def test_generate_sha256_hss_key_properties(self):
        """
        GIVEN HSS key generation with SHA-256 based algorithm
        WHEN generating a new key,
        THEN the public key properties should match expectations.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=2)
        pub = key.public_key()
        self.assertIsInstance(pub, HSSPublicKey)
        self.assertEqual(pub.hash_alg, "sha256")
        self.assertEqual(key.max_sig_size, pub.max_sig_size)

    def test_generate_shake_hss_key_properties(self):
        """
        GIVEN HSS key generation with SHAKE based algorithm
        WHEN generating a new key,
        THEN the public key properties should match expectations.
        """
        key = HSSPrivateKey(self.SHAKE_ALG, levels=2)
        pub = key.public_key()
        self.assertEqual(pub.hash_alg, "shake256")

    def test_factory_supports_hss(self):
        """
        GIVEN the PQStatefulSigFactory
        WHEN querying supported algorithms and generating keys,
        THEN HSS algorithms should be listed and key generation should work as expected.
        """
        algorithms = PQStatefulSigFactory.get_algorithms_by_family()["hss"]
        self.assertIn(self.SHA256_ALG, algorithms)
        generated = PQStatefulSigFactory.generate_pq_stateful_key(self.SHA256_ALG, levels=2)
        self.assertEqual(self._ensure_hss_private_key(generated).public_key().levels, 2)

    def test_can_verify_with_ops_requires_sha2(self):
        """
        GIVEN HSS keys with different hash algorithms.
        WHEN checking if they can verify with optimized operations
        THEN only SHA-256 based keys should return True.
        """
        sha2_key: HSSPrivateKey = self._ensure_hss_private_key(generate_key(self.SHA256_ALG))
        self.assertTrue(sha2_key.public_key()._can_verify_with_ops())
        shake_key: HSSPrivateKey = self._ensure_hss_private_key(generate_key(self.SHAKE_ALG))
        self.assertFalse(shake_key.public_key()._can_verify_with_ops())

    def test_multilevel_hss_does_not_use_single_level_lms_verifier(self):
        """
        GIVEN a two-level HSS key with a SHA-256 parameter set supported by liboqs.
        WHEN selecting a verifier for the HSS key,
        THEN a single-level LMS verifier is not selected.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=2)
        self.assertFalse(key.public_key()._can_verify_with_ops())

    def test_9_level_key_stays_usable_for_negative_tests(self):
        """
        GIVEN an HSS key with 9 levels, one more than RFC 8554 Section 6 allows.
        WHEN it signs, is saved and loaded again, and its public key is exported as an SPKI and loaded,
        THEN should every step work, so that a negative test can send such a request to a server.
        """
        key = self._ensure_hss_private_key(generate_key(self.SHA256_ALG, levels=9))
        key.sign(b"9 levels")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "hss_l9.pem")
            save_key(key, path)
            loaded = self._ensure_hss_private_key(load_private_key_from_file(path))
        self.assertEqual(loaded.levels, 9)
        self.assertGreater(len(loaded.sign(b"9 levels, loaded")), 0)

        der = loaded.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        spki, rest = decoder.decode(der, asn1Spec=rfc5280.SubjectPublicKeyInfo())
        self.assertEqual(rest, b"")
        public_key = PQStatefulSigFactory.load_public_key_from_spki(spki)
        self.assertEqual(public_key.public_bytes_raw(), key.public_key().public_bytes_raw())

    def test_load_hss_key_from_file(self):
        """
        GIVEN an HSS key file.
        WHEN the key is loaded from the file,
        THEN the key should be an instance of HSSPrivateKey.
        """
        key = load_private_key_from_file(os.path.join(HSS_KEYS_DIR, "hss_lms_sha256_m24_h10_lmots_sha256_n24_w1_l9.pem"))
        _ = self._ensure_hss_private_key(key)

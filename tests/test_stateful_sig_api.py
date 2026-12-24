# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for the public stateful hash signature helpers."""

import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

import keyutils_py


class TestNistStatefulParameters(unittest.TestCase):
    def test_is_nist_approved_xmss(self):
        """
        GIVEN the XMSS parameter sets in SP 800-208 Tables 10, 12, 14 and 16,
        WHEN their names and unapproved lookalikes are checked,
        THEN only the approved XMSS parameter sets are accepted, regardless of case.
        """
        for hash_name in ("SHA2", "SHAKE256"):
            for height in (10, 16, 20):
                for bits in (192, 256):
                    name = f"XMSS-{hash_name}_{height}_{bits}"
                    with self.subTest(name=name):
                        self.assertTrue(keyutils_py.is_nist_approved_xmss(name))
                        self.assertTrue(keyutils_py.is_nist_approved_xmss(name.lower()))
        for name in ("xmss-shake_10_256", "xmss-sha2_10_512", "xmss-sha2_11_256", "xmssmt-sha2_20/2_256", "xmss"):
            with self.subTest(name=name):
                self.assertFalse(keyutils_py.is_nist_approved_xmss(name))

    def test_is_nist_approved_xmssmt(self):
        """
        GIVEN the XMSSMT parameter sets in SP 800-208 Tables 11, 13, 15 and 17,
        WHEN their names and unapproved lookalikes are checked,
        THEN only the approved XMSSMT parameter sets are accepted, regardless of case.
        """
        for hash_name in ("SHA2", "SHAKE256"):
            for tree in ("20/2", "20/4", "40/2", "40/4", "40/8", "60/3", "60/6", "60/12"):
                for bits in (192, 256):
                    name = f"XMSSMT-{hash_name}_{tree}_{bits}"
                    with self.subTest(name=name):
                        self.assertTrue(keyutils_py.is_nist_approved_xmssmt(name))
                        self.assertTrue(keyutils_py.is_nist_approved_xmssmt(name.lower()))
        for name in ("xmssmt-shake_20/2_256", "xmssmt-sha2_20/2_512", "xmssmt-sha2_20/5_256", "xmss-sha2_20_256", "xmssmt"):
            with self.subTest(name=name):
                self.assertFalse(keyutils_py.is_nist_approved_xmssmt(name))


class TestStatefulSignatureIndex(unittest.TestCase):
    def test_hss_index_rollover(self):
        """
        GIVEN an HSS key with two height-5 LMS trees,
        WHEN the first signing tree is exhausted and signing continues in a new one,
        THEN the hierarchy-wide index increases even though the LMS leaf restarts at zero.
        """
        key = keyutils_py.generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w1", levels=2)
        public_key = key.public_key()
        self.assertEqual(public_key.levels, 2)
        signatures = [keyutils_py.sign_data(b"stateful message", key) for _ in range(33)]
        for expected_global, expected_leaf in ((0, 0), (31, 31), (32, 0)):
            signature = signatures[expected_global]
            keyutils_py.verify_signature(public_key, signature, b"stateful message")
            for candidate in (key, public_key):
                with self.subTest(expected_global=expected_global, key_type=type(candidate).__name__):
                    self.assertEqual(keyutils_py.get_pq_stateful_sig_index_from_sig(signature, candidate), expected_global)
                    self.assertEqual(
                        keyutils_py.get_pq_stateful_sig_index_from_sig(signature, candidate, return_lms_index=True),
                        expected_leaf,
                    )

    def test_xmss_and_xmssmt_indices(self):
        """
        GIVEN XMSS and XMSSMT keys with different on-wire index widths,
        WHEN two messages are signed and the indices are read,
        THEN the two signatures have indices zero and one with either key form.
        """
        for algorithm in ("xmss-sha2_10_256", "xmssmt-sha2_20/4_256", "xmssmt-sha2_60/12_256"):
            with self.subTest(algorithm=algorithm):
                try:
                    key = keyutils_py.generate_key(algorithm)
                except keyutils_py.MissingOQSDependencyError as exc:
                    self.skipTest(str(exc))
                public_key = key.public_key()
                for expected, message in enumerate((b"first", b"second")):
                    signature = keyutils_py.sign_data(message, key)
                    keyutils_py.verify_signature(public_key, signature, message)
                    self.assertEqual(keyutils_py.get_pq_stateful_sig_index_from_sig(signature, public_key), expected)
                    self.assertEqual(keyutils_py.get_pq_stateful_sig_index_from_sig(signature, key, True), expected)
                with self.assertRaisesRegex(ValueError, "signature size"):
                    keyutils_py.get_pq_stateful_sig_index_from_sig(signature[:-1], public_key)

    def test_rejects_truncated_hss_signature(self):
        """
        GIVEN a valid HSS signature with its final byte removed,
        WHEN either the global index or leaf is requested,
        THEN the malformed signature is rejected instead of yielding an index.
        """
        key = keyutils_py.generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w1")
        signature = keyutils_py.sign_data(b"stateful message", key)
        for return_lms_index in (False, True):
            with self.subTest(return_lms_index=return_lms_index):
                with self.assertRaisesRegex(ValueError, "Malformed HSS signature"):
                    keyutils_py.get_pq_stateful_sig_index_from_sig(signature[:-1], key, return_lms_index)

    def test_rejects_hss_signature_with_wrong_depth(self):
        """
        GIVEN keys with identical LMS parameters but different hierarchy depths,
        WHEN a single-level signature is inspected using a two-level key,
        THEN neither global nor leaf-only mode reports an index.
        """
        algorithm = "hss_lms_sha256_m32_h5_lmots_sha256_n32_w1"
        signer = keyutils_py.generate_key(algorithm)
        other_key = keyutils_py.generate_key(algorithm, levels=2).public_key()
        signature = keyutils_py.sign_data(b"stateful message", signer)
        for return_lms_index in (False, True):
            with self.subTest(return_lms_index=return_lms_index):
                with self.assertRaisesRegex(InvalidSignature, "levels but key expects"):
                    keyutils_py.get_pq_stateful_sig_index_from_sig(signature, other_key, return_lms_index)

    def test_hss_signature_with_mixed_tree_heights(self):
        """
        GIVEN a two-level HSS signature whose top LMS tree has height 5 and whose bottom tree has height 10,
        WHEN the global index and the leaf are requested,
        THEN only the leaf is returned, and a key with another root height is refused.
        """
        h5, h10 = (f"hss_lms_sha256_m32_h{height}_lmots_sha256_n32_w1" for height in (5, 10))
        top, bottom = keyutils_py.generate_key(h5), keyutils_py.generate_key(h10)
        # RFC 8554 Section 6.2: u32(Nspk) || sig[0] || pub[1] || sig[1]. The 4 bytes cut off are the level count.
        bottom_pub = bottom.public_key().public_bytes_raw()[4:]
        signature = b"\x00\x00\x00\x01" + keyutils_py.sign_data(bottom_pub, top)[4:] + bottom_pub
        keyutils_py.sign_data(b"first", bottom)
        signature += keyutils_py.sign_data(b"second", bottom)[4:]

        key = keyutils_py.generate_key(h5, levels=2).public_key()
        self.assertEqual(keyutils_py.get_pq_stateful_sig_index_from_sig(signature, key, return_lms_index=True), 1)
        with self.assertRaisesRegex(NotImplementedError, "same LMS tree height"):
            keyutils_py.get_pq_stateful_sig_index_from_sig(signature, key)
        other_key = keyutils_py.generate_key(h10, levels=2).public_key()
        with self.assertRaisesRegex(InvalidSignature, "root LMS tree height"):
            keyutils_py.get_pq_stateful_sig_index_from_sig(signature, other_key)

    def test_rejects_index_above_the_tree_capacity(self):
        """
        GIVEN XMSS and XMSSMT signatures whose index field is replaced,
        WHEN the index is the last one of the tree and when it is one higher,
        THEN the first is returned and the second is refused.
        """
        for algorithm, height, length in (("xmss-sha2_10_256", 10, 4), ("xmssmt-sha2_20/4_256", 20, 3)):
            with self.subTest(algorithm=algorithm):
                try:
                    key = keyutils_py.generate_key(algorithm)
                except keyutils_py.MissingOQSDependencyError as exc:
                    self.skipTest(str(exc))
                body = keyutils_py.sign_data(b"message", key)[length:]
                last = 2**height - 1
                signature = last.to_bytes(length, "big") + body
                self.assertEqual(keyutils_py.get_pq_stateful_sig_index_from_sig(signature, key), last)
                with self.assertRaisesRegex(InvalidSignature, "tree capacity"):
                    keyutils_py.get_pq_stateful_sig_index_from_sig((last + 1).to_bytes(length, "big") + body, key)

    def test_rejects_non_stateful_key(self):
        """
        GIVEN an ML-DSA public key,
        WHEN it is passed to the stateful signature index helper,
        THEN the helper rejects that key type.
        """
        public_key = keyutils_py.generate_key("ml-dsa-44").public_key()
        with self.assertRaisesRegex(NotImplementedError, "Unsupported key type for signature index extraction"):
            keyutils_py.get_pq_stateful_sig_index_from_sig(b"", public_key)


class TestHssPrivateKeyFormats(unittest.TestCase):
    def test_hss_pem_preserves_signing_state(self):
        """
        GIVEN single-level and two-level HSS keys that have already signed,
        WHEN they are saved and loaded in plain and password-encrypted PEM,
        THEN the restored keys verify against the original public keys and resume at the next leaf.
        """
        for levels in (1, 2):
            for password in (None, "hss-test-password"):
                with self.subTest(levels=levels, encrypted=password is not None), tempfile.TemporaryDirectory() as tmp:
                    key = keyutils_py.generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w1", levels=levels)
                    public_key = key.public_key()
                    # Checkpoint a two-level key after the first bottom tree rolls over.
                    for _ in range(1 if levels == 1 else 33):
                        keyutils_py.sign_data(b"before saving", key)
                    path = Path(tmp) / "hss.pem"
                    keyutils_py.save_key(key, str(path), password=password)
                    label = b"ENCRYPTED PRIVATE KEY" if password is not None else b"HSS PRIVATE KEY"
                    self.assertTrue(path.read_bytes().startswith(b"-----BEGIN " + label + b"-----\n"))
                    restored = keyutils_py.load_private_key_from_file(str(path), password=password)
                    self.assertEqual(restored.levels, levels)
                    self.assertEqual(restored.public_key(), public_key)
                    self.assertEqual(restored.sigs_remaining, key.sigs_remaining)
                    signature = keyutils_py.sign_data(b"after loading", restored)
                    keyutils_py.verify_signature(public_key, signature, b"after loading")
                    self.assertEqual(public_key.get_leaf_index(signature), 1)

    def test_hss_der_preserves_signing_state(self):
        """
        GIVEN an HSS key that has already signed,
        WHEN its DER PKCS#8 representation is passed to the public OneAsymmetricKey loader,
        THEN the restored key has the same public key and resumes at the next leaf.
        """
        key = keyutils_py.generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w1", levels=2)
        public_key = key.public_key()
        keyutils_py.sign_data(b"before export", key)
        der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8)
        restored = keyutils_py.load_private_key_from_one_asym_key(der)
        self.assertEqual(restored.public_key(), public_key)
        self.assertEqual(restored.sigs_remaining, key.sigs_remaining)
        signature = keyutils_py.sign_data(b"after import", restored)
        keyutils_py.verify_signature(public_key, signature, b"after import")
        self.assertEqual(public_key.get_leaf_index(signature), 1)

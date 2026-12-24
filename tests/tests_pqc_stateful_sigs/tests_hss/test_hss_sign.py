# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

import unittest
from cryptography.exceptions import InvalidSignature

from keyutils_py.keys.stateful_sig_keys import HSSPrivateKey


class TestHSSSigning(unittest.TestCase):
    SHA256_ALG = "hss_lms_sha256_m32_h5_lmots_sha256_n32_w8"
    SHAKE_ALG = "hss_lms_shake_m24_h5_lmots_shake_n24_w4"
    DIFF_HASH_ALG = "hss_lms_shake_m24_h10_lmots_shake_n24_w1"

    def test_sign_and_verify_sha256(self):
        """
        GIVEN an HSS key with SHA-256 hash algorithms.
        WHEN signing and verifying a message,
        THEN should the signature be valid.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=2)
        msg = b"CMP HSS unit test"
        sig = key.sign(msg)
        key.public_key().verify(msg, sig)
        self.assertEqual(key.public_key().get_leaf_index(sig), int.from_bytes(key.used_keys[-1], "big"))

    def test_sign_and_verify_shake(self):
        """
        GIVEN an HSS key with SHAKE hash algorithms.
        WHEN signing and verifying a message,
        THEN should the signature be valid.
        """
        key = HSSPrivateKey(self.SHAKE_ALG, levels=2)
        msg = b"HSS SHAKE message"
        sig = key.sign(msg)
        key.public_key().verify(msg, sig)

    def test_verify_refuses_bytes_after_the_signature(self):
        """
        GIVEN a valid HSS signature followed by one more byte.
        WHEN verifying it (RFC 8554, Algorithm 6a: a signature has exactly one length),
        THEN should the verification fail.
        """
        for alg_name, levels in ((self.SHA256_ALG, 2), (self.SHAKE_ALG, 1), (self.SHAKE_ALG, 2)):
            with self.subTest(alg_name=alg_name, levels=levels):
                key = HSSPrivateKey(alg_name, levels=levels)
                msg = b"trailing bytes"
                sig = key.sign(msg)
                with self.assertRaises(InvalidSignature):
                    key.public_key().verify(msg, sig + b"\x00")

    def test_sign_and_verify_mixed_hash(self):
        """
        GIVEN an HSS key with mixed hash algorithms.
        WHEN signing and verifying a message,
        THEN should the signature be valid.
        """
        key = HSSPrivateKey(self.DIFF_HASH_ALG, levels=2)
        msg = b"HSS SHAKE message"
        sig = key.sign(msg)
        key.public_key().verify(msg, sig)

    def test_used_keys_returns_copy_and_isolated(self):
        """
        GIVEN an HSS key.
        WHEN accessing used_keys and modifying the returned list,
        THEN should the internal state of the key remain unchanged.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=2)
        sig = key.sign(b"tracking test")
        original_used = key.used_keys
        self.assertGreater(len(original_used), 0)
        original_used.append(b"tamper")
        self.assertNotEqual(key.used_keys[-1], b"tamper")
        key.public_key().verify(b"tracking test", sig)

    def test_correctly_sign_and_verify_with_length_8(self):
        """
        GIVEN an HSS key with 8 levels, the maximum of RFC 8554.
        WHEN signing and verifying a message,
        THEN should the signature be valid.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=8)
        msg = b"Test message for HSS key with 8 levels"
        sig = key.sign(msg)
        key.public_key().verify(data=msg, signature=sig)

    def test_invalid_sign_and_verify_with_length_8(self):
        """
        GIVEN an HSS key with 8 levels, the maximum of RFC 8554.
        WHEN signing a message and verifying with a different message,
        THEN should the verification fail.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=8)
        msg = b"Test message for HSS key with 8 levels"
        sig = key.sign(msg)
        with self.assertRaises(InvalidSignature) as cm:
            key.public_key().verify(b"Different message", sig)
        # The liboqs and the pyhsslms verifier spell "Signature" differently.
        self.assertIn("hss signature verification failed", str(cm.exception).lower())

    def test_verify_rejects_signature_with_9_levels(self):
        """
        GIVEN an HSS key with 9 levels, which RFC 8554 does not allow.
        WHEN verifying a signature made with it,
        THEN should the verification fail.

        RFC 8554, Section 6: "The number of levels is denoted as L and is between one and eight, inclusive."
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=9)
        msg = b"Test message for HSS key with 9 levels"
        sig = key.sign(msg)
        with self.assertRaises(InvalidSignature) as cm:
            key.public_key().verify(data=msg, signature=sig)
        self.assertIn("Malformed HSS signature", str(cm.exception))


    def test_verify_fails_on_modified_signature(self):
        """
        GIVEN an HSS key and a valid signature.
        WHEN the signature is modified.
        THEN should the verification fail.
        """
        key = HSSPrivateKey(self.SHA256_ALG, levels=2)
        msg = b"Integrity check"
        sig = bytearray(key.sign(msg))
        # Corrupt one byte safely inside payload
        if len(sig) > 10:
            sig[10] ^= 0xFF
        with self.assertRaises(InvalidSignature):
            key.public_key().verify(msg, bytes(sig))


    def test_sign_and_verify_multilevel_through_exhaustion(self):
        """
        GIVEN a two-level HSS key.
        WHEN signing and verifying a message for every available signature,
        THEN each signature verifies and no signatures remain.
        """
        key = HSSPrivateKey("hss_lms_sha256_m32_h5_lmots_sha256_n32_w1", levels=2)
        message = b"Multilevel HSS signature verification"
        for _ in range(key.max_sig_size):
            signature = key.sign(message)
            key.public_key().verify(message, signature)
        self.assertEqual(key.sigs_remaining, 0)


if __name__ == "__main__":
    unittest.main()
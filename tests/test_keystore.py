# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""End-to-end load/save round-trip covering all three families.

Adapted from ``unit_tests/.../test_xmss_xmssmt_key_loading_file.py`` plus the
HSS portion of ``tests_keys_related/tests_key_loading/test_load_key_from_file.py``.
"""

import base64
import os
import tempfile
import unittest

from keyutils_py.utils import OQS_AVAILABLE, decode_pem_string, encode_to_der, try_decode_pyasn1
from keyutils_py.keys.key_pyasn1_utils import MAX_PBKDF2_ITERATIONS
from keyutils_py.keys.stateful_sig_keys import (
    HSSPrivateKey,
    XMSSMTPrivateKey,
    XMSSPrivateKey,
)
from keyutils_py import load_private_key_from_file, save_key
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5208, rfc8018

from tests.conftest import HSS_KEYS_DIR, discover_xmss_xmssmt_key_paths


class TestRoundTrip(unittest.TestCase):
    def test_save_and_load_hss(self):
        """GIVEN a fresh HSS key / WHEN saving and reloading / THEN keys match."""
        key = HSSPrivateKey("hss_lms_sha256_m32_h5_lmots_sha256_n32_w8", levels=2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "hss.pem")
            save_key(key, path, password="test-pwd-123")
            reloaded = load_private_key_from_file(path, password="test-pwd-123")
        self.assertEqual(reloaded.name, key.name)
        self.assertEqual(reloaded.public_key().public_bytes_raw(), key.public_key().public_bytes_raw())

    def test_load_hss_fixture_directory(self):
        """GIVEN the bundled hss_keys directory / WHEN loading every PEM / THEN all keys load."""
        any_loaded = False
        for entry in sorted(os.listdir(HSS_KEYS_DIR)):
            if not entry.endswith(".pem"):
                continue
            path = os.path.join(HSS_KEYS_DIR, entry)
            key = load_private_key_from_file(path)
            self.assertIsInstance(key, HSSPrivateKey)
            any_loaded = True
        self.assertTrue(any_loaded, "No HSS fixture keys found under HSS_KEYS_DIR")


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
        """Save one HSS key with a password once and keep the encrypted PEM."""
        key = HSSPrivateKey("hss_lms_sha256_m32_h5_lmots_sha256_n32_w8", levels=2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "hss.pem")
            save_key(key, path, password="pw")
            with open(path, "rb") as fh:
                cls.enc = fh.read()

    def _load(self, pem: bytes):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tampered.pem")
            with open(path, "wb") as fh:
                fh.write(pem)
            return load_private_key_from_file(path, password="pw")

    def test_untampered_file_loads(self):
        """GIVEN the unmodified encrypted file / WHEN loaded / THEN it loads (the helper is sound)."""
        self.assertIsInstance(self._load(self.enc), HSSPrivateKey)

    def test_iteration_count_above_limit_is_refused(self):
        """GIVEN an iteration count above the limit / WHEN loaded / THEN ValueError before any derivation."""
        with self.assertRaisesRegex(ValueError, "iteration count"):
            self._load(_tamper_pbkdf2(self.enc, iterations=MAX_PBKDF2_ITERATIONS + 1))

    def test_key_length_other_than_32_is_refused(self):
        """GIVEN a keyLength that does not match AES-256 / WHEN loaded / THEN ValueError."""
        with self.assertRaisesRegex(ValueError, "keyLength"):
            self._load(_tamper_pbkdf2(self.enc, key_length=16))


@unittest.skipUnless(OQS_AVAILABLE, "liboqs (oqs) is not installed; XMSS/XMSSMT tests skipped")
class TestXMSSXMSSMTLoading(unittest.TestCase):
    def test_xmss_loading_from_fixture(self):
        """GIVEN bundled XMSS PEMs / WHEN loaded / THEN names match."""
        keys = discover_xmss_xmssmt_key_paths()
        any_xmss = False
        for alg_name, path in keys.items():
            if not alg_name.startswith("xmss-"):
                continue
            with self.subTest(alg=alg_name):
                priv = load_private_key_from_file(path)
                self.assertEqual(priv.name, alg_name)
                self.assertIsInstance(priv, XMSSPrivateKey)
                any_xmss = True
        if not any_xmss:
            self.skipTest("No XMSS fixtures discovered for the enabled liboqs mechanisms")

    def test_xmssmt_loading_from_fixture(self):
        """GIVEN bundled XMSSMT PEMs / WHEN loaded / THEN names match."""
        keys = discover_xmss_xmssmt_key_paths()
        any_xmssmt = False
        for alg_name, path in keys.items():
            if not alg_name.startswith("xmssmt-"):
                continue
            with self.subTest(alg=alg_name):
                priv = load_private_key_from_file(path)
                self.assertEqual(priv.name, alg_name)
                self.assertIsInstance(priv, XMSSMTPrivateKey)
                any_xmssmt = True
        if not any_xmssmt:
            self.skipTest("No XMSSMT fixtures discovered for the enabled liboqs mechanisms")


if __name__ == "__main__":
    unittest.main()

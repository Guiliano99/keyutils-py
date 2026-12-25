# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""An SLH-DSA private key is exported as SK.seed || SK.prf || PK.seed || PK.root (RFC 9909 Section 7)."""

import base64
import os
import tempfile
import unittest

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from pyasn1.codec.der import decoder
from pyasn1_alt_modules import rfc5958

from keyutils_py import (
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    private_key_to_private_numbers,
    save_key,
    sign_data,
    verify_signature,
)
from keyutils_py.data import PQ_KEYS_DIR
from keyutils_py.enums import KeySaveType
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.factories import PQKeyFactory

# RFC 9909 Appendix C.2: id-slh-dsa-sha2-128s, without the public key.
RFC_9909_KEY = base64.b64decode(
    "MFICAQAwCwYJYIZIAWUDBAMUBECiJjvKRYYINlIxYASVI9YhZ3+tkNUetgZ6Mn4N"
    "HmSlASuBCex3fKpOHwJMz8+Ul9mRgFCSgPQlavKwevgCibSU"
)


def _private_key_field(der: bytes) -> bytes:
    return decoder.decode(der, asn1Spec=rfc5958.OneAsymmetricKey())[0]["privateKey"].asOctets()


class TestSLHDSAPrivateKeyFormat(unittest.TestCase):
    """The exported key has 4n octets; the seed form stays available on request."""

    def _saved_field(self, key, **kwargs) -> bytes:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "key.pem")
            save_key(key, path, password=None, **kwargs)
            self.assertEqual(load_private_key_from_file(path).public_key(), key.public_key())
            with open(path, "rb") as file:
                return _private_key_field(base64.b64decode(b"".join(file.read().splitlines()[1:-1])))

    def test_rfc_9909_example_round_trip(self):
        """
        GIVEN the example private key of RFC 9909 Appendix C.2.
        WHEN loading and exporting it with private_bytes and save_key,
        THEN the privateKey field is the one of the RFC.
        """
        expected = _private_key_field(RFC_9909_KEY)
        key = load_private_key_from_one_asym_key(RFC_9909_KEY)
        exported = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        self.assertEqual(_private_key_field(exported), expected)
        self.assertEqual(self._saved_field(key), expected)

    def test_generated_key_exports_the_full_key(self):
        """
        GIVEN generated SLH-DSA keys with n = 16, 24 and 32.
        WHEN exporting them with private_bytes and save_key,
        THEN the privateKey field has 4n octets, and the seed only with save_type "seed".
        """
        for name, n in (("slh-dsa-sha2-128f", 16), ("slh-dsa-shake-192f", 24), ("slh-dsa-sha2-256f", 32)):
            with self.subTest(name=name):
                key = generate_key(name)
                exported = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
                self.assertEqual(len(_private_key_field(exported)), 4 * n)
                self.assertEqual(self._saved_field(key), _private_key_field(exported))
                self.assertEqual(self._saved_field(key, save_type="seed"), _private_key_field(exported)[: 3 * n])

    def test_key_from_seed_and_public_key_exports_the_full_key(self):
        """
        GIVEN an SLH-DSA private key built from the seed and the public key.
        WHEN exporting it and signing with it,
        THEN the export equals the one of the original key and the signature verifies.
        """
        key = generate_key("slh-dsa-sha2-128f")
        seed = private_key_to_private_numbers(key)
        copy = type(key)(key.name, seed=seed, public_key=key.public_key().public_bytes_raw())
        arguments = (Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        self.assertEqual(copy.private_bytes(*arguments), key.private_bytes(*arguments))
        verify_signature(key.public_key(), sign_data(b"data", copy), b"data")

    def test_seed_survives_the_full_form(self):
        """
        GIVEN the seed-only fixture of an earlier release.
        WHEN loading it, exporting the full key and loading that,
        THEN the seed is still available.
        """
        old = load_private_key_from_file(os.path.join(PQ_KEYS_DIR, "private-key-slh-dsa-sha2-128f-seed.pem"))
        full = old.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        new = load_private_key_from_one_asym_key(full)
        self.assertEqual(new.public_key(), old.public_key())
        self.assertEqual(private_key_to_private_numbers(new), private_key_to_private_numbers(old))

    def test_export_check_accepts_the_export(self):
        """
        GIVEN an SLH-DSA key exported with each save_type.
        WHEN checking the privateKey field with validate_pq_key_export,
        THEN the exported bytes are accepted and changed bytes are refused.
        """
        key = generate_key("slh-dsa-sha2-128f")
        for save_type in KeySaveType:
            with self.subTest(save_type=save_type):
                field = self._saved_field(key, save_type=save_type.value)
                PQKeyFactory.validate_pq_key_export(key, field, save_type)
                with self.assertRaises(InvalidKeyData):
                    PQKeyFactory.validate_pq_key_export(key, field[:-1] + bytes([field[-1] ^ 1]), save_type)


if __name__ == "__main__":
    unittest.main()

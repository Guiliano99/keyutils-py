# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""The DER of saved ML-DSA (RFC 9881) and ML-KEM (RFC 9935) private keys is the DER of the stored key files."""

import base64
import os
import tempfile
import unittest

from pyasn1_alt_modules import rfc5958

from keyutils_py import load_private_key_from_file, save_key
from keyutils_py.asn1utils import encode_to_der, try_decode_pyasn1
from keyutils_py.data import PQ_KEYS_DIR
from keyutils_py.keys.key_pyasn1_utils import decrypt_private_key_pkcs8_pem

ALGORITHMS = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "ml-kem-512", "ml-kem-768", "ml-kem-1024")


def _stored_path(alg: str, form: str) -> str:
    return os.path.join(PQ_KEYS_DIR, f"private-key-{alg}-{form}.pem")


def _stored_der(alg: str, form: str) -> bytes:
    with open(_stored_path(alg, form), "rb") as file:
        return decrypt_private_key_pkcs8_pem(file.read(), "11111")


def _decode(der: bytes) -> rfc5958.OneAsymmetricKey:
    one_asym_key, rest = try_decode_pyasn1(der, rfc5958.OneAsymmetricKey())
    assert rest == b""
    return one_asym_key


class TestMLPrivateKeyFormat(unittest.TestCase):
    """The seed, expandedKey and both forms of the private key CHOICE."""

    def _saved_der(self, key, save_type: str) -> bytes:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "key.pem")
            save_key(key, path, password=None, save_type=save_type)
            self.assertEqual(load_private_key_from_file(path), key)
            with open(path, "rb") as file:
                return base64.b64decode(b"".join(file.read().splitlines()[1:-1]))

    def test_stored_key_is_saved_with_the_same_der(self):
        """
        GIVEN the stored seed and raw key files of every ML-DSA and ML-KEM parameter set.
        WHEN loading a file and saving the key in the same form,
        THEN the DER is the one of the file.
        """
        for alg in ALGORITHMS:
            for form in ("seed", "raw"):
                with self.subTest(alg=alg, form=form):
                    key = load_private_key_from_file(_stored_path(alg, form))
                    self.assertEqual(self._saved_der(key, form), _stored_der(alg, form))

    def test_both_form_holds_the_stored_seed_and_expanded_key(self):
        """
        GIVEN the stored seed file and raw file of the same key.
        WHEN loading the seed file and saving the key as seed_and_raw,
        THEN the private key is a SEQUENCE of the two stored values.
        """
        for alg in ALGORITHMS:
            with self.subTest(alg=alg):
                expected = _decode(_stored_der(alg, "seed"))
                # The seed is `[0] IMPLICIT` in the CHOICE and a plain OCTET STRING in the SEQUENCE.
                seed = b"\x04" + expected["privateKey"].asOctets()[1:]
                content = seed + _decode(_stored_der(alg, "raw"))["privateKey"].asOctets()
                expected["privateKey"] = b"\x30\x82" + len(content).to_bytes(2, "big") + content

                key = load_private_key_from_file(_stored_path(alg, "seed"))
                self.assertEqual(self._saved_der(key, "seed_and_raw"), encode_to_der(expected))


if __name__ == "__main__":
    unittest.main()

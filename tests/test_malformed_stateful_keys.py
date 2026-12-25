# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Malformed stateful hash-based keys are refused with ``InvalidKeyData`` by the public loaders."""

import unittest

from keyutils_py import load_private_key_from_one_asym_key, load_public_key_from_spki
from keyutils_py.asn1utils import prepare_bit_string
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.oids import PQ_NAME_2_OID
from keyutils_py.utils import OQS_AVAILABLE
from pyasn1_alt_modules import rfc5280, rfc5958


def _one_asym_key(family: str, private_key: bytes) -> rfc5958.OneAsymmetricKey:
    structure = rfc5958.OneAsymmetricKey()
    structure["version"] = 0
    structure["privateKeyAlgorithm"]["algorithm"] = PQ_NAME_2_OID[family]
    structure["privateKey"] = private_key
    return structure


def _spki(family: str, public_key: bytes) -> rfc5280.SubjectPublicKeyInfo:
    structure = rfc5280.SubjectPublicKeyInfo()
    structure["algorithm"]["algorithm"] = PQ_NAME_2_OID[family]
    structure["subjectPublicKey"] = prepare_bit_string(public_key)
    return structure


@unittest.skipUnless(OQS_AVAILABLE, "XMSS and XMSSMT require liboqs")
class TestUnknownXMSSParameterSet(unittest.TestCase):
    """The first four bytes of an XMSS or XMSSMT key name its parameter set."""

    def test_unknown_parameter_set_raises_invalid_key_data(self):
        """GIVEN XMSS and XMSSMT keys that are empty or name an unknown or unsupported parameter set.

        WHEN the public or the private key is loaded.
        THEN InvalidKeyData is raised.
        """
        # 0x21 is XMSSMT-SHA2_20/2_192 of NIST SP 800-208, whose parameters the package does not have.
        for family, ids in (("xmss", (0, 0xFFFFFFFF)), ("xmssmt", (0, 0x21, 0xFFFFFFFF))):
            for data in (b"", *(alg_id.to_bytes(4, "big") + bytes(64) for alg_id in ids)):
                with self.subTest(family=family, data=data[:4].hex()):
                    with self.assertRaises(InvalidKeyData):
                        load_public_key_from_spki(_spki(family, data))
                    with self.assertRaises(InvalidKeyData):
                        load_private_key_from_one_asym_key(_one_asym_key(family, data))


if __name__ == "__main__":
    unittest.main()

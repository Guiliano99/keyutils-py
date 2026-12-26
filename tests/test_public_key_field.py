# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""The public key field of a private key (RFC 5958) and of a certificate template (RFC 4211)."""

import os
import unittest

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from keyutils_py import (
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
)
from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.types import DSAPrivateKey
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import tag, univ
from pyasn1_alt_modules import rfc4211, rfc5280, rfc5958

DH_KEY = os.path.join(KEYS_DIR, "trad_keys", "private-key-dh-ffdhe2048.pem")


def _spki(public_key) -> rfc5280.SubjectPublicKeyInfo:
    """Return the decoded SubjectPublicKeyInfo of ``public_key``."""
    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return decoder.decode(der, rfc5280.SubjectPublicKeyInfo())[0]


def _set_public_key(structure: rfc5958.OneAsymmetricKey, bits: univ.BitString) -> rfc5958.OneAsymmetricKey:
    """Make ``structure`` a version 1 structure with ``bits`` as its public key and return it."""
    structure["version"] = 1
    structure["publicKey"] = bits.subtype(implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1))
    return structure


class TestPublicKeyField(unittest.TestCase):
    """The loaders with DSA, DH and ML-DSA keys."""

    @classmethod
    def setUpClass(cls):
        """Generate or load the traditional keys."""
        cls.trad_keys = {"dsa": DSAPrivateKey.generate(), "dh": load_private_key_from_file(DH_KEY, password=None)}

    def test_public_key_with_unused_bits(self):
        """
        GIVEN an ML-DSA private key whose public key starts with a zero bit, which is left out,
        WHEN it is loaded,
        THEN InvalidKeyData is raised, although the bits that are left are right.
        """
        key = generate_key("ml-dsa-44")
        while _spki(key.public_key())["subjectPublicKey"][0]:
            key = generate_key("ml-dsa-44")
        bits = tuple(_spki(key.public_key())["subjectPublicKey"])
        structure = _set_public_key(prepare_one_asymmetric_key(key), univ.BitString(bits[1:]))
        with self.assertRaisesRegex(InvalidKeyData, "unused bits"):
            load_private_key_from_one_asym_key(encoder.encode(structure))

    def test_empty_public_key(self):
        """
        GIVEN a DSA and a DH private key with an empty public key,
        WHEN it is loaded,
        THEN InvalidKeyData is raised.
        """
        for name, key in self.trad_keys.items():
            der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
            structure = _set_public_key(decoder.decode(der, rfc5958.OneAsymmetricKey())[0], univ.BitString(""))
            with self.subTest(name), self.assertRaises(InvalidKeyData):
                load_private_key_from_one_asym_key(structure)

    def test_public_key_in_a_cert_template(self):
        """
        GIVEN a DSA and a DH public key in the publicKey field of a decoded CertTemplate,
        WHEN the field, which has the tag of the CertTemplate, is loaded,
        THEN the key comes back.
        """
        for name, key in self.trad_keys.items():
            spki = _spki(key.public_key())
            template = rfc4211.CertTemplate()
            for field, value in spki.items():
                template["publicKey"][field] = value
            template = decoder.decode(encoder.encode(template), rfc4211.CertTemplate())[0]
            with self.subTest(name):
                self.assertEqual(_spki(load_public_key_from_spki(template["publicKey"])), spki)


if __name__ == "__main__":
    unittest.main()

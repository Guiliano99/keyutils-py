# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Composite keys keep to the combinations and identifiers that are registered for them."""

import unittest

from keyutils_py import generate_key, sign_with_alg_id, verify_signature_with_alg_id
from keyutils_py.exceptions import BadSigAlgID, InvalidKeyCombination
from keyutils_py.oids import COMPOSITE_SIG_NAME_TO_OID, PQ_NAME_2_OID
from pyasn1_alt_modules import rfc5280


def _alg_id(oid) -> rfc5280.AlgorithmIdentifier:
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    return alg_id


class TestGenerateCompositeKey(unittest.TestCase):
    def test_unregistered_combination_raises_invalid_key_combination(self):
        """GIVEN names of composite combinations that have no registered OID.
        WHEN a key is generated.
        THEN InvalidKeyCombination.
        """
        for alg in (
            "composite-sig-ml-dsa-87-ed25519",
            "composite-sig-ml-dsa-44-ed448",
            "composite-sig-ml-dsa-87-rsa2048",
            "composite-kem-ml-kem-1024-x25519",
            "composite-kem-ml-kem-1024-rsa2048",
        ):
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyCombination):
                generate_key(alg)


class TestCompositeSignatureAlgorithmIdentifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ecdsa_key = generate_key("composite-sig-ml-dsa-44-ecdsa-secp256r1")
        cls.rsa_key = generate_key("composite-sig-ml-dsa-44-rsa2048")
        cls.other_oids = (
            COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-ed25519"],
            PQ_NAME_2_OID["ml-dsa-44"],
        )

    def test_rsa_oid_selects_the_padding(self):
        """GIVEN a composite key with an RSA half and its two OIDs, for PKCS#1 v1.5 and for RSASSA-PSS.
        WHEN data is signed under each OID.
        THEN the signature uses the padding of that OID and verifies under it.
        """
        for name, use_pss in (
            ("composite-sig-ml-dsa-44-rsa2048", False),
            ("composite-sig-ml-dsa-44-rsa2048-pss", True),
        ):
            with self.subTest(name=name):
                alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[name])
                signature = sign_with_alg_id(self.rsa_key, alg_id, b"data")
                verify_signature_with_alg_id(self.rsa_key.public_key(), alg_id, b"data", signature)
                self.rsa_key.public_key().verify(b"data", signature, use_pss=use_pss)

    def test_signing_under_another_oid_raises_bad_sig_alg_id(self):
        """GIVEN a composite key and the OIDs of another composite combination and of ML-DSA.
        WHEN data is signed under one of them.
        THEN BadSigAlgID.
        """
        for oid in self.other_oids:
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                sign_with_alg_id(self.ecdsa_key, _alg_id(oid), b"data")

    def test_verifying_under_another_oid_raises_bad_sig_alg_id(self):
        """GIVEN a valid composite signature and the OIDs of another composite combination and of ML-DSA.
        WHEN it is verified under one of them.
        THEN BadSigAlgID.
        """
        signature = self.ecdsa_key.sign(b"data")
        for oid in self.other_oids:
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                verify_signature_with_alg_id(self.ecdsa_key.public_key(), _alg_id(oid), b"data", signature)


if __name__ == "__main__":
    unittest.main()

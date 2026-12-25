# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Composite keys keep to the combinations and identifiers that are registered for them."""

import unittest

import keyutils_py as keys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from keyutils_py import (
    generate_key,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
    prepare_spki,
    sign_data,
    sign_with_alg_id,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.exceptions import BadSigAlgID, BadSigAlgIDParams, InvalidKeyCombination
from keyutils_py.oids import COMPOSITE_SIG_NAME_TO_OID, PQ_NAME_2_OID
from pyasn1.type import univ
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
            "composite-kem-frodokem-976-shake-x448",
            "composite-kem-frodokem-1344-aes-rsa3072",
        ):
            with self.subTest(alg=alg), self.assertRaises(InvalidKeyCombination):
                generate_key(alg)

    def test_every_ecdsa_combination_is_generated_from_its_parts(self):
        """GIVEN the ML-DSA name and the curve of every composite signature algorithm with ECDSA.
        WHEN a key is generated from these parts.
        THEN it has the name of that algorithm.
        """
        ecdsa_names = [name for name in COMPOSITE_SIG_NAME_TO_OID if "-ecdsa-" in name]
        self.assertIn("composite-sig-ml-dsa-87-ecdsa-secp521r1", ecdsa_names)
        for name in ecdsa_names:
            with self.subTest(name=name):
                pq_name, curve = name.removeprefix("composite-sig-").split("-ecdsa-")
                key = generate_key("composite-sig", pq_name=pq_name, trad_name="ecdsa", curve=curve)
                self.assertEqual(key.name, name)

    def test_p521_key_gets_an_ml_dsa_87_key(self):
        """GIVEN an existing ECDSA key on secp521r1.
        WHEN a composite signature key is generated for it.
        THEN it is combined with ML-DSA-87, and its signature verifies.
        """
        trad_key = ec.generate_private_key(ec.SECP521R1())
        key = generate_key("composite-sig", trad_key=trad_key)
        self.assertEqual(key.name, "composite-sig-ml-dsa-87-ecdsa-secp521r1")
        self.assertIs(key.trad_key, trad_key)
        key.public_key().verify(data=b"message", signature=key.sign(b"message"))


class TestCompositeKeyWithUnregisteredRsaSize(unittest.TestCase):
    """The cmp-test-suite sends such keys to a CA, which has to reject them."""

    @classmethod
    def setUpClass(cls):
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        cls.key = generate_key("composite-sig", trad_key=cls.rsa_key, pq_key=generate_key("ml-dsa-44"))

    def test_private_key_can_be_built_and_used_for_a_request(self):
        """GIVEN an RSA key of 1024 bits, which no composite combination has.
        WHEN a composite signature key is generated with it, with and without an ML-DSA key.
        THEN the key keeps the RSA key, signs, and gives an SPKI with the OID of the nearest size.
        """
        for key in (self.key, generate_key("composite-sig", trad_key=self.rsa_key)):
            self.assertIs(key.trad_key, self.rsa_key)
            self.assertEqual(key.pq_key.name, "ml-dsa-44")
            self.assertTrue(sign_data(b"data", key))
            oid = prepare_spki(key)["algorithm"]["algorithm"]
            self.assertEqual(oid, COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-rsa2048"])

    def test_every_other_use_raises_invalid_key_combination(self):
        """GIVEN a composite signature key with an RSA half of 1024 bits.
        WHEN its signature is verified, its SPKI is loaded, or the key is encoded for saving.
        THEN InvalidKeyCombination.
        """
        signature = sign_data(b"data", self.key)
        for name, call in (
            ("verify", lambda: verify_signature(self.key.public_key(), signature, b"data")),
            ("load", lambda: load_public_key_from_spki(prepare_spki(self.key))),
            ("save", lambda: prepare_one_asymmetric_key(self.key)),
        ):
            with self.subTest(name=name), self.assertRaises(InvalidKeyCombination):
                call()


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


class TestVerifyCompositeSignatureWithKeys(unittest.TestCase):
    def test_verifies_registered_component_keys_in_either_order(self):
        """GIVEN separate public components from EdDSA and RSA composites.
        WHEN signatures are verified under their exact composite OIDs in either key order.
        THEN both orders work and each RSA OID uses its own padding.
        """
        for name, signature_names in (
            ("composite-sig-ml-dsa-44-ed25519", ("composite-sig-ml-dsa-44-ed25519",)),
            (
                "composite-sig-ml-dsa-44-rsa2048",
                ("composite-sig-ml-dsa-44-rsa2048", "composite-sig-ml-dsa-44-rsa2048-pss"),
            ),
        ):
            key = generate_key(name)
            public = key.public_key()
            for signature_name in signature_names:
                alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[signature_name])
                signature = sign_with_alg_id(key, alg_id, b"message")
                for first, second in ((public.pq_key, public.trad_key), (public.trad_key, public.pq_key)):
                    with self.subTest(signature_name=signature_name, first=type(first).__name__):
                        self.assertIsNone(
                            keys.verify_composite_signature_with_keys(b"message", signature, alg_id, first, second)
                        )

    def test_requires_both_component_signatures_to_verify(self):
        """GIVEN a valid signature and a replacement public key for either half.
        WHEN verifying with one correct key and one wrong key of the correct type.
        THEN neither half can make verification succeed on its own.
        """
        name = "composite-sig-ml-dsa-44-ed25519"
        key = generate_key(name)
        alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[name])
        public = key.public_key()
        signature = sign_with_alg_id(key, alg_id, b"message")
        for first, second in (
            (generate_key("ml-dsa-44").public_key(), public.trad_key),
            (public.pq_key, ed25519.Ed25519PrivateKey.generate().public_key()),
        ):
            with self.subTest(first=type(first).__name__), self.assertRaises(InvalidSignature):
                keys.verify_composite_signature_with_keys(b"message", signature, alg_id, first, second)

    def test_rejects_mismatched_oid_parameters_and_component_types(self):
        """GIVEN a valid signature, wrong algorithm identifiers, and two PQ keys.
        WHEN verifying with invalid algorithm or key inputs.
        THEN the exact validation stage supplies the expected error.
        """
        name = "composite-sig-ml-dsa-44-ed25519"
        key = generate_key(name)
        alg_id = _alg_id(COMPOSITE_SIG_NAME_TO_OID[name])
        public = key.public_key()
        signature = sign_with_alg_id(key, alg_id, b"message")
        with self.assertRaises(InvalidKeyCombination):
            keys.verify_composite_signature_with_keys(b"message", signature, alg_id, public.pq_key, public.pq_key)
        for oid in (PQ_NAME_2_OID["ml-dsa-44"], COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-rsa2048"]):
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgID):
                keys.verify_composite_signature_with_keys(
                    b"message", signature, _alg_id(oid), public.pq_key, public.trad_key
                )
        alg_id["parameters"] = univ.Null("")
        with self.assertRaises(BadSigAlgIDParams):
            keys.verify_composite_signature_with_keys(b"message", signature, alg_id, public.pq_key, public.trad_key)


if __name__ == "__main__":
    unittest.main()

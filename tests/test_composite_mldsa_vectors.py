# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Composite ML-DSA keys and signatures are those of RFC 10073 Appendix E."""

import json
import os
import unittest

from cryptography.exceptions import InvalidSignature
from keyutils_py import (
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
    sign_data,
    sign_with_alg_id,
    try_decode_pyasn1,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.oids import COMPOSITE_SIG_NAME_TO_OID
from keyutils_py.utils import encode_to_der
from pyasn1_alt_modules import rfc5280, rfc5958

_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "composite_mldsa_vectors.json")


class TestCompositeMLDSAVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(_VECTORS, encoding="ascii") as file:
            data = json.load(file)
        cls.message = bytes.fromhex(data["m"])
        cls.ctx = bytes.fromhex(data["ctx"])
        # Each vector with its certificate and the public key of the certificate.
        cls.vectors = []
        for vector in data["tests"]:
            cert, _ = try_decode_pyasn1(bytes.fromhex(vector["x5c"]), rfc5280.Certificate())
            public_key = load_public_key_from_spki(cert["tbsCertificate"]["subjectPublicKeyInfo"])
            cls.vectors.append((vector, cert, public_key))

    def test_every_algorithm_of_the_rfc_has_a_vector(self):
        """GIVEN the vectors.
        WHEN the OIDs of their certificates are compared with the registered algorithms.
        THEN each of the 18 algorithms has one vector.
        """
        oids = [str(cert["signatureAlgorithm"]["algorithm"]) for _, cert, _ in self.vectors]
        self.assertEqual(len(oids), 18)
        self.assertEqual(set(oids), {str(oid) for oid in COMPOSITE_SIG_NAME_TO_OID.values()})

    def test_signature_without_context(self):
        """GIVEN the signature of each vector over the message.
        WHEN it is verified with the algorithm of the certificate, also over another message.
        THEN it is valid for the message only.
        """
        for vector, cert, public_key in self.vectors:
            with self.subTest(alg=vector["tcId"]):
                alg_id, signature = cert["signatureAlgorithm"], bytes.fromhex(vector["s"])
                verify_signature_with_alg_id(public_key, alg_id, self.message, signature)
                with self.assertRaises(InvalidSignature):
                    verify_signature_with_alg_id(public_key, alg_id, self.message + b"!", signature)

    def test_signature_with_context(self):
        """GIVEN the signature of each vector with a context string.
        WHEN it is verified with and without the context.
        THEN it is valid with the context only.
        """
        for vector, _, public_key in self.vectors:
            with self.subTest(alg=vector["tcId"]):
                signature, use_pss = bytes.fromhex(vector["sWithContext"]), "PSS" in vector["tcId"]
                verify_signature(public_key, signature, self.message, ctx=self.ctx, use_pss=use_pss)
                with self.assertRaises(InvalidSignature):
                    verify_signature(public_key, signature, self.message, use_pss=use_pss)

    def test_self_signed_certificate(self):
        """GIVEN the self-signed certificate of each vector.
        WHEN its signature is verified with its own key.
        THEN it is valid.
        """
        for vector, cert, public_key in self.vectors:
            with self.subTest(alg=vector["tcId"]):
                verify_signature_with_alg_id(
                    public_key,
                    cert["signatureAlgorithm"],
                    encode_to_der(cert["tbsCertificate"]),
                    cert["signature"].asOctets(),
                )

    def test_private_key(self):
        """GIVEN the PKCS #8 private key of each vector.
        WHEN it is loaded and exported again.
        THEN it belongs to the certificate, and the private key octets do not change.
        """
        for vector, _, public_key in self.vectors:
            with self.subTest(alg=vector["tcId"]):
                one_asym_key, _ = try_decode_pyasn1(bytes.fromhex(vector["sk_pkcs8"]), rfc5958.OneAsymmetricKey())
                private_key = load_private_key_from_one_asym_key(one_asym_key)
                self.assertEqual(private_key.public_key(), public_key)
                # Not the whole PKCS #8: a key with RSA is always exported with the OID of its RSASSA-PSS algorithm.
                exported = prepare_one_asymmetric_key(private_key, version="v1")
                self.assertEqual(exported["privateKey"].asOctets(), one_asym_key["privateKey"].asOctets())

    def test_new_signature_of_the_private_key(self):
        """GIVEN the private key of each vector.
        WHEN it signs the message, with and without the context.
        THEN the key of the certificate verifies both signatures.
        """
        for vector, cert, public_key in self.vectors:
            with self.subTest(alg=vector["tcId"]):
                private_key = load_private_key_from_one_asym_key(bytes.fromhex(vector["sk_pkcs8"]))
                alg_id, use_pss = cert["signatureAlgorithm"], "PSS" in vector["tcId"]
                signature = sign_with_alg_id(private_key, alg_id, self.message)
                verify_signature_with_alg_id(public_key, alg_id, self.message, signature)
                signature = sign_data(self.message, private_key, ctx=self.ctx, use_pss=use_pss)
                verify_signature(public_key, signature, self.message, ctx=self.ctx, use_pss=use_pss)


if __name__ == "__main__":
    unittest.main()

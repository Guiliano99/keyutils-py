# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for the SHA-1 policy of ``verify_signature_with_alg_id``: refused unless ``allow_sha1=True``.

``cryptography`` makes the signatures that are verified and verifies the ones that the package makes.
"""

import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from keyutils_py import (
    SIG_ALG_OID_2_INFO,
    sign_with_alg_id,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.compute import verify_rsassa_pss_from_alg_id
from keyutils_py.exceptions import BadAlg, BadSigAlgID, BadSigAlgIDParams
from keyutils_py.keyutils import prepare_alg_id, prepare_rsa_pss_alg_id
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc4055, rfc5280, rfc8017, rfc9481

DATA = b"SHA-1 verification policy"
NULL = univ.Null("")


def _pss_alg_id(*fields: str, salt_length: int = 20) -> rfc5280.AlgorithmIdentifier:
    """Build id-RSASSA-PSS with SHA-1; only the named fields are written, the others are left to their DEFAULT."""
    full = prepare_rsa_pss_alg_id("sha1", salt_length=salt_length)["parameters"]
    params = rfc4055.RSASSA_PSS_params()
    for field in fields:
        params[field] = full[field]
    return prepare_alg_id(rfc9481.id_RSASSA_PSS, univ.Any(encoder.encode(params)))


class TestVerifySha1Policy(unittest.TestCase):
    """``verify_signature_with_alg_id`` with identifiers that use SHA-1."""

    @classmethod
    def setUpClass(cls):
        """Generate the keys and one SHA-1 signature per RSA padding, made by ``cryptography``."""
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pub = cls.key.public_key()
        cls.ec_key = ec.generate_private_key(ec.SECP256R1())
        cls.pss = padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=20)
        cls.pkcs1_sig = cls.key.sign(DATA, padding.PKCS1v15(), hashes.SHA1())
        cls.pss_sig = cls.key.sign(DATA, cls.pss, hashes.SHA1())
        cls.pkcs1_alg_id = prepare_alg_id(rfc8017.sha1WithRSAEncryption, NULL)
        cls.cases = {
            "PKCS #1 v1.5": (cls.pkcs1_alg_id, cls.pkcs1_sig),
            "PSS, SHA-1 written out": (prepare_rsa_pss_alg_id("sha1"), cls.pss_sig),
            "PSS, all fields omitted": (_pss_alg_id(), cls.pss_sig),
            "PSS, hash omitted": (_pss_alg_id("maskGenAlgorithm", "saltLength"), cls.pss_sig),
            "PSS, MGF1 omitted": (_pss_alg_id("hashAlgorithm", "saltLength"), cls.pss_sig),
        }

    def test_sha1_is_refused_by_default(self):
        """
        GIVEN valid and wrong signatures under each identifier that uses SHA-1, also through omitted DEFAULT fields.
        WHEN they are verified without allow_sha1 and with allow_sha1=False.
        THEN BadAlg that names the keyword is raised before the signature is checked.
        """
        for case, (alg_id, signature) in self.cases.items():
            for sig in (signature, b"\x00"):
                for options in ({}, {"allow_sha1": False}):
                    with self.subTest(case=case, valid=sig is signature, options=options):
                        with self.assertRaisesRegex(BadAlg, "allow_sha1=True"):
                            verify_signature_with_alg_id(self.pub, alg_id, DATA, sig, **options)

    def test_allow_sha1_is_keyword_only(self):
        """
        GIVEN a valid signature with SHA-1.
        WHEN True is passed as a fifth positional argument.
        THEN TypeError is raised, so SHA-1 is not allowed by accident.
        """
        with self.assertRaises(TypeError):
            verify_signature_with_alg_id(self.pub, self.pkcs1_alg_id, DATA, self.pkcs1_sig, True)

    def test_sha1_is_verified_with_allow_sha1(self):
        """
        GIVEN SHA-1 signatures made by cryptography, under each identifier that uses SHA-1.
        WHEN they are verified with allow_sha1=True.
        THEN they verify, and other data raises InvalidSignature.
        """
        for case, (alg_id, signature) in self.cases.items():
            with self.subTest(case=case):
                verify_signature_with_alg_id(self.pub, alg_id, DATA, signature, allow_sha1=True)
                with self.assertRaises(InvalidSignature):
                    verify_signature_with_alg_id(self.pub, alg_id, b"other data", signature, allow_sha1=True)

    def test_the_only_sha1_row_of_the_table_is_rsa(self):
        """
        GIVEN the table of the signature algorithms.
        WHEN the rows with SHA-1 are read.
        THEN sha1WithRSAEncryption is the only one: the refusal looks at RSA keys and must change with a new row.
        """
        rows = {oid for oid, info in SIG_ALG_OID_2_INFO.items() if info.hash_alg == "sha1"}
        self.assertEqual(rows, {rfc8017.sha1WithRSAEncryption})

    def test_ecdsa_and_dsa_with_sha1_stay_unsupported(self):
        """
        GIVEN a valid ECDSA signature with SHA-1 and the OIDs of ECDSA and DSA with SHA-1, which are not in the table.
        WHEN the signature is verified with allow_sha1=True.
        THEN BadAlg is raised for the unsupported OID.
        """
        signature = self.ec_key.sign(DATA, ec.ECDSA(hashes.SHA1()))
        for oid in (rfc3279.ecdsa_with_SHA1, rfc3279.id_dsa_with_sha1):
            with self.subTest(oid=oid), self.assertRaisesRegex(BadAlg, "Unsupported"):
                verify_signature_with_alg_id(
                    self.ec_key.public_key(), prepare_alg_id(oid), DATA, signature, allow_sha1=True
                )

    def test_other_errors_come_before_the_refusal(self):
        """
        GIVEN identifiers with SHA-1 and an EC key, or with malformed parameters.
        WHEN a signature is verified with and without allow_sha1.
        THEN both raise BadSigAlgID for the key and BadSigAlgIDParams for the parameters.
        """
        cases = {
            "EC key, PKCS #1 v1.5": (self.ec_key.public_key(), self.pkcs1_alg_id, BadSigAlgID),
            "EC key, PSS": (self.ec_key.public_key(), _pss_alg_id(), BadSigAlgID),
            "NULL missing": (self.pub, prepare_alg_id(rfc8017.sha1WithRSAEncryption), BadSigAlgIDParams),
            "PSS without parameters": (self.pub, prepare_alg_id(rfc9481.id_RSASSA_PSS), BadSigAlgIDParams),
            "SHA-1 only for MGF1": (
                self.pub,
                prepare_rsa_pss_alg_id("sha256", mgf1_hash_alg="sha1"),
                BadSigAlgIDParams,
            ),
        }
        for case, (key, alg_id, error) in cases.items():
            for allow_sha1 in (False, True):
                with self.subTest(case=case, allow_sha1=allow_sha1), self.assertRaises(error):
                    verify_signature_with_alg_id(key, alg_id, DATA, self.pkcs1_sig, allow_sha1=allow_sha1)

    def test_sha256_does_not_need_allow_sha1(self):
        """
        GIVEN SHA-256 signatures made by cryptography with PKCS #1 v1.5 and RSASSA-PSS.
        WHEN they are verified without allow_sha1.
        THEN they verify.
        """
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        cases = (
            (prepare_alg_id(rfc9481.sha256WithRSAEncryption, NULL), padding.PKCS1v15()),
            (prepare_rsa_pss_alg_id("sha256"), pss),
        )
        for alg_id, pad in cases:
            with self.subTest(padding=pad.name):
                signature = self.key.sign(DATA, pad, hashes.SHA256())
                verify_signature_with_alg_id(self.pub, alg_id, DATA, signature)

    def test_signing_with_sha1_is_not_restricted(self):
        """
        GIVEN each identifier that uses SHA-1.
        WHEN data is signed with it.
        THEN cryptography verifies the signature with SHA-1.
        """
        for case, (alg_id, _) in self.cases.items():
            with self.subTest(case=case):
                pad = padding.PKCS1v15() if alg_id is self.pkcs1_alg_id else self.pss
                self.pub.verify(sign_with_alg_id(self.key, alg_id, DATA), DATA, pad, hashes.SHA1())

    def test_the_other_verify_functions_are_not_restricted(self):
        """
        GIVEN an ECDSA and an RSASSA-PSS signature with SHA-1 made by cryptography.
        WHEN verify_signature gets the hash by name and verify_rsassa_pss_from_alg_id is called directly.
        THEN both verify them.
        """
        ecdsa_sig = self.ec_key.sign(DATA, ec.ECDSA(hashes.SHA1()))
        verify_signature(self.ec_key.public_key(), ecdsa_sig, DATA, hash_alg="sha1")
        verify_rsassa_pss_from_alg_id(self.pub, DATA, self.pss_sig, _pss_alg_id())


if __name__ == "__main__":
    unittest.main()

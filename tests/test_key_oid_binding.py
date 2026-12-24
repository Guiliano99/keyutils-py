# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""`sign_with_alg_id` and `verify_signature_with_alg_id` bind post-quantum keys to the algorithm identifier."""

import unittest

from cryptography.exceptions import InvalidSignature
from keyutils_py import (
    MissingOQSDependencyError,
    generate_key,
    sign_data,
    sign_with_alg_id,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.exceptions import BadSigAlgID
from keyutils_py.oids import COMPOSITE_SIG_NAME_TO_OID, PQ_NAME_2_OID
from pyasn1_alt_modules import rfc5280, rfc9481

DATA = b"key and algorithm identifier"
HSS = "hss_lms_sha256_m32_h5_lmots_sha256_n32_w1"


def _alg_id(oid) -> rfc5280.AlgorithmIdentifier:
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    return alg_id


class TestKeyMatchesAlgorithmIdentifier(unittest.TestCase):
    def _generate(self, name):
        try:
            return generate_key(name)
        except MissingOQSDependencyError as exc:
            self.skipTest(str(exc))

    def test_other_algorithm_is_refused(self):
        """
        GIVEN a post-quantum or stateful-hash key and the OID of another algorithm,
        WHEN data is signed, and a genuine signature of the key is verified, under that OID,
        THEN BadSigAlgID is raised by both functions.
        """
        ecdsa, ed25519 = rfc9481.ecdsa_with_SHA256, rfc9481.id_Ed25519
        composite = COMPOSITE_SIG_NAME_TO_OID["composite-sig-ml-dsa-44-ed25519"]
        ml_dsa_44, ml_dsa_65 = PQ_NAME_2_OID["ml-dsa-44"], PQ_NAME_2_OID["ml-dsa-65"]
        for name, oids in {
            "ml-dsa-44": (
                ml_dsa_65,
                PQ_NAME_2_OID["ml-dsa-87"],
                PQ_NAME_2_OID["ml-dsa-65-sha512"],
                PQ_NAME_2_OID["slh-dsa-sha2-128f"],
                PQ_NAME_2_OID["hss"],
                composite,
                ecdsa,
                ed25519,
                rfc9481.sha256WithRSAEncryption,
            ),
            "slh-dsa-sha2-128f": (ml_dsa_44, PQ_NAME_2_OID["slh-dsa-shake-128f"], PQ_NAME_2_OID["ml-dsa-44-sha512"]),
            HSS: (ml_dsa_44, PQ_NAME_2_OID["xmss"], ecdsa),
            "falcon-512": (ml_dsa_44, PQ_NAME_2_OID["falcon-1024"]),
            "xmss-sha2_10_256": (ml_dsa_44, PQ_NAME_2_OID["xmssmt"]),
        }.items():
            with self.subTest(name=name):
                key = self._generate(name)
                signature = sign_data(DATA, key)
                for oid in oids:
                    with self.subTest(name=name, oid=str(oid)):
                        with self.assertRaises(BadSigAlgID):
                            sign_with_alg_id(key, _alg_id(oid), DATA)
                        with self.assertRaises(BadSigAlgID):
                            verify_signature_with_alg_id(key.public_key(), _alg_id(oid), DATA, signature)

    def test_own_algorithm_is_accepted(self):
        """
        GIVEN a key of each post-quantum and stateful-hash family and its own OID,
        WHEN data is signed under that OID,
        THEN the signature verifies under it.
        """
        for name, oid_name in (
            ("ml-dsa-87", "ml-dsa-87"),
            ("slh-dsa-shake-128f", "slh-dsa-shake-128f"),
            (HSS, "hss"),
            ("falcon-512", "falcon-512"),
            ("xmss-sha2_10_256", "xmss"),
            ("xmssmt-sha2_20/4_256", "xmssmt"),
        ):
            with self.subTest(name=name):
                key = self._generate(name)
                alg_id = _alg_id(PQ_NAME_2_OID[oid_name])
                signature = sign_with_alg_id(key, alg_id, DATA)
                verify_signature_with_alg_id(key.public_key(), alg_id, DATA, signature)


class TestPreHashAlgorithmIdentifier(unittest.TestCase):
    def test_pre_hash_oid_selects_the_pre_hash_mode(self):
        """
        GIVEN an ML-DSA or SLH-DSA key, its pure OID and its pre-hash OID,
        WHEN data is signed under the pre-hash OID,
        THEN the signature is a pre-hash signature: it verifies under that OID only, and a pure one does not.
        """
        for name, hash_alg in (
            ("ml-dsa-44", "sha512"),
            ("ml-dsa-65", "sha512"),
            ("ml-dsa-87", "sha512"),
            ("slh-dsa-sha2-128f", "sha256"),
            ("slh-dsa-sha2-192f", "sha512"),
            ("slh-dsa-shake-128f", "shake128"),
            ("slh-dsa-shake-192f", "shake256"),
        ):
            with self.subTest(name=name):
                key = generate_key(name)
                public_key = key.public_key()
                pure = _alg_id(PQ_NAME_2_OID[name])
                pre_hash = _alg_id(PQ_NAME_2_OID[f"{name}-{hash_alg}"])

                signature = sign_with_alg_id(key, pre_hash, DATA)
                verify_signature_with_alg_id(public_key, pre_hash, DATA, signature)
                verify_signature(public_key, signature, DATA, hash_alg=hash_alg)
                with self.assertRaises(InvalidSignature):
                    verify_signature_with_alg_id(public_key, pure, DATA, signature)
                with self.assertRaises(InvalidSignature):
                    verify_signature_with_alg_id(public_key, pre_hash, DATA, sign_data(DATA, key))


if __name__ == "__main__":
    unittest.main()

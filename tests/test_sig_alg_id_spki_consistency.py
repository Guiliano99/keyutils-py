# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for `check_consistency_sig_alg_id_and_spki`: RFC 4055 Sections 1.2 and 3.3, and the OID of a composite key."""

import unittest

from keyutils_py import (
    check_consistency_sig_alg_id_and_spki,
    generate_key,
    prepare_rsa_pss_alg_id,
    prepare_spki,
)
from keyutils_py.exceptions import BadAlg, BadSigAlgID, BadSigAlgIDParams, InvalidKeyData
from keyutils_py.keyutils import prepare_alg_id
from keyutils_py.oids import COMPOSITE_SIG_NAME_TO_OID, PQ_NAME_2_OID, id_rsa_kem_spki
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc4211, rfc5280, rfc8017, rfc9481

NULL = univ.Null("")
SHA256_WITH_RSA = prepare_alg_id(rfc9481.sha256WithRSAEncryption, NULL)
# RSASSA-PSS-params with one field at its DEFAULT value (RFC 4055 Section 3.1), written by hand: the DER encoder of
# pyasn1 leaves an integer with its DEFAULT value out. DER does not allow any of them.
EXPLICIT_DEFAULTS = {
    "hashAlgorithm sha1Identifier": "300da00b300906052b0e03021a0500",
    "maskGenAlgorithm mgf1SHA1Identifier": "301aa118301606092a864886f70d010108300906052b0e03021a0500",
    "saltLength 20": "3005a203020114",
}


def _all_defaults_explicit() -> univ.Any:
    """Return the DER of RSASSA-PSS-params that name the DEFAULT hash and mask generation function."""
    params = rfc4055.RSASSA_PSS_params()
    params["hashAlgorithm"]["algorithm"] = rfc4055.sha1Identifier["algorithm"]
    params["hashAlgorithm"]["parameters"] = rfc4055.sha1Identifier["parameters"]
    params["maskGenAlgorithm"]["algorithm"] = rfc4055.mgf1SHA1Identifier["algorithm"]
    params["maskGenAlgorithm"]["parameters"] = rfc4055.mgf1SHA1Identifier["parameters"]
    return univ.Any(encoder.encode(params))


class TestRsaSpki(unittest.TestCase):
    """The three cases of RFC 4055 Section 3.3, and the rule of Section 1.2 for an id-RSASSA-PSS key."""

    @classmethod
    def setUpClass(cls):
        """Generate one RSA key and the parameters SHA-256 with a salt length of 32."""
        cls.public_key = generate_key("rsa").public_key()
        cls.sha256_salt_32 = prepare_rsa_pss_alg_id("sha256", salt_length=32)["parameters"]

    def _spki(self, oid: univ.ObjectIdentifier, parameters=None) -> rfc5280.SubjectPublicKeyInfo:
        """Return the SubjectPublicKeyInfo of the RSA key with another key algorithm."""
        spki = prepare_spki(self.public_key)
        spki["algorithm"] = prepare_alg_id(oid, parameters)
        return spki

    def _pss_spki(self, parameters=None) -> rfc5280.SubjectPublicKeyInfo:
        """Return the SubjectPublicKeyInfo with id-RSASSA-PSS."""
        return self._spki(rfc9481.id_RSASSA_PSS, parameters)

    def test_key_without_pss_parameters(self):
        """
        GIVEN an rsaEncryption key and an id-RSASSA-PSS key without parameters,
        WHEN they are checked against RSASSA-PSS with other hashes and salt lengths, and with SHAKE,
        THEN the check passes (cases 1 and 2 of Section 3.3).
        """
        for spki in (prepare_spki(self.public_key), self._pss_spki()):
            for alg_id in (
                prepare_rsa_pss_alg_id("sha512", salt_length=0),
                prepare_alg_id(rfc9481.id_RSASSA_PSS_SHAKE256),
            ):
                with self.subTest(key=str(spki["algorithm"]["algorithm"]), signature=str(alg_id["algorithm"])):
                    check_consistency_sig_alg_id_and_spki(alg_id, spki)
        check_consistency_sig_alg_id_and_spki(SHA256_WITH_RSA, prepare_spki(self.public_key))

    def test_pss_key_with_another_signature_algorithm(self):
        """
        GIVEN id-RSASSA-PSS keys with and without parameters,
        WHEN they are checked against PKCS #1 v1.5, rsaEncryption and ECDSA,
        THEN BadSigAlgID is raised, and it is not BadSigAlgIDParams (Section 1.2).
        """
        for spki in (self._pss_spki(), self._pss_spki(self.sha256_salt_32)):
            for alg_id in (
                SHA256_WITH_RSA,
                prepare_alg_id(rfc8017.rsaEncryption, NULL),
                prepare_alg_id(rfc9481.ecdsa_with_SHA256),
            ):
                with self.subTest(signature=str(alg_id["algorithm"])), self.assertRaises(BadSigAlgID) as caught:
                    check_consistency_sig_alg_id_and_spki(alg_id, spki)
                self.assertNotIsInstance(caught.exception, BadSigAlgIDParams)

    def test_pss_key_with_matching_parameters(self):
        """
        GIVEN an id-RSASSA-PSS key with SHA-256 and a salt length of 32, as built and as decoded from DER,
        WHEN it is checked against the same parameters and against a longer salt,
        THEN the check passes (case 3 of Section 3.3).
        """
        spki = self._pss_spki(self.sha256_salt_32)
        decoded, _ = decoder.decode(encoder.encode(spki), asn1Spec=rfc5280.SubjectPublicKeyInfo())
        for key in (spki, decoded):
            for salt_length in (32, 64):
                alg_id = prepare_rsa_pss_alg_id("sha256", salt_length=salt_length)
                check_consistency_sig_alg_id_and_spki(alg_id, key)

    def test_pss_key_with_other_parameters(self):
        """
        GIVEN an id-RSASSA-PSS key with SHA-256 and a salt length of 32,
        WHEN it is checked against another hash, another MGF1 hash, a shorter salt and SHAKE128,
        THEN BadSigAlgIDParams is raised (case 3 of Section 3.3).
        """
        for name, alg_id in {
            "hash": prepare_rsa_pss_alg_id("sha384", salt_length=32),
            "MGF1 hash": prepare_rsa_pss_alg_id("sha256", salt_length=32, mgf1_hash_alg="sha512"),
            "salt": prepare_rsa_pss_alg_id("sha256", salt_length=31),
            "SHAKE128": prepare_alg_id(rfc9481.id_RSASSA_PSS_SHAKE128),
        }.items():
            with self.subTest(name), self.assertRaises(BadSigAlgIDParams):
                check_consistency_sig_alg_id_and_spki(alg_id, self._pss_spki(self.sha256_salt_32))

    def test_default_parameters(self):
        """
        GIVEN an id-RSASSA-PSS key with empty parameters, which stand for SHA-1 and a salt length of 20,
        WHEN it is checked against the same values, left out and written out, and against SHA-256,
        THEN the first two pass and SHA-256 raises BadSigAlgIDParams.
        """
        spki = self._pss_spki(rfc4055.rSASSA_PSS_Default_Params)
        for parameters in (rfc4055.rSASSA_PSS_Default_Params, _all_defaults_explicit()):
            check_consistency_sig_alg_id_and_spki(prepare_alg_id(rfc9481.id_RSASSA_PSS, parameters), spki)
        with self.assertRaises(BadSigAlgIDParams):
            check_consistency_sig_alg_id_and_spki(prepare_rsa_pss_alg_id("sha256", salt_length=20), spki)

    def test_default_value_written_out_in_the_key(self):
        """
        GIVEN id-RSASSA-PSS keys whose parameters write a DEFAULT value out, which is not DER,
        WHEN they are checked against a signature with the DEFAULT values,
        THEN BadSigAlgIDParams names the DEFAULT value, with the error of the key loader as its cause.
        """
        alg_id = prepare_alg_id(rfc9481.id_RSASSA_PSS, rfc4055.rSASSA_PSS_Default_Params)
        cases = {name: univ.Any(bytes.fromhex(der)) for name, der in EXPLICIT_DEFAULTS.items()}
        for name, parameters in {**cases, "hash and MGF": _all_defaults_explicit()}.items():
            with self.subTest(name), self.assertRaisesRegex(BadSigAlgIDParams, "DEFAULT") as caught:
                check_consistency_sig_alg_id_and_spki(alg_id, self._pss_spki(parameters))
            self.assertIsInstance(caught.exception.__cause__, InvalidKeyData)

    def test_unreadable_parameters_of_the_key(self):
        """
        GIVEN id-RSASSA-PSS keys with NULL, trailing data, trailerField 2 or two different hashes,
        WHEN they are checked against RSASSA-PSS and PKCS #1 v1.5,
        THEN BadSigAlgIDParams is raised for both, because the parameters of the key are read first.
        """
        trailer = rfc4055.RSASSA_PSS_params()
        trailer["trailerField"] = 2
        two_hashes = prepare_rsa_pss_alg_id("sha256", salt_length=32, mgf1_hash_alg="sha512")
        for name, parameters in {
            "NULL": NULL,
            "trailing data": univ.Any(encoder.encode(rfc4055.rSASSA_PSS_Default_Params) + b"\x00"),
            "trailerField": trailer,
            "two hashes": two_hashes["parameters"],
        }.items():
            for alg_id in (prepare_rsa_pss_alg_id("sha256"), SHA256_WITH_RSA):
                with self.subTest(name, oid=str(alg_id["algorithm"])), self.assertRaises(BadSigAlgIDParams):
                    check_consistency_sig_alg_id_and_spki(alg_id, self._pss_spki(parameters))

    def test_malformed_key(self):
        """
        GIVEN id-RSASSA-PSS keys with readable parameters, whose key bits are no RSAPublicKey,
        WHEN they are checked,
        THEN the InvalidKeyData of the loader is raised, also if a DEFAULT value is written out.
        """
        for parameters in (None, self.sha256_salt_32, _all_defaults_explicit()):
            spki = self._pss_spki(parameters)
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(b"\x30\x03\x02\x01\x00")
            with self.assertRaises(InvalidKeyData):
                check_consistency_sig_alg_id_and_spki(prepare_rsa_pss_alg_id("sha256", salt_length=32), spki)

    def test_key_with_the_tag_of_another_structure(self):
        """
        GIVEN an id-RSASSA-PSS key with DER parameters that is the publicKey field of a CertTemplate,
        WHEN it is checked against matching parameters,
        THEN the check passes.
        """
        template = rfc4211.CertTemplate()
        for name, value in self._pss_spki(self.sha256_salt_32).items():
            template["publicKey"][name] = value
        check_consistency_sig_alg_id_and_spki(prepare_rsa_pss_alg_id("sha256", salt_length=32), template["publicKey"])

    def test_rsa_kem_key(self):
        """
        GIVEN an RSA key with id-rsa-kem-spki, which must not be used for signatures (RFC 9690 Section 2.3),
        WHEN it is checked against RSA signature algorithms,
        THEN BadSigAlgID is raised.
        """
        for alg_id in (SHA256_WITH_RSA, prepare_rsa_pss_alg_id("sha256")):
            with self.subTest(oid=str(alg_id["algorithm"])), self.assertRaises(BadSigAlgID):
                check_consistency_sig_alg_id_and_spki(alg_id, self._spki(id_rsa_kem_spki))


class TestOtherSpki(unittest.TestCase):
    """Composite keys, and keys of one signature algorithm."""

    def test_composite_key_with_an_rsa_half(self):
        """
        GIVEN the two SubjectPublicKeyInfo of one composite key, for RSASSA-PSS and for PKCS #1 v1.5,
        WHEN each is checked against both signature OIDs,
        THEN only the OID of the SubjectPublicKeyInfo passes, the other raises BadSigAlgID.
        """
        name = "composite-sig-ml-dsa-44-rsa2048"
        public_key = generate_key(name).public_key()
        pss, pkcs15 = COMPOSITE_SIG_NAME_TO_OID[f"{name}-pss"], COMPOSITE_SIG_NAME_TO_OID[name]
        for use_pss, own, other in ((True, pss, pkcs15), (False, pkcs15, pss)):
            spki = prepare_spki(public_key, use_rsa_pss=use_pss)
            self.assertEqual(spki["algorithm"]["algorithm"], own)
            with self.subTest(use_pss=use_pss):
                check_consistency_sig_alg_id_and_spki(prepare_alg_id(own), spki)
                with self.assertRaises(BadSigAlgID):
                    check_consistency_sig_alg_id_and_spki(prepare_alg_id(other), spki)

    def test_key_of_another_algorithm(self):
        """
        GIVEN an ML-DSA-44, an Ed25519 and an X25519 key,
        WHEN each is checked against the OID of ML-DSA-44 and of Ed25519,
        THEN a signature key passes with its own OID only, all others raise BadSigAlgID.
        """
        oids = {"ml-dsa-44": PQ_NAME_2_OID["ml-dsa-44"], "ed25519": rfc9481.id_Ed25519}
        for key_name in (*oids, "x25519"):
            spki = prepare_spki(generate_key(key_name).public_key())
            for name, oid in oids.items():
                with self.subTest(key=key_name, signature=name):
                    if name == key_name:
                        check_consistency_sig_alg_id_and_spki(prepare_alg_id(oid), spki)
                    else:
                        with self.assertRaises(BadSigAlgID):
                            check_consistency_sig_alg_id_and_spki(prepare_alg_id(oid), spki)

    def test_key_that_is_not_supported(self):
        """
        GIVEN an EC key with an unknown curve, and keys whose algorithm the loader does not know,
        WHEN they are checked,
        THEN BadAlg is raised.
        """
        for oid in (rfc9481.id_RSASSA_PSS_SHAKE128, univ.ObjectIdentifier("1.2.3")):
            unknown = prepare_spki(generate_key("ed25519").public_key())
            unknown["algorithm"] = prepare_alg_id(oid)
            with self.subTest(str(oid)), self.assertRaises(BadAlg):
                check_consistency_sig_alg_id_and_spki(prepare_alg_id(rfc9481.id_RSASSA_PSS_SHAKE128), unknown)
        spki = prepare_spki(generate_key("ecdsa").public_key())
        spki["algorithm"]["parameters"] = univ.Any(encoder.encode(univ.ObjectIdentifier("1.2.3")))
        with self.assertRaises(BadAlg):
            check_consistency_sig_alg_id_and_spki(prepare_alg_id(rfc9481.ecdsa_with_SHA256), spki)


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for the signature algorithm table (``SIG_ALG_OID_2_INFO``), ``get_sig_alg_info`` and its callers.

The golden rows in ``tests/golden/sig_alg_table.tsv`` are not derived from the table under test: they are written
by ``tests/golden/generate_sig_alg_table.py`` from the facts of the RFCs and cross-checked against the OIDs of
``pyasn1_alt_modules``.
"""

import csv
import dataclasses
import unittest
from pathlib import Path
from typing import Optional
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5280, rfc8017, rfc9481, rfc9688

from keyutils_py import (
    SIG_ALG_OID_2_INFO,
    SigAlgInfo,
    get_sig_alg_info,
    prepare_sig_alg_id,
    sign_data,
    sign_with_alg_id,
    validate_sig_alg_id,
    verify_signature_with_alg_id,
)
from keyutils_py.compute import verify_rsassa_pss_from_alg_id
from keyutils_py.enums import SigAlgParametersSpec
from keyutils_py.exceptions import BadAlg, BadSigAlgID, BadSigAlgIDParams
from keyutils_py.keyutils import prepare_rsa_pss_alg_id
from keyutils_py.oids import (
    COMPOSITE_SIG_OID_TO_NAME,
    DSA_OID_2_NAME,
    ECDSA_OID_2_NAME,
    ED_OID_2_NAME,
    ML_DSA_NAME_2_OID,
    PQ_SIG_OID_2_NAME,
    PQ_STATEFUL_HASH_SIG_OID_2_NAME,
    RSA_OID_2_NAME,
    RSASSA_PSS_OID_2_NAME,
    SIG_ALG_OID_2_PARAMETERS_SPEC,
    SLH_DSA_NAME_2_OID,
    TRAD_SIG_OID_2_NAME,
    hash_name_to_instance,
    sha_alg_name_to_oid,
)

_GOLDEN = Path(__file__).with_name("golden") / "sig_alg_table.tsv"
_PARAMS = {
    "absent": SigAlgParametersSpec.MUST_BE_ABSENT,
    "null": SigAlgParametersSpec.MUST_BE_NULL,
    "rsassa_pss_params": SigAlgParametersSpec.MUST_BE_RSASSA_PSS_PARAMS,
}

# Larger than the 4300 digits that Python converts to a string: formatting it raises a ValueError.
_HUGE = 10**5000


def _alg_id(oid: univ.ObjectIdentifier, parameters=None) -> rfc5280.AlgorithmIdentifier:
    """Build an ``AlgorithmIdentifier`` from an OID and optional parameters."""
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    if parameters is not None:
        alg_id["parameters"] = parameters
    return alg_id


def _pss_alg_id(
    hash_oid: Optional[univ.ObjectIdentifier] = None,
    mgf_hash_oid: Optional[univ.ObjectIdentifier] = None,
    salt_length: Optional[int] = None,
    trailer_field: Optional[int] = None,
    as_any: bool = True,
) -> rfc5280.AlgorithmIdentifier:
    """Build an id-RSASSA-PSS identifier; every argument left as ``None`` is omitted (the RFC 4055 DEFAULT)."""
    params = rfc4055.RSASSA_PSS_params()
    if hash_oid is not None:
        params["hashAlgorithm"]["algorithm"] = hash_oid
        params["hashAlgorithm"]["parameters"] = univ.Null("")
    if mgf_hash_oid is not None:
        params["maskGenAlgorithm"]["algorithm"] = rfc8017.id_mgf1
        params["maskGenAlgorithm"]["parameters"] = _alg_id(mgf_hash_oid, univ.Null(""))
    if salt_length is not None:
        params["saltLength"] = salt_length
    if trailer_field is not None:
        params["trailerField"] = trailer_field
    if not as_any:
        return _alg_id(rfc9481.id_RSASSA_PSS, params)
    return _alg_id(rfc9481.id_RSASSA_PSS, univ.Any(encoder.encode(params)))


class TestGoldenTable(unittest.TestCase):
    """``SIG_ALG_OID_2_INFO`` equals the golden table, row by row."""

    @classmethod
    def setUpClass(cls):
        """Read the golden file once."""
        with open(_GOLDEN, encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        cls.golden = {univ.ObjectIdentifier(row["oid"]): row for row in rows}

    def test_table_and_golden_have_the_same_oids(self):
        """
        GIVEN the golden file with 81 rows (80 signature OIDs and rsaEncryption).
        WHEN its OIDs are compared with those of the table.
        THEN they are equal.
        """
        self.assertEqual(len(self.golden), 81)
        self.assertEqual(set(SIG_ALG_OID_2_INFO), set(self.golden))

    def test_every_row_equals_its_golden_row(self):
        """
        GIVEN a golden row.
        WHEN it is compared with the row of the table.
        THEN all facts are equal and no parameter value is set.
        """
        for oid, row in self.golden.items():
            with self.subTest(name=row["name"]):
                info = SIG_ALG_OID_2_INFO[oid]
                self.assertEqual(info.name, row["name"])
                self.assertEqual(info.family, row["family"])
                self.assertEqual(info.key_name, row["key_name"] or None)
                self.assertEqual(info.hash_alg, row["hash_alg"] or None)
                self.assertEqual(info.pre_hash, row["pre_hash"] == "true")
                self.assertEqual(info.pss, row["pss"] == "true")
                self.assertEqual(info.params, _PARAMS[row["params"]])
                self.assertEqual(info.cms_digest, row["cms_digest"] or None)
                self.assertIsNone(info.mgf1_hash_alg)
                self.assertIsNone(info.salt_length)


class TestSigAlgTable(unittest.TestCase):
    """``SIG_ALG_OID_2_INFO`` and the views of it."""

    def test_table_has_the_oids_of_the_signature_tables(self):
        """
        GIVEN all signature OID tables and rsaEncryption.
        WHEN they are compared with the OIDs of the table.
        THEN the sets are equal and every row carries its own OID.
        """
        tables = (
            RSA_OID_2_NAME,
            RSASSA_PSS_OID_2_NAME,
            ECDSA_OID_2_NAME,
            ED_OID_2_NAME,
            DSA_OID_2_NAME,
            PQ_SIG_OID_2_NAME,
            PQ_STATEFUL_HASH_SIG_OID_2_NAME,
            COMPOSITE_SIG_OID_TO_NAME,
        )
        known = {oid for table in tables for oid in table} | {rfc8017.rsaEncryption}
        self.assertEqual(set(SIG_ALG_OID_2_INFO), known)
        for oid, info in SIG_ALG_OID_2_INFO.items():
            self.assertEqual(info.oid, oid)

    def test_every_hash_name_is_known(self):
        """
        GIVEN the hash names used by the rows.
        WHEN each is turned into a hash instance.
        THEN all of them are known.
        """
        names = {info.hash_alg for info in SIG_ALG_OID_2_INFO.values()}
        names |= {info.cms_digest for info in SIG_ALG_OID_2_INFO.values()}
        for name in sorted(n for n in names if n is not None):
            with self.subTest(hash=name):
                self.assertEqual(hash_name_to_instance(name).name, name.replace("_", "-"))

    def test_parameter_catalogue_is_a_view_of_the_table(self):
        """
        GIVEN the table.
        WHEN SIG_ALG_OID_2_PARAMETERS_SPEC is compared with it.
        THEN it holds the same specs for every OID but rsaEncryption, which validate_sig_alg_id refuses.
        """
        expected = {oid: info.params for oid, info in SIG_ALG_OID_2_INFO.items() if oid != rfc8017.rsaEncryption}
        self.assertEqual(SIG_ALG_OID_2_PARAMETERS_SPEC, expected)

    def test_rows_are_immutable(self):
        """
        GIVEN the table and a row.
        WHEN either is changed.
        THEN it raises.
        """
        info = SIG_ALG_OID_2_INFO[rfc9481.sha256WithRSAEncryption]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            info.hash_alg = "sha1"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            SIG_ALG_OID_2_INFO[rfc9481.sha256WithRSAEncryption] = info  # type: ignore[index]

    def test_rsa_encryption_is_not_a_traditional_signature_name(self):
        """
        GIVEN rsaEncryption.
        WHEN the tables are searched.
        THEN it is a row but not in the traditional name table.
        """
        self.assertIn(rfc8017.rsaEncryption, SIG_ALG_OID_2_INFO)
        self.assertNotIn(rfc8017.rsaEncryption, TRAD_SIG_OID_2_NAME)


class TestGetSigAlgInfo(unittest.TestCase):
    """``get_sig_alg_info`` resolves an OID or an ``AlgorithmIdentifier`` to its row."""

    def test_oid_and_alg_id_give_the_same_row(self):
        """
        GIVEN an OID and an identifier with it.
        WHEN both are resolved.
        THEN both give the table row.
        """
        oid = rfc9481.ecdsa_with_SHA384
        self.assertIs(get_sig_alg_info(oid), SIG_ALG_OID_2_INFO[oid])
        self.assertIsInstance(get_sig_alg_info(oid), SigAlgInfo)
        self.assertIs(get_sig_alg_info(_alg_id(oid)), SIG_ALG_OID_2_INFO[oid])

    def test_unknown_oid_is_bad_alg(self):
        """
        GIVEN an OID that is not a signature OID.
        WHEN it is resolved.
        THEN BadAlg is raised.
        """
        for oid in (univ.ObjectIdentifier("1.2.3.4.5.99"), sha_alg_name_to_oid("sha256")):
            with self.subTest(oid=str(oid)), self.assertRaises(BadAlg):
                get_sig_alg_info(oid)

    def test_oid_too_long_to_print_is_bad_alg(self):
        """
        GIVEN a received identifier whose OID has an arc of 5000 digits.
        WHEN it is resolved.
        THEN BadAlg is raised and not the ValueError of the number conversion.
        """
        with self.assertRaises(BadAlg):
            get_sig_alg_info(univ.ObjectIdentifier((1, 2, _HUGE)))

    def test_alg_id_without_an_oid(self):
        """
        GIVEN an empty AlgorithmIdentifier.
        WHEN it is resolved.
        THEN BadAlg is raised.
        """
        with self.assertRaises(BadAlg):
            get_sig_alg_info(rfc5280.AlgorithmIdentifier())

    def test_duck_typed_alg_id(self):
        """
        GIVEN an object with ['algorithm'] and ['parameters'] that is not the pyasn1 class.
        WHEN it is resolved.
        THEN it works like the pyasn1 class.
        """

        class OwnAlgId:
            """A stand-in for the class of a fuzzing tool."""

            def __init__(self, inner):
                self._inner = inner

            def __getitem__(self, key):
                return self._inner[key]

        info = get_sig_alg_info(OwnAlgId(_alg_id(rfc9481.id_Ed25519)))  # type: ignore[arg-type]
        self.assertEqual(info.family, "eddsa")

    def test_parameters_that_must_be_absent(self):
        """
        GIVEN ECDSA, EdDSA and composite identifiers with NULL parameters.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        for oid in (rfc9481.ecdsa_with_SHA256, rfc9481.id_Ed25519, *list(COMPOSITE_SIG_OID_TO_NAME)[:2]):
            for strict in (False, True):
                with self.subTest(oid=str(oid), strict=strict), self.assertRaises(BadSigAlgIDParams):
                    get_sig_alg_info(_alg_id(oid, univ.Null("")), strict=strict)

    def test_huge_integer_where_parameters_must_be_absent_or_null(self):
        """
        GIVEN an INTEGER of 5000 digits as parameters of an ECDSA and a PKCS#1 v1.5 identifier.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised and the number is not formatted.
        """
        for oid in (rfc9481.ecdsa_with_SHA256, rfc9481.sha256WithRSAEncryption):
            with self.subTest(oid=str(oid)), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(_alg_id(oid, univ.Integer(_HUGE)))

    def test_pkcs1_null_and_absent_in_both_modes(self):
        """
        GIVEN sha256WithRSAEncryption with NULL, with the DER of a received NULL and with absent parameters.
        WHEN it is resolved lenient and strict.
        THEN lenient takes all of them and strict only NULL.
        """
        without = _alg_id(rfc9481.sha256WithRSAEncryption)
        self.assertEqual(get_sig_alg_info(without).hash_alg, "sha256")
        for case, null in {"built": univ.Null(""), "received": univ.Any(b"\x05\x00")}.items():
            with_null = _alg_id(rfc9481.sha256WithRSAEncryption, null)
            for strict in (False, True):
                with self.subTest(case=case, strict=strict):
                    self.assertEqual(get_sig_alg_info(with_null, strict=strict).hash_alg, "sha256")
        with self.assertRaises(BadSigAlgIDParams):
            get_sig_alg_info(without, strict=True)

    def test_pkcs1_parameters_that_are_neither_null_nor_absent(self):
        """
        GIVEN sha256WithRSAEncryption with an OCTET STRING.
        WHEN it is resolved.
        THEN BadSigAlgIDParams is raised in both modes.
        """
        junk = _alg_id(rfc9481.sha256WithRSAEncryption, univ.Any(encoder.encode(univ.OctetString(b"\x01"))))
        for strict in (False, True):
            with self.subTest(strict=strict), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(junk, strict=strict)

    def test_rsa_encryption_carries_null_and_names_no_hash(self):
        """
        GIVEN rsaEncryption as a signature identifier.
        WHEN it is resolved.
        THEN the family is rsa, no hash is named and the parameters are NULL (RFC 3370 Section 3.2).
        """
        info = get_sig_alg_info(_alg_id(rfc8017.rsaEncryption, univ.Null("")))
        self.assertEqual((info.family, info.hash_alg, info.cms_digest), ("rsa", None, None))
        self.assertEqual(info.params, SigAlgParametersSpec.MUST_BE_NULL)


class TestRsaPssParameters(unittest.TestCase):
    """RSASSA-PSS parameters are read with the RFC 4055 Section 3.1 DEFAULT values."""

    def test_all_defaults_is_sha1_mgf1_sha1_salt_20(self):
        """
        GIVEN empty RSASSA-PSS-params.
        WHEN they are resolved.
        THEN the row has sha1, MGF1 with sha1 and salt length 20.
        """
        info = get_sig_alg_info(_pss_alg_id())
        self.assertEqual((info.hash_alg, info.mgf1_hash_alg, info.salt_length), ("sha1", "sha1", 20))
        self.assertEqual(info.cms_digest, "sha1")
        self.assertTrue(info.pss)
        self.assertEqual(info.family, "rsa-pss")

    def test_defaults_with_a_decoded_structure(self):
        """
        GIVEN empty parameters that pyasn1 has already decoded.
        WHEN they are resolved.
        THEN the same defaults are used.
        """
        params, _ = decoder.decode(b"\x30\x00", asn1Spec=rfc4055.RSASSA_PSS_params())
        info = get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS, params))
        self.assertEqual((info.hash_alg, info.mgf1_hash_alg, info.salt_length), ("sha1", "sha1", 20))

    def test_explicit_hash_mgf_and_salt(self):
        """
        GIVEN sha384 with MGF1 sha384 and salt length 48.
        WHEN they are resolved.
        THEN the row carries them.
        """
        sha384 = sha_alg_name_to_oid("sha384")
        for as_any in (True, False):
            with self.subTest(as_any=as_any):
                info = get_sig_alg_info(_pss_alg_id(sha384, sha384, 48, as_any=as_any))
                self.assertEqual((info.hash_alg, info.mgf1_hash_alg, info.salt_length), ("sha384", "sha384", 48))
                self.assertEqual(info.cms_digest, "sha384")

    def test_salt_length_bounds_are_kept(self):
        """
        GIVEN saltLength 0 and 65535.
        WHEN they are resolved.
        THEN the row carries them unchanged.
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for salt_length in (0, 65535):
            with self.subTest(salt_length=salt_length):
                self.assertEqual(get_sig_alg_info(_pss_alg_id(sha256, sha256, salt_length)).salt_length, salt_length)

    def test_salt_length_out_of_range(self):
        """
        GIVEN a negative saltLength, 65536 and a number of 5000 digits.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for salt_length in (-1, 65536, _HUGE):
            with self.subTest(bits=salt_length.bit_length()), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(_pss_alg_id(sha256, sha256, salt_length))

    def test_hash_given_but_mgf_default_is_a_mismatch(self):
        """
        GIVEN sha256 and no maskGenAlgorithm.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised, because the default MGF1 hash is sha1.
        """
        with self.assertRaises(BadSigAlgIDParams):
            get_sig_alg_info(_pss_alg_id(sha_alg_name_to_oid("sha256")))

    def test_mgf1_hash_differs_from_hash(self):
        """
        GIVEN MGF1 with sha512 and the hash sha256.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        with self.assertRaises(BadSigAlgIDParams):
            get_sig_alg_info(prepare_rsa_pss_alg_id("sha256", mgf1_hash_alg="sha512"))

    def test_trailer_field_other_than_1(self):
        """
        GIVEN trailerField 2 and a trailerField of 5000 digits.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised (RFC 4055 Section 3.1 allows only 1).
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for trailer_field in (2, _HUGE):
            with self.subTest(bits=trailer_field.bit_length()), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(_pss_alg_id(sha256, sha256, 32, trailer_field=trailer_field))

    def test_unknown_hash(self):
        """
        GIVEN a hashAlgorithm that is no registered hash, one with an arc of 5000 digits.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        for arc in (4, _HUGE):
            oid = univ.ObjectIdentifier((1, 2, 3, arc))
            with self.subTest(bits=arc.bit_length()), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(_pss_alg_id(oid, oid, 20, as_any=False))

    def test_sha1_sha2_and_shake_are_read(self):
        """
        GIVEN each hash that RSASSA-PSS-params may name, as hash and as MGF1 hash.
        WHEN it is resolved.
        THEN the row carries it.
        """
        for name in ("sha1", "sha224", "sha256", "sha384", "sha512", "shake128", "shake256"):
            oid = sha_alg_name_to_oid(name)
            with self.subTest(hash=name):
                info = get_sig_alg_info(_pss_alg_id(oid, oid, 32))
                self.assertEqual((info.hash_alg, info.mgf1_hash_alg), (name, name))

    def test_sha3_is_refused_also_if_the_name_table_knows_it(self):
        """
        GIVEN SHA3-256 as hash and as MGF1 hash, with the name table as it is and with SHA-3 added to it.
        WHEN it is resolved.
        THEN BadSigAlgIDParams is raised, because RFC 4055 does not define SHA-3 for RSASSA-PSS.
        """
        sha3 = rfc9688.id_sha3_256
        for case, added in {"as it is": {}, "with SHA-3": {sha3: "sha3_256"}}.items():
            with self.subTest(case=case), mock.patch.dict("keyutils_py.oids._HASH_OID_2_NAME", added):
                with self.assertRaises(BadSigAlgIDParams):
                    get_sig_alg_info(_pss_alg_id(sha3, sha3, 32))

    def test_hash_identifier_parameters_other_than_null(self):
        """
        GIVEN an INTEGER, one of 5000 digits, as parameters of the hash or of the MGF1 hash identifier.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised, because RFC 4055 allows only an optional NULL there.
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for field, value in (("hash", 5), ("hash", _HUGE), ("mgf1", 5), ("mgf1", _HUGE)):
            alg_id = _pss_alg_id(sha256, sha256, 32, as_any=False)
            params = alg_id["parameters"]
            if field == "hash":
                params["hashAlgorithm"]["parameters"] = univ.Integer(value)
            else:
                params["maskGenAlgorithm"]["parameters"] = _alg_id(sha256, univ.Integer(value))
            with self.subTest(field=field, bits=value.bit_length()), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS, univ.Any(encoder.encode(params))))

    def test_hash_identifier_without_parameters(self):
        """
        GIVEN hash identifiers without parameters.
        WHEN they are resolved.
        THEN the row carries the hash, because absent and NULL are equivalent (RFC 4055 Section 2.1).
        """
        sha256 = sha_alg_name_to_oid("sha256")
        params = rfc4055.RSASSA_PSS_params()
        params["hashAlgorithm"]["algorithm"] = sha256
        params["maskGenAlgorithm"]["algorithm"] = rfc8017.id_mgf1
        params["maskGenAlgorithm"]["parameters"] = _alg_id(sha256)
        info = get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS, univ.Any(encoder.encode(params))))
        self.assertEqual((info.hash_alg, info.mgf1_hash_alg), ("sha256", "sha256"))

    def test_mask_gen_function_other_than_mgf1(self):
        """
        GIVEN a maskGenAlgorithm with another OID, one with an arc of 5000 digits.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for arc in (4, _HUGE):
            alg_id = _pss_alg_id(sha256, sha256, 32, as_any=False)
            alg_id["parameters"]["maskGenAlgorithm"]["algorithm"] = univ.ObjectIdentifier((1, 2, 3, arc))
            with self.subTest(bits=arc.bit_length()), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(alg_id)

    def test_mgf1_parameters_that_are_not_an_alg_id(self):
        """
        GIVEN a received id-mgf1 with absent parameters, with NULL and with an INTEGER of 5000 digits.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for case, mgf_params in {"absent": None, "null": univ.Null(""), "integer": univ.Integer(_HUGE)}.items():
            params = rfc4055.RSASSA_PSS_params()
            params["hashAlgorithm"]["algorithm"] = sha256
            params["maskGenAlgorithm"]["algorithm"] = rfc8017.id_mgf1
            if mgf_params is not None:
                params["maskGenAlgorithm"]["parameters"] = mgf_params
            alg_id = _alg_id(rfc9481.id_RSASSA_PSS, univ.Any(encoder.encode(params)))
            with self.subTest(case=case), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(alg_id)

    def test_parameters_absent_or_not_decodable(self):
        """
        GIVEN id-RSASSA-PSS without parameters, with another type and with trailing data.
        WHEN they are resolved.
        THEN BadSigAlgIDParams is raised.
        """
        cases = {"absent": None, "other type": univ.Any(b"\x04\x01\x00"), "trailing": univ.Any(b"\x30\x00\x00")}
        for case, parameters in cases.items():
            with self.subTest(case=case), self.assertRaises(BadSigAlgIDParams):
                get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS, parameters))

    def test_rsassa_pss_oid_alone_has_no_hash(self):
        """
        GIVEN only the id-RSASSA-PSS OID.
        WHEN it is resolved.
        THEN the hash and the salt length are unknown, because they are in the parameters.
        """
        info = get_sig_alg_info(rfc9481.id_RSASSA_PSS)
        self.assertEqual((info.hash_alg, info.cms_digest, info.salt_length), (None, None, None))

    def test_shake_oids_have_absent_parameters_and_a_fixed_hash(self):
        """
        GIVEN the RSASSA-PSS-SHAKE256 identifier.
        WHEN it is resolved without and with parameters.
        THEN the hash is the SHAKE function and parameters are refused.
        """
        info = get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS_SHAKE256))
        self.assertEqual((info.hash_alg, info.pss, info.family), ("shake256", True, "rsa-pss"))
        with self.assertRaises(BadSigAlgIDParams):
            get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS_SHAKE256, univ.Null("")))

    def test_a_mismatch_error_is_a_bad_sig_alg_id(self):
        """
        GIVEN id-RSASSA-PSS without parameters.
        WHEN the error is caught as BadSigAlgID.
        THEN it is caught.
        """
        with self.assertRaises(BadSigAlgID):
            get_sig_alg_info(_alg_id(rfc9481.id_RSASSA_PSS))


class TestSignAndVerifyReadThePssParameters(unittest.TestCase):
    """Validation, signing and verification read an ``AlgorithmIdentifier`` as ``get_sig_alg_info`` does."""

    @classmethod
    def setUpClass(cls):
        """Generate one RSA key."""
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pub = cls.key.public_key()

    def _calls(self, alg_id: rfc5280.AlgorithmIdentifier, signature: bytes) -> dict:
        """Return the four functions that take ``alg_id``, ready to call."""
        return {
            "validate": lambda: validate_sig_alg_id(alg_id),
            "sign": lambda: sign_with_alg_id(self.key, alg_id, b"data"),
            "verify": lambda: verify_signature_with_alg_id(self.pub, alg_id, b"data", signature, allow_sha1=True),
            "verify_pss": lambda: verify_rsassa_pss_from_alg_id(self.pub, b"data", signature, alg_id),
        }

    def test_omitted_pss_fields_have_the_default_values(self):
        """
        GIVEN identifiers that omit fields of RSASSA-PSS-params, and the padding they stand for (RFC 4055 Section 3.1).
        WHEN they are validated, used to sign and used to verify a signature with that padding.
        THEN all of them work and the new signature has that padding, too.
        """
        sha1, sha256 = sha_alg_name_to_oid("sha1"), sha_alg_name_to_oid("sha256")
        cases = {
            "all omitted": (_pss_alg_id(), hashes.SHA1(), 20),
            "hash omitted": (_pss_alg_id(None, sha1, 24), hashes.SHA1(), 24),
            "MGF1 omitted": (_pss_alg_id(sha1, None, 24), hashes.SHA1(), 24),
            "salt omitted": (_pss_alg_id(sha256, sha256), hashes.SHA256(), 20),
        }
        for case, (alg_id, hash_alg, salt_length) in cases.items():
            pss = padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=salt_length)
            for function, call in self._calls(alg_id, self.key.sign(b"data", pss, hash_alg)).items():
                with self.subTest(case=case, function=function):
                    result = call()
                    if function == "sign":
                        self.pub.verify(result, b"data", pss, hash_alg)

    def test_bad_pss_parameters_are_refused(self):
        """
        GIVEN RSASSA-PSS parameters that are malformed or name something that is not a hash for RSASSA-PSS.
        WHEN they are validated, used to sign and used to verify a SHA-256 signature.
        THEN each function raises BadSigAlgIDParams.
        """
        sha256 = sha_alg_name_to_oid("sha256")
        trailing = _pss_alg_id(sha256, sha256, 32)
        trailing["parameters"] = univ.Any(trailing["parameters"].asOctets() + b"\x05\x00")
        mgf1_trailing = _pss_alg_id(sha256, sha256, 32, as_any=False)
        mgf1_trailing["parameters"]["maskGenAlgorithm"]["parameters"] = univ.Any(
            encoder.encode(_alg_id(sha256, univ.Null(""))) + b"\x05\x00"
        )
        cases = {
            "trailing data": trailing,
            "trailing data after the MGF1 hash": mgf1_trailing,
            "trailerField 2": _pss_alg_id(sha256, sha256, 32, trailer_field=2),
            "other MGF1 hash": _pss_alg_id(sha256, sha_alg_name_to_oid("sha512"), 32),
            "MGF1 with the default SHA-1": _pss_alg_id(sha256, None, 32),
        }
        not_a_hash = {
            "unknown OID": univ.ObjectIdentifier("1.2.3.4"),
            "SHA3-256": rfc9688.id_sha3_256,
            "SLH-DSA": SLH_DSA_NAME_2_OID["slh-dsa-sha2-128s"],
            "HashSLH-DSA": SLH_DSA_NAME_2_OID["slh-dsa-sha2-128s-sha256"],
            "HashML-DSA": ML_DSA_NAME_2_OID["ml-dsa-44-sha512"],
        }
        cases.update({name: _pss_alg_id(oid, oid, 32) for name, oid in not_a_hash.items()})
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        signature = self.key.sign(b"data", pss, hashes.SHA256())
        for case, alg_id in cases.items():
            for function, call in self._calls(alg_id, signature).items():
                with self.subTest(case=case, function=function), self.assertRaises(BadSigAlgIDParams):
                    call()

    def test_identifier_without_oid_is_refused(self):
        """
        GIVEN an AlgorithmIdentifier without an OID.
        WHEN it is validated, used to sign and used to verify.
        THEN each function raises BadAlg.
        """
        for function, call in self._calls(rfc5280.AlgorithmIdentifier(), b"signature").items():
            with self.subTest(function=function), self.assertRaises(BadAlg):
                call()

    def test_pkcs1_signature_with_absent_parameters_verifies(self):
        """
        GIVEN a PKCS #1 v1.5 signature with SHA-2, SHA-1 and SHA-3, and a received identifier without the NULL.
        WHEN it is verified, validated and used to sign.
        THEN SHA-2 verifies (RFC 4055 Section 5: MUST accept the parameters being absent). SHA-1 and SHA-3 are refused,
            and every hash is refused by the functions for a sender.
        """
        for hash_alg in ("sha224", "sha256", "sha384", "sha512", "sha1", "sha3_256"):
            signature = sign_data(b"data", self.key, hash_alg=hash_alg)
            oid = prepare_sig_alg_id(self.key, hash_alg=hash_alg)["algorithm"]
            received, _ = decoder.decode(encoder.encode(_alg_id(oid)), asn1Spec=rfc5280.AlgorithmIdentifier())
            calls = self._calls(received, signature)
            refused = ["validate", "sign"]
            with self.subTest(hash_alg=hash_alg):
                if hash_alg in ("sha1", "sha3_256"):
                    refused.append("verify")
                else:
                    calls["verify"]()
                    with self.assertRaises(InvalidSignature):
                        self._calls(received, signature[:-1] + bytes([signature[-1] ^ 1]))["verify"]()
                for function in refused:
                    with self.assertRaises(BadSigAlgIDParams):
                        calls[function]()

    def test_pkcs1_parameters_other_than_null_do_not_verify(self):
        """
        GIVEN a valid signature and its identifier with an INTEGER where NULL belongs.
        WHEN it is verified.
        THEN BadSigAlgIDParams is raised.
        """
        alg_id = _alg_id(rfc9481.sha256WithRSAEncryption, univ.Any(encoder.encode(univ.Integer(5))))
        with self.assertRaises(BadSigAlgIDParams):
            self._calls(alg_id, sign_data(b"data", self.key, hash_alg="sha256"))["verify"]()

    def test_rsa_encryption_is_refused(self):
        """
        GIVEN an rsaEncryption identifier, which is in the table but names no hash.
        WHEN it is validated, used to sign and used to verify.
        THEN each function raises BadAlg.
        """
        for function, call in self._calls(_alg_id(rfc8017.rsaEncryption, univ.Null("")), b"signature").items():
            with self.subTest(function=function), self.assertRaises(BadAlg):
                call()


if __name__ == "__main__":
    unittest.main()

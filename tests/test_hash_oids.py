# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for the hash registry: names, OIDs, digests, and where SHA-3 is not accepted."""

import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5280, rfc9481, rfc9688

from keyutils_py import (
    ML_DSA_PRE_HASH_OID_2_NAME,
    compute_hash,
    encode_to_der,
    get_hash_from_oid,
    get_rsa_oaep_padding,
    prepare_hash_alg_id,
    sha_alg_name_to_oid,
    sign_with_alg_id,
    verify_signature_with_alg_id,
)
from keyutils_py.exceptions import BadAsn1Data, BadSigAlgIDParams
from keyutils_py.keyutils import prepare_mgf1_alg_id, prepare_rsa_pss_alg_id
from keyutils_py.oids import SLH_DSA_NAME_2_OID
from keyutils_py.security import HASH_ALG_TO_STRENGTH

# Digests of b"abc" from the NIST example values for FIPS 180 and FIPS 202.
_ABC_DIGESTS = {
    "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
    "sha224": "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha384": "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    "sha512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    "sha3_224": "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
    "sha3_256": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    "sha3_384": "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
    "sha3_512": "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
    "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    "shake128": "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
    "shake256": "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
    "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
}

# The OIDs as RFC 8017 Appendix B.1, RFC 9688 Section 2 and RFC 8702 Section 2 write them.
_OIDS = {
    "sha1": "1.3.14.3.2.26",
    "sha224": "2.16.840.1.101.3.4.2.4",
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
    "sha3_224": "2.16.840.1.101.3.4.2.7",
    "sha3_256": "2.16.840.1.101.3.4.2.8",
    "sha3_384": "2.16.840.1.101.3.4.2.9",
    "sha3_512": "2.16.840.1.101.3.4.2.10",
    "shake128": "2.16.840.1.101.3.4.2.11",
    "shake256": "2.16.840.1.101.3.4.2.12",
}

_SHA3_OIDS = {
    "sha3_224": rfc9688.id_sha3_224,
    "sha3_256": rfc9688.id_sha3_256,
    "sha3_384": rfc9688.id_sha3_384,
    "sha3_512": rfc9688.id_sha3_512,
}


def _pss_alg_id(hash_oid: univ.ObjectIdentifier) -> rfc5280.AlgorithmIdentifier:
    """Build an id-RSASSA-PSS identifier by hand, with MGF1 over the same hash."""
    params = rfc4055.RSASSA_PSS_params()
    params["hashAlgorithm"]["algorithm"] = hash_oid
    mgf_hash = rfc5280.AlgorithmIdentifier()
    mgf_hash["algorithm"] = hash_oid
    params["maskGenAlgorithm"]["algorithm"] = rfc4055.id_mgf1
    params["maskGenAlgorithm"]["parameters"] = mgf_hash
    params["saltLength"] = 32
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = rfc9481.id_RSASSA_PSS
    alg_id["parameters"] = params
    return alg_id


def _oaep_params(hash_oid: univ.ObjectIdentifier, mgf_oid: univ.ObjectIdentifier) -> rfc4055.RSAES_OAEP_params:
    """Build OAEP parameters in the form that ``get_rsa_oaep_padding`` reads (the MGF1 parameter is a bare OID)."""
    params = rfc4055.RSAES_OAEP_params()
    params["hashFunc"]["algorithm"] = hash_oid
    params["maskGenFunc"]["algorithm"] = rfc4055.id_mgf1
    params["maskGenFunc"]["parameters"] = univ.Any(encode_to_der(mgf_oid))
    return params


class TestHashRegistry(unittest.TestCase):
    """sha_alg_name_to_oid, get_hash_from_oid, compute_hash and prepare_hash_alg_id."""

    def test_compute_hash_known_answers(self):
        """
        GIVEN the message "abc"
        WHEN it is hashed with every hash of the table
        THEN the digest is the published one, 32 octets for SHAKE128 and 64 for SHAKE256
        """
        self.assertEqual(set(_ABC_DIGESTS), set(HASH_ALG_TO_STRENGTH))
        for name, digest in _ABC_DIGESTS.items():
            with self.subTest(name=name):
                self.assertEqual(compute_hash(name, b"abc").hex(), digest)
                self.assertEqual(compute_hash(name.upper(), b"abc").hex(), digest)

    def test_compute_hash_refuses_names_outside_the_registry(self):
        """
        GIVEN a signature name, a hyphenated SHA-3 name and an unknown hash
        WHEN compute_hash is called
        THEN each raises ValueError
        """
        for name in ("rsa-sha256", "sha3-256", "md5"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                compute_hash(name, b"abc")

    def test_name_and_oid(self):
        """
        GIVEN the name of every hash of the table
        WHEN it is mapped to an OID and back
        THEN the OID is the published one and the name comes back
        """
        self.assertEqual(set(_OIDS), set(HASH_ALG_TO_STRENGTH))
        for name, oid in _OIDS.items():
            with self.subTest(name=name):
                self.assertEqual(str(sha_alg_name_to_oid(name)), oid)
                self.assertEqual(get_hash_from_oid(univ.ObjectIdentifier(oid)), name)

    def test_slh_dsa_oid_names_a_hash_only_in_pre_hash_mode(self):
        """
        GIVEN the OIDs of pure SLH-DSA and of HashSLH-DSA
        WHEN their hash is looked up
        THEN the pure OID has none and is refused as an OAEP hash, and the pre-hash OID has the one it names
        """
        pure = SLH_DSA_NAME_2_OID["slh-dsa-sha2-128s"]
        self.assertIsNone(get_hash_from_oid(pure))
        with self.assertRaises(BadAsn1Data):
            get_rsa_oaep_padding(_oaep_params(pure, pure))
        self.assertEqual(get_hash_from_oid(SLH_DSA_NAME_2_OID["slh-dsa-shake-128s-shake128"]), "shake128")

    def test_hash_ml_dsa_oids_name_sha512(self):
        """
        GIVEN the OIDs of HashML-DSA
        WHEN their hash is looked up
        THEN it is SHA-512 for all three parameter sets, and the OID is not that of the hash itself
        """
        self.assertEqual(
            sorted(ML_DSA_PRE_HASH_OID_2_NAME.values()), ["ml-dsa-44-sha512", "ml-dsa-65-sha512", "ml-dsa-87-sha512"]
        )
        for oid, name in ML_DSA_PRE_HASH_OID_2_NAME.items():
            with self.subTest(name=name):
                self.assertEqual(get_hash_from_oid(oid), "sha512")
                self.assertNotEqual(sha_alg_name_to_oid("sha512"), oid)

    def test_sha3_alg_id_has_no_parameters(self):
        """
        GIVEN a SHA-3 name
        WHEN its AlgorithmIdentifier is built
        THEN the parameters are absent, as RFC 9688 Section 2 requires
        """
        for name, oid in _SHA3_OIDS.items():
            with self.subTest(name=name):
                alg_id = prepare_hash_alg_id(name)
                self.assertEqual(alg_id["algorithm"], oid)
                self.assertFalse(alg_id["parameters"].isValue)
        self.assertEqual(encode_to_der(prepare_hash_alg_id("sha3_256")).hex(), "300b0609608648016503040208")


class TestSha3NotForRsaPssAndOaep(unittest.TestCase):
    """No RFC defines RSASSA-PSS or RSAES-OAEP with SHA-3, so their AlgorithmIdentifiers do not get it."""

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_builders_refuse_sha3(self):
        """
        GIVEN each of the four SHA-3 names as the hash or as the MGF1 hash
        WHEN an RSASSA-PSS or MGF1 AlgorithmIdentifier is built
        THEN ValueError is raised
        """
        for name in (*_SHA3_OIDS, "SHA3_256"):
            calls = [
                lambda: prepare_rsa_pss_alg_id(name),
                lambda: prepare_rsa_pss_alg_id(name, mgf1_hash_alg="sha256"),
                lambda: prepare_rsa_pss_alg_id("sha256", mgf1_hash_alg=name),
                lambda: prepare_mgf1_alg_id(name),
            ]
            for number, call in enumerate(calls):
                with self.subTest(name=name, call=number), self.assertRaises(ValueError):
                    call()

    def test_pss_verify_refuses_sha3(self):
        """
        GIVEN a correct RSASSA-PSS signature over each SHA-3 hash and its identifier
        WHEN it is verified
        THEN BadSigAlgIDParams is raised
        """
        for name, oid in _SHA3_OIDS.items():
            with self.subTest(name=name):
                hash_alg = getattr(hashes, name.upper())()
                pss = padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=32)
                signature = self.key.sign(b"data", pss, hash_alg)
                with self.assertRaises(BadSigAlgIDParams):
                    verify_signature_with_alg_id(self.key.public_key(), _pss_alg_id(oid), b"data", signature)

    def test_pss_sign_refuses_sha3(self):
        """
        GIVEN an RSASSA-PSS identifier that names one of the SHA-3 hashes
        WHEN sign_with_alg_id signs with it
        THEN BadSigAlgIDParams is raised
        """
        for name, oid in _SHA3_OIDS.items():
            with self.subTest(name=name), self.assertRaises(BadSigAlgIDParams):
                sign_with_alg_id(self.key, _pss_alg_id(oid), b"data")

    def test_oaep_padding_refuses_sha3(self):
        """
        GIVEN OAEP parameters that name each SHA-3 hash as the hash or as the MGF1 hash
        WHEN the padding is built
        THEN BadAsn1Data is raised
        """
        sha256 = sha_alg_name_to_oid("sha256")
        for name, oid in _SHA3_OIDS.items():
            for field, params in (("hashFunc", _oaep_params(oid, sha256)), ("mgf1", _oaep_params(sha256, oid))):
                with self.subTest(name=name, field=field), self.assertRaises(BadAsn1Data):
                    get_rsa_oaep_padding(params)


if __name__ == "__main__":
    unittest.main()

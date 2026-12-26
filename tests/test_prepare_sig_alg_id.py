# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``prepare_sig_alg_id``: the signature ``AlgorithmIdentifier`` of a key of every signature family.

The expected OIDs come from ``pyasn1_alt_modules`` or are written out, not from the tables of ``keyutils_py.oids``.
"""

import os
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from keyutils_py import (
    generate_key,
    load_private_key_from_file,
    prepare_sig_alg_id,
    sign_with_alg_id,
    validate_sig_alg_id,
    verify_signature_with_alg_id,
)
from keyutils_py.data import KEYS_DIR
from keyutils_py.exceptions import BadAlg
from keyutils_py.keys.trad_kem_keys import RSADecapKey
from keyutils_py.types import DHPrivateKey, Ed448PrivateKey, Ed25519PrivateKey, X448PrivateKey, X25519PrivateKey
from keyutils_py.utils import OQS_AVAILABLE
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5480, rfc8017, rfc9481, rfc9688, rfc9708, rfc9802, rfc9881, rfc9909

DATA = b"signed data"
# NIST CSOR, id-hash-ml-dsa-{44,65,87}-with-sha512: pyasn1_alt_modules has no constant for them.
_SIG_ALGS = "2.16.840.1.101.3.4.3"
HASH_ML_DSA = {
    "ml-dsa-44": univ.ObjectIdentifier(f"{_SIG_ALGS}.32"),
    "ml-dsa-65": univ.ObjectIdentifier(f"{_SIG_ALGS}.33"),
    "ml-dsa-87": univ.ObjectIdentifier(f"{_SIG_ALGS}.34"),
}
# RFC 10073 Section 6: the arcs of the composite signatures under 1.3.6.1.5.5.7.6.
_COMPOSITE = univ.ObjectIdentifier("1.3.6.1.5.5.7.6")


def _der(alg_id) -> str:
    return encoder.encode(alg_id).hex()


def _both(key):
    return key, key.public_key()


class TestPrepareSigAlgIdTraditional(unittest.TestCase):
    """RSA, ECDSA, DSA and EdDSA keys keep the identifiers that they had."""

    @classmethod
    def setUpClass(cls):
        """Make one key of each traditional signature family."""
        cls.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec = ec.generate_private_key(ec.SECP256R1())
        cls.dsa = load_private_key_from_file(os.path.join(KEYS_DIR, "trad_keys", "private-key-dsa-2048.pem"))
        cls.ed25519 = Ed25519PrivateKey.generate()
        cls.ed448 = Ed448PrivateKey.generate()

    def test_default_hash_is_sha256(self):
        """GIVEN a traditional signature key, private and public.

        WHEN the identifier is built without a hash, with None and with sha256,
        THEN the DER is the one for SHA-256, and the EdDSA keys get their only identifier.
        """
        for key, expected in (
            (self.rsa, "300d06092a864886f70d01010b0500"),
            (self.ec, "300a06082a8648ce3d040302"),
            (self.dsa, "300b0609608648016503040302"),
            (self.ed25519, "300506032b6570"),
            (self.ed448, "300506032b6571"),
        ):
            for given in _both(key):
                with self.subTest(key=type(given).__name__):
                    self.assertEqual(_der(prepare_sig_alg_id(given)), expected)
                    self.assertEqual(_der(prepare_sig_alg_id(given, None)), expected)
                    self.assertEqual(_der(prepare_sig_alg_id(given, "sha256")), expected)

    def test_hash_selects_the_oid(self):
        """GIVEN an RSA and an EC key.

        WHEN the identifier is built with another hash,
        THEN it has the OID for the hash, with NULL parameters for RSA only.
        """
        for key, hash_alg, oid in (
            (self.rsa, "sha384", rfc8017.sha384WithRSAEncryption),
            (self.rsa, "sha3_256", rfc9688.id_rsassa_pkcs1_v1_5_with_sha3_256),
            (self.ec, "sha512", rfc5480.ecdsa_with_SHA512),
            (self.ec, "shake128", rfc9481.id_ecdsa_with_shake128),
        ):
            with self.subTest(oid=str(oid)):
                alg_id = prepare_sig_alg_id(key, hash_alg)
                self.assertEqual(alg_id["algorithm"], oid)
                self.assertEqual(alg_id["parameters"].isValue, key is self.rsa)
                validate_sig_alg_id(alg_id)

    def test_rsa_pss(self):
        """GIVEN an RSA key and an EC key.

        WHEN the identifier is built with use_rsa_pss,
        THEN RSA gets id-RSASSA-PSS with SHA-256 or the given hash, and the EC key its usual OID.
        """
        for hash_alg, oid, salt_length in (
            (None, rfc4055.id_sha256, 32),
            ("sha256", rfc4055.id_sha256, 32),
            ("sha384", rfc4055.id_sha384, 48),
        ):
            with self.subTest(hash_alg=hash_alg):
                alg_id = prepare_sig_alg_id(self.rsa.public_key(), hash_alg, use_rsa_pss=True)
                self.assertEqual(alg_id["algorithm"], rfc4055.id_RSASSA_PSS)
                self.assertEqual(alg_id["parameters"]["hashAlgorithm"]["algorithm"], oid)
                self.assertEqual(int(alg_id["parameters"]["saltLength"]), salt_length)
        self.assertEqual(prepare_sig_alg_id(self.ec, use_rsa_pss=True)["algorithm"], rfc5480.ecdsa_with_SHA256)

    def test_sign_and_verify(self):
        """GIVEN an RSA, an EC and an EdDSA key.

        WHEN data is signed and verified with the built identifier,
        THEN the signature verifies.
        """
        for key in (self.rsa, self.ec, self.ed25519, self.ed448):
            for use_rsa_pss in (False, True):
                with self.subTest(key=type(key).__name__, use_rsa_pss=use_rsa_pss):
                    alg_id = prepare_sig_alg_id(key, use_rsa_pss=use_rsa_pss)
                    validate_sig_alg_id(alg_id)
                    signature = sign_with_alg_id(key, alg_id, DATA)
                    verify_signature_with_alg_id(key.public_key(), alg_id, DATA, signature)

    def test_unknown_hash_is_refused(self):
        """GIVEN an RSA, an EC and a DSA key.

        WHEN the identifier is built with a hash that has no signature OID for the key,
        THEN BadAlg is raised.
        """
        for key, hash_alg in ((self.rsa, "md5"), (self.rsa, ""), (self.ec, "shake512"), (self.dsa, "sha224")):
            with self.subTest(key=type(key).__name__, hash_alg=hash_alg), self.assertRaises(BadAlg):
                prepare_sig_alg_id(key, hash_alg)


class TestPrepareSigAlgIdPostQuantum(unittest.TestCase):
    """ML-DSA, SLH-DSA, Falcon and the stateful-hash keys."""

    def _check(self, key, oid, *hash_algs):
        """Check the OID, the absent parameters and a signature for each hash name."""
        for hash_alg in hash_algs:
            with self.subTest(key=key.name, hash_alg=hash_alg):
                for given in _both(key):
                    alg_id = prepare_sig_alg_id(given, hash_alg)
                    self.assertEqual(alg_id["algorithm"], oid)
                    self.assertFalse(alg_id["parameters"].isValue)
                    if hash_alg is None:
                        self.assertEqual(_der(prepare_sig_alg_id(given)), _der(alg_id))
                validate_sig_alg_id(alg_id)
                signature = sign_with_alg_id(key, alg_id, DATA)
                verify_signature_with_alg_id(key.public_key(), alg_id, DATA, signature)

    def test_ml_dsa(self):
        """GIVEN an ML-DSA key of each parameter set.

        WHEN the identifier is built with sha512, and with None or another hash,
        THEN sha512 selects the HashML-DSA OID, and the others give the pure OID.
        """
        for name, pure in (
            ("ml-dsa-44", rfc9881.id_ml_dsa_44),
            ("ml-dsa-65", rfc9881.id_ml_dsa_65),
            ("ml-dsa-87", rfc9881.id_ml_dsa_87),
        ):
            key = generate_key(name)
            self._check(key, pure, None, "sha256")
            self._check(key, HASH_ML_DSA[name], "sha512")

    def test_slh_dsa(self):
        """GIVEN SLH-DSA keys with the pre-hashes SHA-256, SHA-512, SHAKE128 and SHAKE256.

        WHEN the identifier is built with the hash of the parameter set, and with None or another hash,
        THEN the hash of the parameter set selects the HashSLH-DSA OID, and the others give the pure OID.
        """
        for name, pure, hash_alg, pre_hash, other in (
            ("sha2-128f", rfc9909.id_slh_dsa_sha2_128f, "sha256", "sha2_128f_with_sha256", "sha512"),
            ("sha2-192f", rfc9909.id_slh_dsa_sha2_192f, "sha512", "sha2_192f_with_sha512", "sha256"),
            ("shake-128f", rfc9909.id_slh_dsa_shake_128f, "shake128", "shake_128f_with_shake128", "sha256"),
            ("shake-192f", rfc9909.id_slh_dsa_shake_192f, "shake256", "shake_192f_with_shake256", "shake128"),
        ):
            key = generate_key(f"slh-dsa-{name}")
            self._check(key, pure, None, other)
            self._check(key, getattr(rfc9909, f"id_hash_slh_dsa_{pre_hash}"), hash_alg)

    def test_hss(self):
        """GIVEN an HSS key.

        WHEN the identifier is built without a hash and with the hash of its tree,
        THEN it is id-alg-hss-lms-hashsig without parameters.
        """
        self._check(generate_key("hss"), rfc9708.id_alg_hss_lms_hashsig, None, "sha256")

    @unittest.skipUnless(OQS_AVAILABLE, "Falcon, XMSS and XMSSMT keys require liboqs")
    def test_falcon_xmss_xmssmt(self):
        """GIVEN a Falcon, an XMSS and an XMSSMT key.

        WHEN the identifier is built without a hash and with a hash,
        THEN it is the only identifier of the key, without parameters.
        """
        for name, oid in (
            ("falcon-512", univ.ObjectIdentifier("1.3.9999.3.6")),
            ("falcon-padded-1024", univ.ObjectIdentifier("1.3.9999.3.19")),
            ("xmss-sha2_10_256", rfc9802.id_alg_xmss_hashsig),
            ("xmssmt-sha2_20/4_256", rfc9802.id_alg_xmssmt_hashsig),
        ):
            self._check(generate_key(name), oid, None, "sha512")

    @unittest.skipUnless(OQS_AVAILABLE, "Falcon, XMSS and XMSSMT keys require liboqs")
    def test_the_identifier_needs_no_liboqs(self):
        """GIVEN a key of each family that signs with liboqs, made before liboqs is hidden.

        WHEN the identifier is built,
        THEN it is the same as with liboqs.
        """
        names = ("falcon-512", "xmssmt-sha2_20/4_256", "ml-dsa-44", "slh-dsa-sha2-128f")
        keys = [given for name in names for given in _both(generate_key(name))]
        expected = [_der(prepare_sig_alg_id(key, "sha512")) for key in keys]
        modules = ("utils", "keys.abstract_pq", "keys.sig_keys", "keys.stateful_sig_keys", "factories.pq_stfl_factory")
        for target in [f"keyutils_py.{module}.oqs" for module in modules]:
            patcher = mock.patch(target, None)
            patcher.start()
            self.addCleanup(patcher.stop)
        with mock.patch("keyutils_py.utils.OQS_AVAILABLE", False):
            self.assertEqual([_der(prepare_sig_alg_id(key, "sha512")) for key in keys], expected)


class TestPrepareSigAlgIdComposite(unittest.TestCase):
    """A composite key names its own OID; ``use_rsa_pss`` selects the ``-pss`` one."""

    def test_composite(self):
        """GIVEN composite keys with an RSA, an ECDSA and an EdDSA half.

        WHEN the identifier is built with and without use_rsa_pss and with a hash,
        THEN only the RSA half has an OID per padding, the hash changes nothing, and the pair signs and verifies.
        """
        for name, arc, pss_arc in (
            ("composite-sig-ml-dsa-44-rsa2048", 38, 37),
            ("composite-sig-ml-dsa-65-rsa3072", 42, 41),
            ("composite-sig-ml-dsa-44-ecdsa-secp256r1", 40, 40),
            ("composite-sig-ml-dsa-87-ed448", 51, 51),
        ):
            key = generate_key(name)
            for use_rsa_pss, expected in ((False, arc), (True, pss_arc)):
                with self.subTest(name=name, use_rsa_pss=use_rsa_pss):
                    for given in _both(key):
                        for hash_alg in (None, "sha256", "sha512"):
                            alg_id = prepare_sig_alg_id(given, hash_alg, use_rsa_pss=use_rsa_pss)
                            self.assertEqual(alg_id["algorithm"], _COMPOSITE + (expected,))
                            self.assertFalse(alg_id["parameters"].isValue)
                    validate_sig_alg_id(alg_id)
                    signature = sign_with_alg_id(key, alg_id, DATA)
                    verify_signature_with_alg_id(key.public_key(), alg_id, DATA, signature)

    def test_ml_dsa_87_with_rsa_has_only_a_pss_oid(self):
        """GIVEN a composite key of ML-DSA-87 with RSA-3072, for which no PKCS #1 v1.5 OID exists.

        WHEN the identifier is built with and without use_rsa_pss,
        THEN the first has the RSASSA-PSS OID, and the second raises BadAlg that names use_rsa_pss.
        """
        for given in _both(generate_key("composite-sig-ml-dsa-87-rsa3072-pss")):
            with self.subTest(key=type(given).__name__):
                self.assertEqual(prepare_sig_alg_id(given, use_rsa_pss=True)["algorithm"], _COMPOSITE + (52,))
                with self.assertRaisesRegex(BadAlg, "use_rsa_pss"):
                    prepare_sig_alg_id(given)


class TestPrepareSigAlgIdNoSignatureKey(unittest.TestCase):
    """A key that cannot sign has no signature identifier."""

    def test_key_without_signature_is_refused(self):
        """GIVEN KEM and key agreement keys, private and public, and an object that is no key.

        WHEN the identifier is built with and without a hash,
        THEN BadAlg is raised.
        """
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        keys = [
            generate_key("ml-kem-768"),
            generate_key("composite-kem-ml-kem-768-x25519"),
            RSADecapKey(rsa_key),
            X25519PrivateKey.generate(),
            X448PrivateKey.generate(),
            DHPrivateKey.generate(),
        ]
        for given in [half for key in keys for half in _both(key)] + [None, object()]:
            for hash_alg, use_rsa_pss in ((None, False), ("sha512", True)):
                with self.subTest(key=type(given).__name__, hash_alg=hash_alg), self.assertRaises(BadAlg):
                    prepare_sig_alg_id(given, hash_alg, use_rsa_pss=use_rsa_pss)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()

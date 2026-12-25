# SPDX-FileCopyrightText: Copyright 2025
# SPDX-License-Identifier: Apache-2.0
#
# The original code is from the cmp-test-suite project:
#   https://github.com/siemens/cmp-test-suite
#  Code owner: Alexandr Railean
# This code may be modified, or just copy pasted from the original.
#

"""Round-trip tests for PQ signature and KEM keys (non-stateful)."""

import os
import tempfile
import unittest
from contextlib import nullcontext
from unittest import mock

from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ

from keyutils_py import (
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
    prepare_spki,
    private_key_to_private_numbers,
    save_key,
    sign_data,
    verify_signature,
)
from keyutils_py.keyutils import get_supported_pq_algorithms
from keyutils_py.utils import OQS_AVAILABLE
from keyutils_py.data import PQ_KEYS_DIR
from keyutils_py.enums import KeySaveType
from keyutils_py.exceptions import InvalidKeyData, MismatchingKey, MissingOQSDependencyError
from keyutils_py.keys.abstract_pq import (
    PQKEMPrivateKey,
    PQSignaturePrivateKey,
)
from keyutils_py.keys.kem_keys import FrodoKEMPrivateKey


class TestPQSignatureRoundTrip(unittest.TestCase):
    """ML-DSA / SLH-DSA work without liboqs (bundled FIPS implementations)."""

    def test_ml_dsa_44_sign_verify(self):
        """GIVEN ML-DSA-44 / WHEN sign+verify / THEN succeeds."""
        key = generate_key("ml-dsa-44")
        self.assertIsInstance(key, PQSignaturePrivateKey)
        sig = sign_data(b"keyutils-py PQ test", key)
        verify_signature(key.public_key(), sig, b"keyutils-py PQ test")

    def test_slh_dsa_sha2_128f_sign_verify(self):
        """GIVEN SLH-DSA-SHA2-128f / WHEN sign+verify / THEN succeeds."""
        key = generate_key("slh-dsa-sha2-128f")
        sig = sign_data(b"keyutils-py SLH test", key)
        verify_signature(key.public_key(), sig, b"keyutils-py SLH test")

    def test_ml_dsa_save_load_roundtrip(self):
        """GIVEN ML-DSA / WHEN save+load (seed) / THEN names match."""
        key = generate_key("ml-dsa-44")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k.pem")
            save_key(key, path, password="test-pw", save_type="seed")
            loaded = load_private_key_from_file(path, password="test-pw")
        self.assertEqual(loaded.name, "ml-dsa-44")

    def test_slh_dsa_save_load_roundtrip(self):
        """GIVEN SLH-DSA / WHEN save+load (seed) / THEN names match and signing works."""
        key = generate_key("slh-dsa-sha2-128f")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k.pem")
            save_key(key, path, password="test-pw", save_type="seed")
            loaded = load_private_key_from_file(path, password="test-pw")
        self.assertEqual(loaded.name, "slh-dsa-sha2-128f")
        sig = sign_data(b"after reload", loaded)
        verify_signature(loaded.public_key(), sig, b"after reload")


class TestPQKEMRoundTrip(unittest.TestCase):
    """ML-KEM works without liboqs (bundled fips203)."""

    def test_ml_kem_encaps_decaps(self):
        """GIVEN ML-KEM-512 / WHEN encaps+decaps / THEN shared secrets match."""
        key = generate_key("ml-kem-512")
        self.assertIsInstance(key, PQKEMPrivateKey)
        ss_a, ct = key.public_key().encaps()
        ss_b = key.decaps(ct)
        self.assertEqual(ss_a, ss_b)
        self.assertEqual(len(ss_a), 32)

    def test_ml_kem_save_load_roundtrip(self):
        """GIVEN ML-KEM / WHEN save+load+decaps / THEN shared secrets match."""
        key = generate_key("ml-kem-768")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k.pem")
            save_key(key, path, password="kem-pw", save_type="seed")
            loaded = load_private_key_from_file(path, password="kem-pw")
        self.assertEqual(loaded.name, "ml-kem-768")
        # Use the loaded key end-to-end:
        ss_a, ct = loaded.public_key().encaps()
        ss_b = loaded.decaps(ct)
        self.assertEqual(ss_a, ss_b)

    @unittest.skipUnless(OQS_AVAILABLE, "generate_key needs liboqs for FrodoKEM")
    def test_frodokem_976_shake_save_load_roundtrip(self):
        """GIVEN FrodoKEM-976-SHAKE / WHEN save (PKCS8) + load by OID / THEN name+decaps match."""
        key = generate_key("frodokem-976-shake")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k.pem")
            save_key(key, path, password="frodo-pw", save_type="seed")
            loaded = load_private_key_from_file(path, password="frodo-pw")
        self.assertEqual(loaded.name, "frodokem-976-shake")
        ss_a, ct = loaded.public_key().encaps()
        ss_b = loaded.decaps(ct)
        self.assertEqual(ss_a, ss_b)

    @unittest.skipUnless(OQS_AVAILABLE, "generate_key needs liboqs for FrodoKEM")
    def test_frodokem_1344_aes_save_load_roundtrip(self):
        """GIVEN FrodoKEM-1344-AES / WHEN save (PKCS8) + load by OID / THEN name+decaps match."""
        key = generate_key("frodokem-1344-aes")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k.pem")
            save_key(key, path, password="frodo-pw", save_type="seed")
            loaded = load_private_key_from_file(path, password="frodo-pw")
        self.assertEqual(loaded.name, "frodokem-1344-aes")
        ss_a, ct = loaded.public_key().encaps()
        ss_b = loaded.decaps(ct)
        self.assertEqual(ss_a, ss_b)

    def test_frodokem_640_is_unsupported(self):
        """GIVEN FrodoKEM-640 (no OID in the ISO 18033-2 arc) / WHEN a key is created / THEN it is rejected.

        The key class is used directly, because ``generate_key`` refuses every FrodoKEM name without liboqs
        before it looks at the name.
        """
        with self.assertRaises(ValueError):
            FrodoKEMPrivateKey(alg_name="frodokem-640-aes")

    @unittest.skipUnless(OQS_AVAILABLE, "generate_key needs liboqs for FrodoKEM")
    def test_frodokem_key_is_rebuilt_from_its_seed(self):
        """GIVEN a FrodoKEM key structure that holds the seed.
        WHEN it is loaded.
        THEN the key equals the original one and keeps the seed.
        """
        key = generate_key("frodokem-976-shake")
        structure = prepare_one_asymmetric_key(key, key_save_type="seed")
        self.assertEqual(len(structure["privateKey"].asOctets()), 88)
        loaded = load_private_key_from_one_asym_key(structure)
        self.assertEqual(loaded, key)
        self.assertEqual(private_key_to_private_numbers(loaded), private_key_to_private_numbers(key))

    @unittest.skipUnless(OQS_AVAILABLE, "generate_key needs liboqs for FrodoKEM")
    def test_frodokem_private_key_of_the_wrong_length_is_refused(self):
        """GIVEN a FrodoKEM key structure, whose private key is empty, one octet too short or one too long.
        WHEN it is loaded, with liboqs and with the Python implementation.
        THEN InvalidKeyData.
        """
        structure = prepare_one_asymmetric_key(generate_key("frodokem-976-shake"), key_save_type="raw")
        private_key = structure["privateKey"].asOctets()
        without_oqs = mock.patch("keyutils_py.keys.kem_keys.oqs", None)
        for backend, context in (("liboqs", nullcontext()), ("Python", without_oqs)):
            with context:
                for changed in (b"", private_key[:-1], private_key + b"\x00"):
                    structure["privateKey"] = univ.OctetString(changed)
                    with self.subTest(backend=backend, length=len(changed)), self.assertRaises(InvalidKeyData):
                        load_private_key_from_one_asym_key(structure)


class TestPQPublicKeyLength(unittest.TestCase):
    """A public key of the wrong length is refused on load, and not only when it is used."""

    def test_public_key_of_the_wrong_length_is_refused(self):
        """GIVEN ML-DSA and Falcon public keys that are empty, one octet too short or one too long.
        WHEN they are loaded from a SubjectPublicKeyInfo, and as the public key of a OneAsymmetricKey.
        THEN InvalidKeyData.
        """
        algorithms = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]
        if OQS_AVAILABLE:
            algorithms += ["falcon-512", "falcon-1024", "falcon-padded-512", "falcon-padded-1024"]
        for alg in algorithms:
            key = generate_key(alg)
            spki = prepare_spki(key.public_key())
            one_asym_key = prepare_one_asymmetric_key(key, version="v2", key_save_type="raw")
            public_key = spki["subjectPublicKey"].asOctets()
            self.assertEqual(load_public_key_from_spki(spki), key.public_key())
            self.assertEqual(load_private_key_from_one_asym_key(one_asym_key), key)
            for changed in (b"", public_key[:-1], public_key + b"\x00"):
                spki["subjectPublicKey"] = univ.BitString.fromOctetString(changed)
                one_asym_key["publicKey"] = one_asym_key["publicKey"].clone(univ.BitString.fromOctetString(changed))
                with self.subTest(alg=alg, length=len(changed), form="spki"), self.assertRaises(InvalidKeyData):
                    load_public_key_from_spki(spki)
                with self.subTest(alg=alg, length=len(changed), form="v2"), self.assertRaises(InvalidKeyData):
                    load_private_key_from_one_asym_key(one_asym_key)


class TestMLKEMPublicKeyCheck(unittest.TestCase):
    """The encapsulation key check of FIPS 203, Section 7.2, does not depend on the backend."""

    def _assert_refused(self, change, message):
        """Assert that a changed raw key is refused with InvalidKeyData, with liboqs, if installed, and without it."""
        without_oqs = mock.patch("keyutils_py.keys.kem_keys.oqs", None)
        for alg in ("ml-kem-512", "ml-kem-768", "ml-kem-1024"):
            spki = prepare_spki(generate_key(alg).public_key())
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(change(spki["subjectPublicKey"].asOctets()))
            for backend, context in (("default", nullcontext()), ("Python", without_oqs)):
                with context, self.subTest(alg=alg, backend=backend), self.assertRaisesRegex(InvalidKeyData, message):
                    load_public_key_from_spki(spki)

    def test_public_key_with_a_coefficient_out_of_range_is_refused(self):
        """GIVEN ML-KEM public keys, whose first or last coefficient is 3329, the smallest invalid value.
        WHEN they are loaded from a SubjectPublicKeyInfo.
        THEN InvalidKeyData that names the coefficient.
        """
        # Three octets hold two 12-bit coefficients, 3329 is 0xD01; the last 32 octets are the seed rho.
        self._assert_refused(lambda ek: bytes([0x01, ek[1] & 0xF0 | 0x0D]) + ek[2:], "coefficient")
        self._assert_refused(lambda ek: ek[:-34] + bytes([ek[-34] & 0x0F | 0x10, 0xD0]) + ek[-32:], "coefficient")

    def test_public_key_of_the_wrong_length_is_refused(self):
        """GIVEN ML-KEM public keys that are empty, cut off within the coefficients, or one octet too long.
        WHEN they are loaded from a SubjectPublicKeyInfo.
        THEN InvalidKeyData.
        """
        for change in (lambda ek: b"", lambda ek: ek[:500], lambda ek: ek + b"\x00"):
            self._assert_refused(change, "")

    def test_public_key_with_the_largest_coefficient_is_accepted(self):
        """GIVEN ML-KEM public keys, whose first two coefficients are 3328, the largest valid value.
        WHEN they are loaded and used to encapsulate.
        THEN no error.
        """
        for alg in ("ml-kem-512", "ml-kem-768", "ml-kem-1024"):
            with self.subTest(alg=alg):
                spki = prepare_spki(generate_key(alg).public_key())
                ek = b"\x00\x0d\xd0" + spki["subjectPublicKey"].asOctets()[3:]
                spki["subjectPublicKey"] = univ.BitString.fromOctetString(ek)
                public_key = load_public_key_from_spki(spki)
                self.assertEqual(len(public_key.encaps()[1]), public_key.ct_length)


class TestFrodoKEMOIDTable(unittest.TestCase):
    """The FrodoKEM OID table must stay a clean bijection onto the ISO/IEC 18033-2 arc."""

    def test_name_to_oid_is_bijective(self):
        """GIVEN FRODOKEM_NAME_2_OID / THEN every name and OID is unique (no collisions)."""
        from keyutils_py.oids import FRODOKEM_NAME_2_OID

        names = list(FRODOKEM_NAME_2_OID.keys())
        oids = list(FRODOKEM_NAME_2_OID.values())
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(oids), len(set(oids)))

    def test_no_frodokem_640_or_efrodokem(self):
        """GIVEN FRODOKEM_NAME_2_OID / THEN 640 and eFrodoKEM variants (unassigned by the draft) are absent."""
        from keyutils_py.oids import FRODOKEM_NAME_2_OID

        for name in FRODOKEM_NAME_2_OID:
            self.assertNotIn("640", name)
            self.assertFalse(name.startswith("efrodokem"))


class TestPQAlgorithmListing(unittest.TestCase):
    def test_get_supported_pq_algorithms_dict_shape(self):
        """GIVEN the package / WHEN listing / THEN ml-dsa / slh-dsa / ml-kem are populated."""
        families = get_supported_pq_algorithms()
        self.assertEqual(
            set(families.keys()),
            {"ml-dsa", "slh-dsa", "falcon", "ml-kem", "frodokem", "mceliece", "sntrup761"},
        )
        self.assertGreater(len(families["ml-dsa"]), 0)
        self.assertGreater(len(families["slh-dsa"]), 0)
        self.assertGreater(len(families["ml-kem"]), 0)

    def test_get_supported_pq_algorithms_unknown_family(self):
        """GIVEN an unknown family / WHEN looked up / THEN ValueError."""
        with self.assertRaises(ValueError):
            get_supported_pq_algorithms("not-a-family")


@unittest.skipUnless(OQS_AVAILABLE, "liboqs not installed; oqs-only tests skipped")
class TestOQSOnlyAlgorithms(unittest.TestCase):
    """Falcon, FrodoKEM (oqs-mode), McEliece, SNTRUP761 require liboqs."""

    def test_falcon_512_sign_verify(self):
        key = generate_key("falcon-512")
        sig = sign_data(b"falcon", key)
        verify_signature(key.public_key(), sig, b"falcon")


class TestOQSGatedErrors(unittest.TestCase):
    """Without liboqs, oqs-only algorithms raise the clean MissingOQSDependencyError."""

    def setUp(self) -> None:
        from keyutils_py import utils

        self._utils_mod = utils
        self._original = utils.OQS_AVAILABLE
        utils.OQS_AVAILABLE = False

    def tearDown(self) -> None:
        self._utils_mod.OQS_AVAILABLE = self._original

    def test_falcon_generate_raises_without_oqs(self):
        """GIVEN no liboqs / WHEN generating Falcon / THEN MissingOQSDependencyError."""
        with self.assertRaises(MissingOQSDependencyError):
            generate_key("falcon-512")

    def test_mceliece_generate_raises_without_oqs(self):
        with self.assertRaises(MissingOQSDependencyError):
            generate_key("mceliece-348864")

    def test_sntrup761_generate_raises_without_oqs(self):
        with self.assertRaises(MissingOQSDependencyError):
            generate_key("sntrup761")

    def test_ml_dsa_works_without_oqs(self):
        """GIVEN no liboqs / WHEN generating ML-DSA / THEN succeeds (uses bundled fips204)."""
        key = generate_key("ml-dsa-44")
        self.assertEqual(key.name, "ml-dsa-44")


class TestPQFixtureLoading(unittest.TestCase):
    """Load the bundled ML-DSA / ML-KEM / SLH-DSA fixtures (no oqs required)."""

    def test_load_ml_dsa_seed_fixture(self):
        path = os.path.join(PQ_KEYS_DIR, "private-key-ml-dsa-44-seed.pem")
        if not os.path.exists(path):
            self.skipTest(f"Fixture not present: {path}")
        key = load_private_key_from_file(path)
        self.assertEqual(key.name, "ml-dsa-44")

    def test_load_ml_kem_seed_fixture(self):
        path = os.path.join(PQ_KEYS_DIR, "private-key-ml-kem-512-seed.pem")
        if not os.path.exists(path):
            self.skipTest(f"Fixture not present: {path}")
        key = load_private_key_from_file(path)
        self.assertEqual(key.name, "ml-kem-512")

    def test_load_slh_dsa_seed_fixture(self):
        path = os.path.join(PQ_KEYS_DIR, "private-key-slh-dsa-sha2-128f-seed.pem")
        if not os.path.exists(path):
            self.skipTest(f"Fixture not present: {path}")
        key = load_private_key_from_file(path)
        self.assertEqual(key.name, "slh-dsa-sha2-128f")


class TestCryptographyInteroperability(unittest.TestCase):
    """Keys generated and serialised by our library must load and work in the cryptography package.

    Our ``PQKeyFactory.save_private_key_one_asym_key(version=0)`` produces a
    standard PKCS#8 OneAsymmetricKey with the seed encoded as ``[0] IMPLICIT``
    — the exact format that OpenSSL / cryptography expects.  These tests verify:

    * The DER parses without error.
    * The derived public key is bit-for-bit identical in both libraries.
    * Cross-library encaps/decaps (ML-KEM) and sign/verify (ML-DSA) succeed.
    """

    def test_ml_kem_768_save_ours_load_cryptography(self):
        """GIVEN ML-KEM-768 / WHEN saved with our PKCS8 logic / THEN cryptography loads and cross-decaps works."""
        from cryptography.hazmat.primitives.asymmetric import mlkem as crypto_mlkem
        from cryptography.hazmat.primitives.serialization import load_der_private_key

        from keyutils_py.factories.pq_factory import PQKeyFactory

        key = generate_key("ml-kem-768")

        # Serialise with our own ASN.1 encoding (version-0 = seed-only, no trailing public key blob)
        der = PQKeyFactory.save_private_key_one_asym_key(
            private_key=key,
            save_type="seed",
            version=0,
            include_public_key=None,
        )

        crypto_key = load_der_private_key(der, password=None)
        self.assertIsInstance(crypto_key, crypto_mlkem.MLKEM768PrivateKey)

        # Both libraries must agree on the public key
        self.assertEqual(
            key.public_key().public_bytes_raw(),
            crypto_key.public_key().public_bytes_raw(),
        )

        # Our encaps → cryptography decaps
        ss_our, ct = key.public_key().encaps()
        ss_crypto = crypto_key.decapsulate(ct)
        self.assertEqual(ss_our, ss_crypto)

        # Cryptography encaps → our decaps
        ss_crypto2, ct2 = crypto_key.public_key().encapsulate()
        ss_our2 = key.decaps(ct2)
        self.assertEqual(ss_crypto2, ss_our2)

    def test_ml_dsa_44_save_ours_load_cryptography(self):
        """GIVEN ML-DSA-44 / WHEN saved with our PKCS8 logic / THEN cryptography loads and cross-sign/verify works."""
        from cryptography.hazmat.primitives.asymmetric import mldsa as crypto_mldsa
        from cryptography.hazmat.primitives.serialization import load_der_private_key

        from keyutils_py.factories.pq_factory import PQKeyFactory

        key = generate_key("ml-dsa-44")

        der = PQKeyFactory.save_private_key_one_asym_key(
            private_key=key,
            save_type="seed",
            version=0,
            include_public_key=None,
        )

        crypto_key = load_der_private_key(der, password=None)
        self.assertIsInstance(crypto_key, crypto_mldsa.MLDSA44PrivateKey)

        # Both libraries must agree on the public key
        self.assertEqual(
            key.public_key().public_bytes_raw(),
            crypto_key.public_key().public_bytes_raw(),
        )

        msg = b"keyutils-py cross-library interop test"

        # Our library signs → cryptography verifies
        sig = sign_data(msg, key)
        crypto_key.public_key().verify(sig, msg)  # raises InvalidSignature on failure

        # Cryptography signs → our library verifies
        sig2 = crypto_key.sign(msg)
        verify_signature(key.public_key(), sig2, msg)


class TestSeedAndExpandedKeyMismatch(unittest.TestCase):
    """The `both` CHOICE is refused if expandedKey is not the expansion of the seed.

    RFC 9881, Section 8.2, and RFC 9935, Section 8: "If the check is done and the seed and the expandedKey
    are not consistent, the recipient MUST reject the private key as malformed."
    """

    NAMES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "ml-kem-512", "ml-kem-768", "ml-kem-1024")

    def test_mismatch_is_refused(self):
        """
        GIVEN the seed and expanded private key of every ML-DSA and ML-KEM parameter set.
        WHEN loading them from a OneAsymmetricKey and as raw bytes, with the first or the last octet changed,
        THEN should they be refused, also if only z of ML-KEM differs, which leaves the public key the same.
        """
        for name in self.NAMES:
            key = generate_key(name)
            seed, raw = key.private_numbers(), key.private_bytes_raw()
            der = der_encode(prepare_one_asymmetric_key(key, key_save_type=KeySaveType.SEED_AND_RAW))
            self.assertEqual(der.count(raw), 1)
            self.assertEqual(load_private_key_from_one_asym_key(der).private_bytes_raw(), raw)
            self.assertEqual(type(key).from_private_bytes(seed + raw, name).private_bytes_raw(), raw)
            for label, bad in (
                ("first octet", bytes([raw[0] ^ 1]) + raw[1:]),
                ("last octet", raw[:-1] + bytes([raw[-1] ^ 1])),
            ):
                with self.subTest(f"{name}, OneAsymmetricKey, {label}"), self.assertRaises(MismatchingKey):
                    load_private_key_from_one_asym_key(der.replace(raw, bad))
                with self.subTest(f"{name}, raw bytes, {label}"), self.assertRaises(InvalidKeyData):
                    type(key).from_private_bytes(seed + bad, name)


class TestMLKEMExpandedKeyHashCheck(unittest.TestCase):
    """An ML-KEM expandedKey is refused if H(ek) is not the hash of its encapsulation key.

    FIPS 203, Section 7.3, and RFC 9935, Section 8: "before use, a "hash check" MUST be performed".
    """

    def test_wrong_hash_is_refused(self):
        """
        GIVEN the expanded private key of every ML-KEM parameter set, stored without the seed.
        WHEN loading it from a OneAsymmetricKey and as raw bytes, with an octet of ek or of H(ek) changed,
        THEN should it be refused, and the unchanged key be loaded.
        """
        for name in ("ml-kem-512", "ml-kem-768", "ml-kem-1024"):
            key = generate_key(name)
            raw = key.private_bytes_raw()
            der = der_encode(prepare_one_asymmetric_key(key, version="v1", key_save_type=KeySaveType.RAW))
            self.assertEqual(der.count(raw), 1)
            self.assertEqual(load_private_key_from_one_asym_key(der).private_bytes_raw(), raw)
            self.assertEqual(type(key).from_private_bytes(raw, name).private_bytes_raw(), raw)
            # The expanded key ends with ek || H(ek) || z, where H(ek) and z are 32 octets each.
            for label, index in (("last octet of ek", -65), ("first octet of H(ek)", -64), ("last of H(ek)", -33)):
                bad = bytearray(raw)
                bad[index] ^= 1
                with self.subTest(f"{name}, OneAsymmetricKey, {label}"), self.assertRaises(InvalidKeyData):
                    load_private_key_from_one_asym_key(der.replace(raw, bytes(bad)))
                with self.subTest(f"{name}, raw bytes, {label}"), self.assertRaises(InvalidKeyData):
                    type(key).from_private_bytes(bytes(bad), name)


if __name__ == "__main__":
    unittest.main()

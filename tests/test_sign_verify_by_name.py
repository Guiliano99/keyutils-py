# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for the RSA keys and the keyword options of ``sign_data`` and ``verify_signature``.

``cryptography``, called directly, is the other side: it verifies what ``sign_data`` makes, and it makes what
``verify_signature`` verifies. It has no RSASSA-PSS with SHAKE, so those signatures are checked against
``sign_with_alg_id`` and ``verify_signature_with_alg_id``.
"""

import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from keyutils_py import (
    generate_key,
    manipulate_sig_based_on_key,
    sign_data,
    sign_with_alg_id,
    verify_signature,
    verify_signature_with_alg_id,
)
from keyutils_py.keyutils import prepare_rsa_pss_alg_id
from keyutils_py.types import Ed25519PrivateKey

DATA = b"keyutils-py sign and verify by name"
HASHES = {
    "sha1": hashes.SHA1(),
    "sha224": hashes.SHA224(),
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
    "sha3_256": hashes.SHA3_256(),
}
# The options of an RSASSA-PSS signature, and the hash and the salt length that they stand for.
PSS_CASES = [({}, "sha256", 32), ({"salt_length": 0}, "sha256", 0), ({"salt_length": 20}, "sha256", 20)]
PSS_CASES += [({"hash_alg": name}, name, hash_alg.digest_size) for name, hash_alg in HASHES.items()]


def _pss(mgf1_hash: str, salt_length: int) -> padding.PSS:
    return padding.PSS(padding.MGF1(HASHES[mgf1_hash]), salt_length)


class _RsaTestCase(unittest.TestCase):
    """One RSA key for all tests of a class."""

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pub = cls.key.public_key()

    def assert_refused(self, signature: bytes, data: bytes = DATA, **options):
        """Assert that ``verify_signature`` raises ``InvalidSignature``."""
        with self.assertRaises(InvalidSignature):
            verify_signature(self.pub, signature, data, **options)


class TestRsaPkcs1v15(_RsaTestCase):
    """RSA keys sign and verify PKCS#1 v1.5 unless ``use_rsa_pss`` is set."""

    def test_cryptography_verifies_the_signature(self):
        """GIVEN an RSA key and a hash name, or no hash name.

        WHEN sign_data signs.
        THEN cryptography verifies PKCS#1 v1.5 with that hash, or with SHA-256.
        """
        for options, name in [({}, "sha256"), *(({"hash_alg": name}, name) for name in HASHES)]:
            with self.subTest(options=options):
                signature = sign_data(DATA, self.key, **options)
                self.pub.verify(signature, DATA, padding.PKCS1v15(), HASHES[name])

    def test_a_signature_of_cryptography_verifies(self):
        """GIVEN a PKCS#1 v1.5 signature of cryptography.

        WHEN verify_signature gets the hash name, or no hash name for SHA-256.
        THEN the signature is accepted.
        """
        for options, name in [({}, "sha256"), *(({"hash_alg": name}, name) for name in HASHES)]:
            with self.subTest(options=options):
                signature = self.key.sign(DATA, padding.PKCS1v15(), HASHES[name])
                verify_signature(self.pub, signature, DATA, **options)

    def test_a_wrong_signature_is_refused(self):
        """GIVEN a PKCS#1 v1.5 signature with SHA-256.

        WHEN the signature, the data, the hash, the padding or the key is another one.
        THEN InvalidSignature is raised.
        """
        signature = sign_data(DATA, self.key)
        self.assert_refused(manipulate_sig_based_on_key(signature, self.key))
        self.assert_refused(signature[:-1])
        self.assert_refused(signature, DATA + b"x")
        self.assert_refused(signature, hash_alg="sha384")
        self.assert_refused(signature, use_rsa_pss=True)
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(InvalidSignature):
            verify_signature(other_key.public_key(), signature, DATA)


class TestRsaPss(_RsaTestCase):
    """RSA keys with ``use_rsa_pss=True``."""

    def test_cryptography_verifies_the_signature(self):
        """GIVEN an RSA key and RSASSA-PSS options.

        WHEN sign_data signs.
        THEN cryptography and verify_signature with the same options accept the signature.
        """
        for options, name, salt_length in PSS_CASES:
            with self.subTest(options=options):
                signature = sign_data(DATA, self.key, use_rsa_pss=True, **options)
                self.pub.verify(signature, DATA, _pss(name, salt_length), HASHES[name])
                verify_signature(self.pub, signature, DATA, use_rsa_pss=True, **options)

    def test_a_signature_of_cryptography_verifies(self):
        """GIVEN an RSASSA-PSS signature of cryptography.

        WHEN verify_signature gets the options that stand for its hash and salt length.
        THEN the signature is accepted.
        """
        for options, name, salt_length in PSS_CASES:
            with self.subTest(options=options):
                signature = self.key.sign(DATA, _pss(name, salt_length), HASHES[name])
                verify_signature(self.pub, signature, DATA, use_rsa_pss=True, **options)

    def test_shake_agrees_with_the_algorithm_identifier(self):
        """GIVEN RSASSA-PSS with SHAKE128 or SHAKE256.

        WHEN one side works by name and the other with the AlgorithmIdentifier.
        THEN each accepts the signature of the other.
        """
        for name in ("shake128", "shake256"):
            with self.subTest(name):
                options = {"use_rsa_pss": True, "hash_alg": name}
                alg_id = prepare_rsa_pss_alg_id(name)
                verify_signature_with_alg_id(self.pub, alg_id, DATA, sign_data(DATA, self.key, **options))
                verify_signature(self.pub, sign_with_alg_id(self.key, alg_id, DATA), DATA, **options)

    def test_a_wrong_signature_is_refused(self):
        """GIVEN RSASSA-PSS signatures with SHA-256, SHAKE128 and SHAKE256, with and without a salt.

        WHEN the signature, the data, the salt length, the hash or the padding is another one.
        THEN InvalidSignature is raised, and the right options are accepted.
        """
        for name, other in (("sha256", "sha384"), ("shake128", "shake256"), ("shake256", "sha256")):
            for salt_length, wrong_length in ((None, 0), (0, None), (20, 21)):
                with self.subTest(hash_alg=name, salt_length=salt_length):
                    options = {"use_rsa_pss": True, "hash_alg": name, "salt_length": salt_length}
                    signature = sign_data(DATA, self.key, **options)
                    verify_signature(self.pub, signature, DATA, **options)
                    self.assert_refused(manipulate_sig_based_on_key(signature, self.key), **options)
                    self.assert_refused(signature[:-1], **options)
                    self.assert_refused(signature, DATA + b"x", **options)
                    self.assert_refused(signature, **{**options, "salt_length": wrong_length})
                    self.assert_refused(signature, **{**options, "hash_alg": other})
                    self.assert_refused(signature)

    def test_second_hash_alg_makes_a_signature_that_is_refused(self):
        """GIVEN hash_alg sha256 and second_hash_alg sha512.

        WHEN sign_data signs with RSASSA-PSS.
        THEN the MGF1 hash and the salt are those of SHA-256, the message hash is SHA-512, and verify_signature refuses.
        """
        signature = sign_data(DATA, self.key, use_rsa_pss=True, hash_alg="sha256", second_hash_alg="sha512")
        self.pub.verify(signature, DATA, _pss("sha256", 32), HASHES["sha512"])
        self.assert_refused(signature, use_rsa_pss=True, hash_alg="sha256")
        self.assert_refused(signature, use_rsa_pss=True, hash_alg="sha512", salt_length=32)
        with self.assertRaises(TypeError):
            verify_signature(self.pub, signature, DATA, use_rsa_pss=True, second_hash_alg="sha512")


class TestOptions(_RsaTestCase):
    """The options are keyword-only parameters, the same for every key family."""

    def test_an_unknown_option_is_a_type_error(self):
        """GIVEN a signature key of each kind.

        WHEN hash_algo is given instead of hash_alg.
        THEN sign_data and verify_signature raise TypeError and name it.
        """
        keys = [self.key, ec.generate_private_key(ec.SECP256R1()), Ed25519PrivateKey.generate()]
        for key in [*keys, generate_key("ml-dsa-44"), generate_key("composite-sig-ml-dsa-44-ed25519")]:
            with self.subTest(type(key).__name__):
                signature = sign_data(DATA, key)
                with self.assertRaisesRegex(TypeError, "hash_algo"):
                    sign_data(DATA, key, hash_algo="sha512")
                with self.assertRaisesRegex(TypeError, "hash_algo"):
                    verify_signature(key.public_key(), signature, DATA, hash_algo="sha512")

    def test_a_known_option_that_does_not_apply_is_ignored(self):
        """GIVEN an Ed25519 key and an HSS key.

        WHEN options of other key families are given.
        THEN the data is signed and verified as without them.
        """
        shared = {"hash_alg": "sha512", "ctx": b"ctx", "use_rsa_pss": True, "salt_length": 0, "use_pss": True}
        for key in (Ed25519PrivateKey.generate(), generate_key("hss_lms_sha256_m32_h5_lmots_sha256_n32_w8")):
            with self.subTest(type(key).__name__):
                signature = sign_data(DATA, key, second_hash_alg="sha1", **shared)
                verify_signature(key.public_key(), signature, DATA)
                verify_signature(key.public_key(), signature, DATA, use_pre_hash=True, **shared)

    def test_composite_keys_take_ctx_and_use_pss(self):
        """GIVEN a composite key with an RSA half.

        WHEN ctx and use_pss are given.
        THEN they select what is signed, and verify_signature needs the same ones.
        """
        key = generate_key("composite-sig-ml-dsa-44-rsa2048")
        options = {"ctx": b"ctx", "use_pss": True}
        signature = sign_data(DATA, key, **options)
        verify_signature(key.public_key(), signature, DATA, **options)
        for changed in ({"ctx": b""}, {"use_pss": False}):
            with self.subTest(changed), self.assertRaises(InvalidSignature):
                verify_signature(key.public_key(), signature, DATA, **{**options, **changed})

    def test_an_option_that_would_change_the_algorithm_is_refused(self):
        """GIVEN a composite key with hash or RSASSA-PSS options, and an RSA key with the use_pss of composite keys.

        WHEN the data is signed or verified.
        THEN TypeError is raised, as signing would otherwise use another hash or padding than asked for.
        """
        composite = generate_key("composite-sig-ml-dsa-44-rsa2048")
        cases = [(composite, {"hash_alg": "sha512"}), (composite, {"use_rsa_pss": True})]
        for key, options in [*cases, (composite, {"salt_length": 0}), (self.key, {"use_pss": True})]:
            with self.subTest(key=type(key).__name__, options=options):
                with self.assertRaisesRegex(TypeError, next(iter(options))):
                    sign_data(DATA, key, **options)
                with self.assertRaisesRegex(TypeError, next(iter(options))):
                    verify_signature(key.public_key(), b"signature", DATA, **options)
        with self.assertRaisesRegex(TypeError, "second_hash_alg"):
            sign_data(DATA, composite, second_hash_alg="sha512")
        with self.assertRaisesRegex(TypeError, "use_pre_hash"):
            verify_signature(composite.public_key(), b"signature", DATA, use_pre_hash=True)

    def test_second_hash_alg_is_ignored_with_shake_and_pkcs1_v1_5(self):
        """GIVEN an RSA key.

        WHEN data is signed with second_hash_alg, under RSASSA-PSS with SHAKE and under PKCS#1 v1.5.
        THEN the option has no effect and the signature verifies.
        """
        for options in ({"use_rsa_pss": True, "hash_alg": "shake256"}, {"hash_alg": "sha256"}):
            with self.subTest(options):
                signature = sign_data(DATA, self.key, second_hash_alg="sha512", **options)
                verify_signature(self.key.public_key(), signature, DATA, **options)


if __name__ == "__main__":
    unittest.main()

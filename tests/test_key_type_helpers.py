# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Exercise the public key predicates and narrowing checks."""

import unittest
import weakref
from pathlib import Path
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric import ec, rsa

import keyutils_py as keys
from keyutils_py import types
from keyutils_py.data import KEYS_DIR


_KEM_KEYS = {"composite-kem", "ml-kem", "rsa-kem", "xwing"}
_TRAD_SIGNATURE_KEYS = {"dsa", "ec", "ed25519", "rsa"}
_PQ_SIGNATURE_KEYS = {"hss", "ml-dsa"}
_SINGLE_SIGNATURE_KEYS = _TRAD_SIGNATURE_KEYS | _PQ_SIGNATURE_KEYS
_SIGNATURE_KEYS = _SINGLE_SIGNATURE_KEYS | {"composite-sig"}


class _PrivateKeyLookalike:
    def __repr__(self):
        raise AssertionError("key classification must not format the object")

    def public_key(self):
        raise AssertionError("key classification must not call public_key")

    def _export_private_key(self):
        raise AssertionError("key classification must not export private material")


class KeyTypeHelpersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        traditional_dir = Path(KEYS_DIR) / "trad_keys"
        composite_sig = keys.generate_key("composite-sig-ml-dsa-44-ed25519")
        composite_kem = keys.generate_key("composite-kem-ml-kem-768-rsa2048")
        cls.private_keys = {
            "rsa": rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "ec": ec.generate_private_key(ec.SECP256R1()),
            "ed25519": composite_sig.trad_key,
            "x25519": types.X25519PrivateKey.generate(),
            "dsa": keys.load_private_key_from_file(traditional_dir / "private-key-dsa-2048.pem", password=None),
            "dh": keys.load_private_key_from_file(traditional_dir / "private-key-dh-ffdhe2048.pem", password=None),
            "ml-dsa": keys.generate_key("ml-dsa-44"),
            "hss": keys.generate_key("hss", levels=1),
            "ml-kem": keys.generate_key("ml-kem-512"),
            "composite-sig": composite_sig,
            "composite-kem": composite_kem,
            "rsa-kem": composite_kem.trad_key,
            "xwing": keys.generate_key("xwing"),
        }
        cls.public_keys = {name: key.public_key() for name, key in cls.private_keys.items()}

    def _public_helper(self, name):
        self.assertIn(name, keys.__all__)
        self.assertIn(name, types.__all__)
        helper = getattr(keys, name)
        self.assertIs(helper, getattr(types, name))
        return helper

    def _cases(self, accepted, *, public):
        for is_public, examples in ((False, self.private_keys), (True, self.public_keys)):
            for name, key in examples.items():
                matches = is_public == public and name in accepted
                yield (name, is_public), key, matches
                if matches:
                    yield (name, is_public, "mock"), Mock(spec=type(key)), False
        for non_key in (None, b"not a key", _PrivateKeyLookalike()):
            yield type(non_key).__name__, non_key, False
        referent = _PrivateKeyLookalike()
        proxy = weakref.proxy(referent)
        del referent
        yield "expired weak reference", proxy, False

    def _check_predicate(self, name, accepted, *, public):
        predicate = self._public_helper(name)
        for label, key, matches in self._cases(accepted, public=public):
            with self.subTest(key=label):
                self.assertIs(predicate(key), matches)

    def _check_guard(self, name, category, accepted, *, public):
        guard = self._public_helper(name)
        for label, key, matches in self._cases(accepted, public=public):
            with self.subTest(key=label):
                if matches:
                    self.assertIs(guard(key), key)
                else:
                    with self.assertRaises(TypeError) as caught:
                        guard(key)
                    self.assertIs(type(caught.exception), TypeError)
                    self.assertIn(category, str(caught.exception))
                    self.assertIn(type(key).__name__, str(caught.exception))

    def test_is_private_key(self):
        """GIVEN real private and public keys from each family and non-key objects.
        WHEN the public private-key predicate classifies them.
        THEN it accepts only the supported private keys, without duck typing.
        """
        self._check_predicate("is_private_key", self.private_keys, public=False)

    def test_is_kem_public_key(self):
        """GIVEN KEM, signing, raw traditional, and non-key objects.
        WHEN the public KEM predicate classifies them.
        THEN only public KEM wrappers match.
        """
        self._check_predicate("is_kem_public_key", _KEM_KEYS, public=True)

    def test_is_kem_private_key(self):
        """GIVEN KEM, signing, raw traditional, and non-key objects.
        WHEN the private KEM predicate classifies them.
        THEN only private KEM wrappers match.
        """
        self._check_predicate("is_kem_private_key", _KEM_KEYS, public=False)

    def test_ensure_is_kem_pub_key(self):
        """GIVEN public KEM wrappers and objects outside that category.
        WHEN the public KEM guard checks them.
        THEN it returns each public KEM wrapper unchanged and rejects the rest.
        """
        self._check_guard("ensure_is_kem_pub_key", "KEM public key", _KEM_KEYS, public=True)

    def test_ensure_is_kem_priv_key(self):
        """GIVEN private KEM wrappers and objects outside that category.
        WHEN the private KEM guard checks them.
        THEN it returns each private KEM wrapper unchanged and rejects the rest.
        """
        self._check_guard("ensure_is_kem_priv_key", "KEM private key", _KEM_KEYS, public=False)

    def test_ensure_is_sign_key(self):
        """GIVEN traditional, standalone PQ, and composite signing keys and other objects.
        WHEN the general signing guard checks them.
        THEN it accepts those signing keys by identity and rejects the other objects.
        """
        self._check_guard("ensure_is_sign_key", "signing key", _SIGNATURE_KEYS, public=False)

    def test_ensure_is_pq_sign_key(self):
        """GIVEN stateful and stateless PQ signing keys and other objects.
        WHEN the standalone PQ signing guard checks them.
        THEN it accepts only the standalone PQ signing keys by identity.
        """
        self._check_guard("ensure_is_pq_sign_key", "standalone PQ signing key", _PQ_SIGNATURE_KEYS, public=False)

    def test_ensure_is_single_sign_key(self):
        """GIVEN traditional and standalone PQ signing keys and other objects.
        WHEN the single signing guard checks them.
        THEN it accepts only the non-composite signing keys by identity.
        """
        self._check_guard("ensure_is_single_sign_key", "single signing key", _SINGLE_SIGNATURE_KEYS, public=False)

    def test_ensure_is_trad_sign_key(self):
        """GIVEN traditional signing keys, agreement keys, and non-traditional keys.
        WHEN the traditional signing guard checks them.
        THEN it accepts only the traditional signing keys by identity.
        """
        self._check_guard("ensure_is_trad_sign_key", "traditional signing key", _TRAD_SIGNATURE_KEYS, public=False)

    def test_ensure_is_verify_key(self):
        """GIVEN traditional, standalone PQ, and composite verification keys and other objects.
        WHEN the general verification guard checks them.
        THEN it accepts those verification keys by identity and rejects the other objects.
        """
        self._check_guard("ensure_is_verify_key", "verification key", _SIGNATURE_KEYS, public=True)

    def test_ensure_is_pq_verify_key(self):
        """GIVEN stateful and stateless PQ verification keys and other objects.
        WHEN the standalone PQ verification guard checks them.
        THEN it accepts only the standalone PQ verification keys by identity.
        """
        self._check_guard("ensure_is_pq_verify_key", "standalone PQ verification key", _PQ_SIGNATURE_KEYS, public=True)

    def test_ensure_is_single_verify_key(self):
        """GIVEN traditional and standalone PQ verification keys and other objects.
        WHEN the single verification guard checks them.
        THEN it accepts only the non-composite verification keys by identity.
        """
        self._check_guard("ensure_is_single_verify_key", "single verification key", _SINGLE_SIGNATURE_KEYS, public=True)

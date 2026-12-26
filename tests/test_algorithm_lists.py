# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``list_algorithms``, ``oids_for_names`` and ``is_public_key_oid``."""

import os
import unittest

from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc3279, rfc4055, rfc5280, rfc5480, rfc8017, rfc9481, rfc9690

from keyutils_py import (
    ML_DSA_PRE_HASH_OID_2_NAME,
    AlgInfo,
    AlgorithmUnavailableError,
    BadAlg,
    compute_hash,
    encrypt_data_with_public_key_alg_id,
    generate_key,
    is_public_key_oid,
    list_algorithms,
    load_private_key_from_file,
    load_public_key_from_spki,
    oids_for_names,
    prepare_spki,
    sha_alg_name_to_oid,
)
from keyutils_py.exceptions import BadAsn1Data
from keyutils_py.oids import (
    CHEMPAT_NAME_2_OID,
    COMPOSITE_KEM_NAME_2_OID,
    COMPOSITE_SIG_NAME_TO_OID,
    FALCON_NAME_2_OID,
    FRODOKEM_NAME_2_OID,
    MCELIECE_NAME_2_OID,
    ML_DSA_NAME_2_OID,
    ML_KEM_NAME_2_OID,
    PQ_KEM_NAME_2_OID,
    PQ_STATEFUL_HASH_SIG_NAME_2_OID,
    SLH_DSA_NAME_2_OID,
    XWING_OID_STR,
)
from tests.conftest import DATA_KEYS_DIR

_KINDS = ("sig", "kem", "public_key", "key_transport", "hash")

# The key algorithms of a SubjectPublicKeyInfo by family. The HashML-DSA identifiers are left out of "ML-DSA"
# (RFC 9881 Section 8.3), the HashSLH-DSA identifiers stay in "SLH-DSA" (RFC 9909 Section 5).
_KEY_OIDS_BY_FAMILY = {
    "rsaEncryption": [rfc9481.rsaEncryption],
    "id-RSASSA-PSS": [rfc9481.id_RSASSA_PSS],
    "RSA-KEM": [rfc9690.id_rsa_kem_spki],
    "EC": [rfc5480.id_ecPublicKey],
    "EdDSA": [rfc9481.id_Ed25519, rfc9481.id_Ed448],
    "XDH": [rfc9481.id_X25519, rfc9481.id_X448],
    "DSA": [rfc5480.id_dsa],
    "DH": [rfc3279.dhpublicnumber, univ.ObjectIdentifier("1.2.840.113549.1.3.1")],
    "ML-DSA": [oid for oid in ML_DSA_NAME_2_OID.values() if oid not in ML_DSA_PRE_HASH_OID_2_NAME],
    "ML-KEM": list(ML_KEM_NAME_2_OID.values()),
    "SLH-DSA": list(SLH_DSA_NAME_2_OID.values()),
    "Falcon": list(FALCON_NAME_2_OID.values()),
    "FrodoKEM": list(FRODOKEM_NAME_2_OID.values()),
    "McEliece": list(MCELIECE_NAME_2_OID.values()),
    "sntrup761": [PQ_KEM_NAME_2_OID["sntrup761"]],
    "stateful hash-based": list(PQ_STATEFUL_HASH_SIG_NAME_2_OID.values()),
    "composite signature": list(COMPOSITE_SIG_NAME_TO_OID.values()),
    "composite KEM": list(COMPOSITE_KEM_NAME_2_OID.values()),
    "Chempat": list(CHEMPAT_NAME_2_OID.values()),
    "X-Wing": [univ.ObjectIdentifier(XWING_OID_STR)],
}


def _key_oid(public_key, **kwargs) -> univ.ObjectIdentifier:
    """Return the algorithm OID of the ``SubjectPublicKeyInfo`` of ``public_key``."""
    return prepare_spki(public_key, **kwargs)["algorithm"]["algorithm"]


class TestListAlgorithms(unittest.TestCase):
    """``list_algorithms`` returns the algorithms of a kind, and ``oids_for_names`` their OIDs."""

    def test_rows_are_sorted_by_oid(self):
        """GIVEN each kind.
        WHEN it is listed.
        THEN a non-empty tuple of AlgInfo of that kind comes back, sorted by OID, one row per OID.
        """
        for kind in _KINDS:
            with self.subTest(kind=kind):
                rows = list_algorithms(kind)
                self.assertIsInstance(rows, tuple)
                self.assertTrue(rows)
                self.assertTrue(all(isinstance(row, AlgInfo) and row.kind == kind for row in rows))
                oids = [row.oid.asTuple() for row in rows]
                self.assertEqual(oids, sorted(set(oids)))

    def test_kem_list_has_id_kem_rsa(self):
        """GIVEN id-kem-rsa, which no key has as the OID of its SubjectPublicKeyInfo.
        WHEN the KEMs and the public key algorithms are listed.
        THEN it is a KEM named rsa-kem and no public key algorithm.
        """
        self.assertEqual(oids_for_names("kem", ["rsa-kem"]), frozenset({rfc9690.id_kem_rsa}))
        self.assertFalse(is_public_key_oid(rfc9690.id_kem_rsa))
        self.assertNotIn(rfc9690.id_kem_rsa, {row.oid for row in list_algorithms("public_key")})

    def test_hash_list_has_the_names_of_the_hash_functions(self):
        """
        GIVEN the list of the hashes,
        WHEN each name is hashed with and looked up,
        THEN both functions know it, and every hash of the registry is in the list once.
        """
        rows = list_algorithms("hash")
        for row in rows:
            with self.subTest(row.name):
                self.assertEqual(sha_alg_name_to_oid(row.name), row.oid)
                self.assertTrue(compute_hash(row.name, b""))
        sha3 = [f"sha3_{size}" for size in (224, 256, 384, 512)]
        names = ["sha1", "sha224", "sha256", "sha384", "sha512", *sha3, "shake128", "shake256"]
        self.assertCountEqual([row.name for row in rows], names)
        self.assertEqual(oids_for_names("hash", ["sha256"]), frozenset({rfc9481.id_sha256}))

    def test_oids_for_names(self):
        """GIVEN names, one of them with two OIDs, in a generator.
        WHEN their OIDs are asked for.
        THEN a frozenset with every OID of every name comes back, and an empty one for no names.
        """
        oids = oids_for_names("public_key", (name for name in ["dh", "ed25519"]))
        self.assertIsInstance(oids, frozenset)
        self.assertEqual(oids, frozenset(_KEY_OIDS_BY_FAMILY["DH"]) | {rfc9481.id_Ed25519})
        self.assertEqual(oids_for_names("sig", []), frozenset())
        self.assertEqual(oids_for_names("sig", ["rsa-sha256"]), frozenset({rfc9481.sha256WithRSAEncryption}))

    def test_unknown_names_are_listed(self):
        """GIVEN two unknown names beside a known one, and a name of another kind.
        WHEN their OIDs are asked for.
        THEN ValueError names the unknown ones and not the known one.
        """
        with self.assertRaises(ValueError) as ctx:
            oids_for_names("kem", ["xwing", "no-such-kem", "ML-KEM-512"])
        self.assertIn("'no-such-kem'", str(ctx.exception))
        self.assertIn("'ML-KEM-512'", str(ctx.exception))
        self.assertNotIn("xwing", str(ctx.exception))
        with self.assertRaisesRegex(ValueError, "'xwing'"):
            oids_for_names("sig", ["xwing"])

    def test_unknown_kind_is_refused(self):
        """GIVEN an unknown kind.
        WHEN it is listed or its names are asked for.
        THEN ValueError lists the known kinds.
        """
        for call in (lambda: list_algorithms("mac"), lambda: oids_for_names("mac", [])):
            with self.assertRaises(ValueError) as ctx:
                call()
            for kind in _KINDS:
                self.assertIn(kind, str(ctx.exception))

    def test_key_transport_oids_are_known_to_encryption(self):
        """GIVEN the key transport algorithms and an OID that is none of them, each with NULL parameters.
        WHEN their names are asked for and data is encrypted with each of them.
        THEN each name gives its own OID, only the other OID is BadAlg, RSAES-OAEP refuses the NULL and
        rsaEncryption encrypts.
        """
        public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        rows = list_algorithms("key_transport")
        self.assertEqual(
            {row.name: row.oid for row in rows},
            {"rsa-pkcs1v15": rfc8017.rsaEncryption, "rsa-oaep": rfc4055.id_RSAES_OAEP},
        )
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id["parameters"] = univ.Any(encoder.encode(univ.Null("")))
        alg_id["algorithm"] = rfc8017.rsaEncryption
        self.assertEqual(len(encrypt_data_with_public_key_alg_id(public_key, alg_id, b"k" * 16)), 256)
        for oid, error in ((rfc4055.id_RSAES_OAEP, BadAsn1Data), (rfc9481.id_RSASSA_PSS, BadAlg)):
            with self.subTest(oid=str(oid)):
                alg_id["algorithm"] = oid
                with self.assertRaises(error):
                    encrypt_data_with_public_key_alg_id(public_key, alg_id, b"k" * 16)


class TestIsPublicKeyOid(unittest.TestCase):
    """``is_public_key_oid`` tells the key algorithms of a ``SubjectPublicKeyInfo``; ``"public_key"`` lists them."""

    def test_every_key_family_is_a_public_key_oid(self):
        """GIVEN the OIDs of each key family.
        WHEN they are asked, as OID and as str.
        THEN every one is a public key OID, and the list holds no other.
        """
        for family, oids in _KEY_OIDS_BY_FAMILY.items():
            with self.subTest(family=family):
                self.assertTrue(oids)
                for oid in oids:
                    self.assertTrue(is_public_key_oid(oid), str(oid))
                    self.assertTrue(is_public_key_oid(str(oid)), str(oid))
        expected = {oid for oids in _KEY_OIDS_BY_FAMILY.values() for oid in oids}
        self.assertEqual({row.oid for row in list_algorithms("public_key")}, expected)

    def test_list_and_predicate_agree(self):
        """GIVEN every OID of every list, and OIDs that are in none.
        WHEN is_public_key_oid is asked.
        THEN it is true exactly for the OIDs of the "public_key" list.
        """
        listed = {row.oid for row in list_algorithms("public_key")}
        others = {row.oid for kind in _KINDS for row in list_algorithms(kind)}
        others |= set(ML_DSA_PRE_HASH_OID_2_NAME)
        others |= {rfc9481.id_sha256, rfc5480.id_ecDH, rfc5480.id_ecMQV, univ.ObjectIdentifier("1.2.3.4.5.99")}
        for oid in listed | others:
            with self.subTest(oid=str(oid)):
                self.assertIs(is_public_key_oid(oid), oid in listed)

    def test_oversized_oid_is_no_public_key_oid(self):
        """GIVEN an OID with an arc of 10000 digits, as a received structure can hold.
        WHEN it is asked.
        THEN False comes back and no error.
        """
        self.assertFalse(is_public_key_oid(univ.ObjectIdentifier((1, 2, 10**10000))))

    def test_oid_field_without_a_value_is_no_public_key_oid(self):
        """GIVEN the algorithm field of a SubjectPublicKeyInfo that was not set.
        WHEN it is asked.
        THEN False comes back and no error.
        """
        self.assertFalse(is_public_key_oid(rfc5280.SubjectPublicKeyInfo()["algorithm"]["algorithm"]))

    def test_malformed_string_is_refused(self):
        """GIVEN strings that are no dotted OID, one with an arc of 9000 digits.
        WHEN each is asked.
        THEN ValueError comes back, and it does not repeat the string.
        """
        for text in ("rsa", "1.-2", "1.2." + "9" * 9000):
            with self.subTest(text=text[:10]):
                with self.assertRaises(ValueError) as ctx:
                    is_public_key_oid(text)
                self.assertNotIn(text, str(ctx.exception))

    def test_hash_ml_dsa_identifiers_are_no_public_key_oids(self):
        """GIVEN an SPKI with a HashML-DSA identifier, which the loader reads as the pure key.
        WHEN its OID is asked.
        THEN it is no public key OID (RFC 9881 Section 8.3).
        """
        spki = prepare_spki(generate_key("ml-dsa-44").public_key())
        spki["algorithm"]["algorithm"] = ML_DSA_NAME_2_OID["ml-dsa-44-sha512"]
        load_public_key_from_spki(spki)
        self.assertFalse(is_public_key_oid(spki["algorithm"]["algorithm"]))

    def test_listed_oids_and_the_loader(self):
        """GIVEN an SPKI with each listed OID and an empty key.
        WHEN it is loaded.
        THEN the loader reads every one but those of the RSA, EC, EdDSA, X25519 and X448 keys. An algorithm that the
            loaded liboqs does not have is known too, the error says so.
        """
        not_loaded = oids_for_names(
            "public_key", ["rsa", "rsa-pss", "rsa-kem", "ecdsa", "ed25519", "ed448", "x25519", "x448"]
        )
        for row in list_algorithms("public_key"):
            with self.subTest(name=row.name):
                spki = rfc5280.SubjectPublicKeyInfo()
                spki["algorithm"]["algorithm"] = row.oid
                spki["subjectPublicKey"] = univ.BitString.fromOctetString(b"")
                error = None
                try:
                    load_public_key_from_spki(spki)
                except Exception as exc:  # pylint: disable=broad-exception-caught
                    error = exc  # which error a family raises for an empty key is not the subject here
                self.assertEqual(isinstance(error, NotImplementedError), row.oid in not_loaded, repr(error))
                if not isinstance(error, AlgorithmUnavailableError):
                    self.assertNotIsInstance(error, BadAlg)


class TestKeysAreListed(unittest.TestCase):
    """The OID of a key of each family is listed under the name of the key."""

    def _assert_listed(self, kind, name, oid):
        self.assertIn(oid, oids_for_names(kind, [name]))

    def test_traditional_keys(self):
        """GIVEN one key of each traditional family.
        WHEN its SPKI is prepared.
        THEN the OID is listed under the name of the family.
        """
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        keys = {
            "rsa": _key_oid(rsa_key),
            "rsa-pss": _key_oid(rsa_key, use_rsa_pss=True),
            "rsa-kem": _key_oid(rsa_key, key_name="rsa-kem"),
            "ecdsa": _key_oid(ec.generate_private_key(ec.SECP256R1()).public_key()),
            "ed25519": _key_oid(ed25519.Ed25519PrivateKey.generate().public_key()),
            "ed448": _key_oid(ed448.Ed448PrivateKey.generate().public_key()),
            "x25519": _key_oid(x25519.X25519PrivateKey.generate().public_key()),
            "x448": _key_oid(x448.X448PrivateKey.generate().public_key()),
        }
        rows = list(keys.items())
        for name, filename in (("dsa", "dsa-2048"), ("dh", "dh-ffdhe2048"), ("dh", "dhx-2048-256")):
            path = os.path.join(DATA_KEYS_DIR, "trad_keys", f"private-key-{filename}.pem")
            rows.append((name, _key_oid(load_private_key_from_file(path, password=None).public_key())))
        for name, oid in rows:
            with self.subTest(name=name, oid=str(oid)):
                self._assert_listed("public_key", name, oid)

    def test_generated_signature_keys(self):
        """GIVEN one key of each post-quantum and composite signature family, made by generate_key.
        WHEN its SPKI is prepared.
        THEN the OID is listed under the name given to generate_key.
        """
        for name in (
            "ml-dsa-44",
            "slh-dsa-sha2-128s",
            "falcon-512",
            "hss",
            "xmss",
            "xmssmt",
            "composite-sig-ml-dsa-44-ecdsa-secp256r1",
        ):
            with self.subTest(name=name):
                oid = _key_oid(generate_key(name).public_key())
                self._assert_listed("public_key", name, oid)

    def test_generated_hash_slh_dsa_key(self):
        """GIVEN a key made by generate_key under a HashSLH-DSA name.
        WHEN its SPKI is prepared with the hash of the name.
        THEN the OID is listed under that name.
        """
        name = "slh-dsa-sha2-128s-sha256"
        self._assert_listed("public_key", name, _key_oid(generate_key(name).public_key(), hash_alg="sha256"))

    def test_generated_composite_pss_key(self):
        """GIVEN a key made by generate_key under a composite signature name ending in -pss.
        WHEN its SPKI is prepared with use_rsa_pss, and without it.
        THEN only the SPKI with use_rsa_pss has the OID that is listed under that name.
        """
        name = "composite-sig-ml-dsa-44-rsa2048-pss"
        public_key = generate_key(name).public_key()
        self._assert_listed("public_key", name, _key_oid(public_key, use_rsa_pss=True))
        self.assertNotIn(_key_oid(public_key), oids_for_names("public_key", [name]))

    def test_generated_kem_keys(self):
        """GIVEN one key of each KEM family, made by generate_key.
        WHEN its SPKI is prepared.
        THEN the OID is listed under that name, as a public key algorithm and as a KEM.
        """
        for name in (
            "ml-kem-512",
            "frodokem-976-shake",
            "mceliece-348864",
            "sntrup761",
            "composite-kem-ml-kem-768-ecdh-secp256r1",
            "chempat-ml-kem-768-x25519",
            "xwing",
        ):
            with self.subTest(name=name):
                oid = _key_oid(generate_key(name).public_key())
                self._assert_listed("public_key", name, oid)
                self._assert_listed("kem", name, oid)


if __name__ == "__main__":
    unittest.main()

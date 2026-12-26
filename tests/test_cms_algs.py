# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for the digest algorithm of a CMS SignerInfo: which digests a key may name, and how they are encoded."""

import unittest
from typing import Tuple

from pyasn1.codec.der import encoder

from keyutils_py import (
    PURE_PQ_SIG_NAME_2_OID,
    cms_digest_algs,
    generate_key,
    get_key_name,
    prepare_hash_alg_id,
    prepare_rsa_pss_alg_id,
)
from keyutils_py.keyutils import prepare_mgf1_alg_id

# RFC 9882 Table 1, written out from the RFC and not derived from the code under test.
_RFC_9882_TABLE_1 = {
    "ml-dsa-44": {"sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512", "shake128", "shake256"},
    "ml-dsa-65": {"sha384", "sha512", "sha3_384", "sha3_512", "shake256"},
    "ml-dsa-87": {"sha512", "sha3_512", "shake256"},
}
# RFC 9814 Section 4: the digest listed for each parameter set, which is the hash of the SLH-DSA tree.
_RFC_9814_DIGEST = {
    "slh-dsa-sha2-128": "sha256",
    "slh-dsa-sha2-192": "sha512",
    "slh-dsa-sha2-256": "sha512",
    "slh-dsa-shake-128": "shake128",
    "slh-dsa-shake-192": "shake256",
    "slh-dsa-shake-256": "shake256",
}
_SLH_DSA_DIGEST = {f"{name}{variant}": digest for name, digest in _RFC_9814_DIGEST.items() for variant in "sf"}
# RFC 10082 Table 1, by the name of the OID in this package.
_RFC_10082_TABLE_1 = {
    "composite-sig-ml-dsa-44-rsa2048-pss": "sha256",
    "composite-sig-ml-dsa-44-rsa2048": "sha256",
    "composite-sig-ml-dsa-44-ed25519": "sha512",
    "composite-sig-ml-dsa-44-ecdsa-secp256r1": "sha256",
    "composite-sig-ml-dsa-65-rsa3072-pss": "sha512",
    "composite-sig-ml-dsa-65-rsa3072": "sha512",
    "composite-sig-ml-dsa-65-rsa4096-pss": "sha512",
    "composite-sig-ml-dsa-65-rsa4096": "sha512",
    "composite-sig-ml-dsa-65-ecdsa-secp256r1": "sha512",
    "composite-sig-ml-dsa-65-ecdsa-secp384r1": "sha512",
    "composite-sig-ml-dsa-65-ecdsa-brainpoolP256r1": "sha512",
    "composite-sig-ml-dsa-65-ed25519": "sha512",
    "composite-sig-ml-dsa-87-ecdsa-secp384r1": "sha512",
    "composite-sig-ml-dsa-87-ecdsa-brainpoolP384r1": "sha512",
    "composite-sig-ml-dsa-87-ed448": "shake256",
    "composite-sig-ml-dsa-87-rsa3072-pss": "sha512",
    "composite-sig-ml-dsa-87-rsa4096-pss": "sha512",
    "composite-sig-ml-dsa-87-ecdsa-secp521r1": "sha512",
}
# The output size in bits; in CMS SHAKE128 gives 256 and SHAKE256 gives 512 bits (RFC 8702).
_OUTPUT_BITS = {
    "sha1": 160,
    "sha224": 224,
    "sha256": 256,
    "sha384": 384,
    "sha512": 512,
    "sha3_224": 224,
    "sha3_256": 256,
    "sha3_384": 384,
    "sha3_512": 512,
    "shake128": 256,
    "shake256": 512,
}


def _digests(key_name: str, signed_attrs: bool = True) -> Tuple[str, ...]:
    """Return the digests of a key, failing the test if the key has no rule."""
    result = cms_digest_algs(key_name, signed_attrs)
    assert result is not None, key_name
    return result


class TestPureIdentifiers(unittest.TestCase):
    """The identifiers of the pure modes by key name."""

    def test_names_and_arcs_are_those_of_the_rfcs(self):
        """
        GIVEN the arcs 17 to 31 of RFC 9882 Section 2 and RFC 9814 Section 3
        WHEN the table of the pure modes is read
        THEN it has exactly these names with these arcs, and no pre-hash name
        """
        names = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]
        names += [
            f"slh-dsa-{family}-{level}{variant}"
            for family in ("sha2", "shake")
            for level in (128, 192, 256)
            for variant in "sf"
        ]
        expected = {name: (2, 16, 840, 1, 101, 3, 4, 3, 17 + i) for i, name in enumerate(names)}
        self.assertEqual(expected, {name: oid.asTuple() for name, oid in PURE_PQ_SIG_NAME_2_OID.items()})


class TestCmsDigestAlgs(unittest.TestCase):
    """The digests that a SignerInfo of a key may name."""

    def test_ml_dsa_with_signed_attrs_is_table_1_of_rfc_9882(self):
        """
        GIVEN each ML-DSA key
        WHEN signed attributes are present
        THEN the digests are those of RFC 9882 Table 1, each once, and SHA-512 is the default
        """
        for name, expected in _RFC_9882_TABLE_1.items():
            with self.subTest(name):
                digests = _digests(name)
                self.assertEqual(sorted(expected), sorted(digests))
                self.assertEqual("sha512", digests[0])
                self.assertEqual(digests, cms_digest_algs(name))  # signed attributes are the default

    def test_slh_dsa_with_signed_attrs_has_twice_the_bits_of_the_level(self):
        """
        GIVEN each SLH-DSA key
        WHEN signed attributes are present
        THEN the digests are those with at least twice as many output bits as the security level, the tree hash first
        """
        for name, tree_hash in _SLH_DSA_DIGEST.items():
            with self.subTest(name):
                level = int(name.split("-")[-1][:-1])
                digests = _digests(name)
                self.assertEqual(sorted(h for h, bits in _OUTPUT_BITS.items() if bits >= 2 * level), sorted(digests))
                self.assertEqual(tree_hash, digests[0])

    def test_the_order_of_the_digests(self):
        """
        GIVEN ML-DSA and SLH-DSA keys
        WHEN the digests that a SignerInfo may name are read
        THEN the default is first, then SHA-2, SHA-3 and SHAKE by size
        """
        expected = {
            "ml-dsa-44": "sha512 sha256 sha384 sha3_256 sha3_384 sha3_512 shake128 shake256",
            "ml-dsa-87": "sha512 sha3_512 shake256",
            "slh-dsa-shake-128s": "shake128 sha256 sha384 sha512 sha3_256 sha3_384 sha3_512 shake256",
        }
        for name, digests in expected.items():
            with self.subTest(name=name):
                self.assertEqual(tuple(digests.split()), _digests(name))

    def test_ml_dsa_without_signed_attrs_is_sha_512(self):
        """
        GIVEN each ML-DSA key
        WHEN signed attributes are absent
        THEN SHA-512 is the only digest (RFC 9882 Section 3.3)
        """
        for name in _RFC_9882_TABLE_1:
            with self.subTest(name):
                self.assertEqual(("sha512",), cms_digest_algs(name, signed_attrs=False))

    def test_slh_dsa_without_signed_attrs_is_the_tree_hash_or_sha_256(self):
        """
        GIVEN each SLH-DSA key
        WHEN signed attributes are absent
        THEN the hash of the tree is the default and SHA-256 the only other digest (RFC 9814 Section 4)
        """
        for name, tree_hash in _SLH_DSA_DIGEST.items():
            with self.subTest(name):
                expected = (tree_hash,) if tree_hash == "sha256" else (tree_hash, "sha256")
                self.assertEqual(expected, cms_digest_algs(name, signed_attrs=False))

    def test_eddsa_has_the_one_digest_of_rfc_8419(self):
        """
        GIVEN an EdDSA key
        WHEN signed attributes are present or absent
        THEN the only digest is SHA-512 for Ed25519 and SHAKE256 for Ed448 (RFC 8419 Sections 3.1 and 3.2)
        """
        for name, digest in (("ed25519", "sha512"), ("ed448", "shake256")):
            for signed_attrs in (True, False):
                with self.subTest(name, signed_attrs=signed_attrs):
                    self.assertEqual((digest,), cms_digest_algs(name, signed_attrs))

    def test_composite_ml_dsa_has_the_one_digest_of_rfc_10082(self):
        """
        GIVEN each composite ML-DSA algorithm of RFC 10082 Table 1
        WHEN signed attributes are present or absent
        THEN the only digest is the one of the table, which is the pre-hash of the algorithm (Sections 3.1 and 3.4)
        """
        for name, digest in _RFC_10082_TABLE_1.items():
            for signed_attrs in (True, False):
                with self.subTest(name, signed_attrs=signed_attrs):
                    self.assertEqual((digest,), cms_digest_algs(name, signed_attrs))

    def test_the_name_of_a_composite_key_gives_its_digest(self):
        """
        GIVEN composite keys, whose name never ends in -pss, also if only the algorithm with RSASSA-PSS has an OID
        WHEN the digests of their key names are listed
        THEN each has the digest of its algorithm
        """
        for alg in ("composite-sig-ml-dsa-44-rsa2048-pss", "composite-sig-ml-dsa-87-rsa3072-pss"):
            with self.subTest(alg):
                key = generate_key(alg)
                for name in (get_key_name(key), get_key_name(key.public_key())):
                    self.assertEqual((_RFC_10082_TABLE_1[alg],), cms_digest_algs(name))

    def test_other_keys_have_no_rule(self):
        """
        GIVEN names that are not those of an EdDSA, ML-DSA, SLH-DSA or composite ML-DSA key, pre-hash names among them
        WHEN the digests are listed
        THEN the result is None
        """
        names = ("rsa", "ecdsa", "dsa", "falcon-512", "hss", "ml-kem-512", "composite-kem-ml-kem-768-x25519")
        names += ("composite-sig-ml-dsa-44-rsa1024", "composite-sig-ml-dsa-87-ed448-pss")  # no OID
        names += ("ml-dsa-65-sha512", "slh-dsa-sha2-128s-sha256", "ML-DSA-65", "unknown", "")
        for name in names:
            with self.subTest(name):
                self.assertIsNone(cms_digest_algs(name))
                self.assertIsNone(cms_digest_algs(name, signed_attrs=False))

    def test_the_name_of_a_key_gives_its_digests(self):
        """
        GIVEN an ML-DSA key generated under a HashML-DSA name
        WHEN the digests of its key name are listed
        THEN they are those of its parameter set
        """
        name = get_key_name(generate_key("ml-dsa-65-sha512"))
        self.assertEqual(_RFC_9882_TABLE_1["ml-dsa-65"], set(_digests(name)))
        self.assertIn(name, PURE_PQ_SIG_NAME_2_OID)


class TestDigestAlgId(unittest.TestCase):
    """``with_null`` of ``prepare_hash_alg_id``: the absent parameters that CMS needs."""

    # From the RFCs: RFC 5754 Section 2 (the SHA-2 bytes are printed there) and RFC 3370 Section 2.1 (SHA-1).
    ABSENT = {
        "sha1": "300706052b0e03021a",
        "sha224": "300b0609608648016503040204",
        "sha256": "300b0609608648016503040201",
        "sha384": "300b0609608648016503040202",
        "sha512": "300b0609608648016503040203",
    }
    WITH_NULL = {
        "sha1": "300906052b0e03021a0500",
        "sha224": "300d06096086480165030402040500",
        "sha256": "300d06096086480165030402010500",
        "sha384": "300d06096086480165030402020500",
        "sha512": "300d06096086480165030402030500",
    }
    # Never NULL: RFC 8702 Section 3.1 (SHAKE) and RFC 9688 Section 2 (SHA-3).
    NEVER_NULL = {
        "sha3_224": "300b0609608648016503040207",
        "sha3_256": "300b0609608648016503040208",
        "sha3_384": "300b0609608648016503040209",
        "sha3_512": "300b060960864801650304020a",
        "shake128": "300b060960864801650304020b",
        "shake256": "300b060960864801650304020c",
    }

    def test_with_null_false_leaves_the_parameters_out(self):
        """
        GIVEN every hash
        WHEN the identifier is built with with_null=False
        THEN the parameters are absent
        """
        for name, expected in {**self.ABSENT, **self.NEVER_NULL}.items():
            with self.subTest(name):
                self.assertEqual(expected, encoder.encode(prepare_hash_alg_id(name, with_null=False)).hex())

    def test_the_default_bytes_are_unchanged(self):
        """
        GIVEN every hash
        WHEN the identifier is built without with_null
        THEN SHA-1 and SHA-2 have NULL parameters, SHA-3 and SHAKE have none
        """
        for name, expected in {**self.WITH_NULL, **self.NEVER_NULL}.items():
            with self.subTest(name):
                self.assertEqual(expected, encoder.encode(prepare_hash_alg_id(name)).hex())

    def test_with_null_true_is_for_sha1_and_sha2_only(self):
        """
        GIVEN every hash
        WHEN the identifier is built with with_null=True
        THEN SHA-1 and SHA-2 have NULL parameters, SHA-3 and SHAKE raise ValueError
        """
        for name, expected in self.WITH_NULL.items():
            with self.subTest(name):
                self.assertEqual(expected, encoder.encode(prepare_hash_alg_id(name, with_null=True)).hex())
        for name in self.NEVER_NULL:
            with self.subTest(name), self.assertRaises(ValueError):
                prepare_hash_alg_id(name, with_null=True)

    def test_with_null_excludes_random_parameters(self):
        """
        GIVEN fill_random_params=True
        WHEN with_null is given too
        THEN ValueError is raised, whichever value it has
        """
        for with_null in (True, False):
            with self.subTest(with_null=with_null), self.assertRaises(ValueError):
                prepare_hash_alg_id("sha256", fill_random_params=True, with_null=with_null)

    def test_null_stays_inside_rsassa_pss_and_mgf1(self):
        """
        GIVEN the RSASSA-PSS and MGF1 builders, which use the same function
        WHEN their identifiers are built
        THEN the hash identifiers inside still have NULL parameters (RFC 4055 Section 2.1)
        """
        self.assertIn(self.WITH_NULL["sha256"], encoder.encode(prepare_mgf1_alg_id("sha256")).hex())
        self.assertEqual(2, encoder.encode(prepare_rsa_pss_alg_id("sha256")).hex().count(self.WITH_NULL["sha256"]))


if __name__ == "__main__":
    unittest.main()

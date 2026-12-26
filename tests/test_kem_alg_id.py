# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""KEM encapsulation and decapsulation selected by an ``AlgorithmIdentifier``.

The external witness is RFC 9690 Appendix D: the private key of D.3 (``tests/vectors``), and the integer ``z``, the
ciphertext and the shared secret of D.1.
"""

import hashlib
import unittest
from pathlib import Path
from unittest import mock

from Crypto.Util.number import getPrime
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from keyutils_py import (
    compute_decaps,
    compute_encaps,
    decaps_with_alg_id,
    encaps_with_alg_id,
    generate_different_public_key,
    generate_key,
    get_supported_pq_algorithms,
    kem_alg_id,
    load_public_key_from_spki,
    prepare_spki,
)
from keyutils_py.exceptions import BadAlg, BadAsn1Data, InvalidKeyCombination, InvalidKeyData
from keyutils_py.keys.composite_kem import CompositeKEMPrivateKey, CompositeKEMPublicKey
from keyutils_py.types import RSAPrivateKey
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5280, rfc5990, rfc9480, rfc9481

from tests.test_helpers import generate_key_or_skip

VECTOR_KEY = Path(__file__).parent / "vectors" / "rfc9690_rsa_kem_private_key.pem"
FAILED = "KEM decapsulation failed."

# RFC 9690 Appendix D.1.
Z = bytes.fromhex(
    "9c126102a5c1c0354672a3c2f19fc9ddea988f815e1da812c7bd4f8eb082bdd1"
    "4f85a7f7c2f1af11d5333e0d6bcb375bf855f208da72ba27e6fb0655f2825aa6"
    "2b93b1f9bbd3491fed58f0380fa0de36430e3a144d569600bd362609be5b9481"
    "0875990b614e406fa6dff500043cbca95968faba61f795096a7fb3687a51078c"
    "4ca2cb663366b0bea0cd9cccac72a25f3f4ed03deb68b4453bba44b943f4367b"
    "67d6cd10c8ace53f545aac50968fc3c6ecc80f3224b64e37038504e2d2c0e2b2"
    "9d45e46c62826d96331360e4c17ea3ef89a9efc5fac99eda830e81450b6534dc"
    "0bdf042b8f3b706649c631fe51fc2445cc8d447203ec2f41f79cdfea16de1ce6"
    "abdfdc1e2ef2e5d5d8a65e645f397240ef5a26f5e4ff715de782e30ecf477293"
    "e89e13171405909a8e04dd31d21d0c57935fc1ceea8e1033e31e1bc8c56da0f3"
    "d79510f3f380ff58e5a61d361f2f18e99fbae5663172e8cd1f21deaddc5bbbea"
    "060d55f1842b93d1a9c888d0bf85d0af9947fe51acf940c7e7577eb79cabecb3"
)
CT = bytes.fromhex(
    "c071fc273af8e7bdb152e06bf73310361074154a43abcf3c93c13499d2065344"
    "3eed9ef5d3c0685e4aa76a6854815bb97691ff9f8dac15eea7d74f452bf350a6"
    "46163d68288e978cbf7a73089ee52712f9a4f49e06ace7bbc85ab14d4e336c97"
    "c5728a2654138c7b26e8835c6b0a9fbed26495c4eadf745a2933be283f6a88b1"
    "6695fc06666873cfb6d36718ef3376cefc100c3941f3c494944078325807a559"
    "186b95ccabf3714cfaf79f83bd30537fdd9aed5a4cdcbd8bd0486faed73e9d48"
    "6b3087d6c806546b6e2671575c98461e441f65542bd95de26d0f53a64e7848d7"
    "31d9608d053e8d345546602d86236ffe3704c98ad59144f3089e5e6d527b5497"
    "ba103c79d62e80d0235410b06f71a7d9bd1c38000f910d6312ea2f20a3557535"
    "ad01b3093fb5f7ee507080d0f77d48c9c3b3796f6b7dd3786085fb895123f04c"
    "a1f1c1be22c747a8dface32370fb0d570783e27dbb7e74fca94ee39676fde3d8"
    "a9553d878224736e37e191dab953c7e228c07ad5ca3122421c14debd072a9ab6"
)
SS = bytes.fromhex("3cf82ec41b54ed4d37402bbd8f805a52")

KEM_NAMES = (
    "ml-kem-768",
    "sntrup761",
    "frodokem-976-aes",
    "mceliece-348864",
    "xwing",
    "chempat-ml-kem-768-x25519",
    "composite-kem-ml-kem-768-x25519",
    "composite-kem-ml-kem-768-rsa2048",
    "composite-kem-ml-kem-768-ecdh-secp256r1",
)


def _built_alg_id(oid, parameters=None) -> rfc9480.AlgorithmIdentifier:
    """Return the identifier with ``parameters`` as they are, which may be no single DER value."""
    alg_id = rfc9480.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    if parameters is not None:
        alg_id["parameters"] = univ.Any(parameters)
    return alg_id


def _alg_id(oid, parameters=None) -> rfc9480.AlgorithmIdentifier:
    """Return the identifier as it is received: encoded and decoded again."""
    alg_id = _built_alg_id(oid, parameters)
    return decoder.decode(encoder.encode(alg_id), asn1Spec=rfc9480.AlgorithmIdentifier())[0]


def _rsa_kem(hash_oid=rfc4055.id_sha256, key_length=16, *, kdf_oid=rfc5990.id_kdf_kdf3, hash_params=None):
    """Return ``id-kem-rsa`` with ``RsaKemParameters``; ``hash_oid=None`` leaves out the KDF parameters."""
    params = rfc5990.RsaKemParameters()
    params["keyDerivationFunction"]["algorithm"] = kdf_oid
    if hash_oid is not None:
        params["keyDerivationFunction"]["parameters"] = univ.Any(encoder.encode(_alg_id(hash_oid, hash_params)))
    params["keyLength"] = key_length
    return _alg_id(rfc5990.id_kem_rsa, encoder.encode(params))


def _short_rsa_key(bits: int) -> RSAPrivateKey:
    """Return an RSA key of fewer bits than ``rsa.generate_private_key`` makes."""
    e, n, p, q = 65537, 0, 0, 0
    while n.bit_length() != bits or (p - 1) * (q - 1) % e == 0:
        p, q = getPrime(bits // 2), getPrime(bits // 2)
        n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    public = rsa.RSAPublicNumbers(e, n)
    crt = (rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q))
    return rsa.RSAPrivateNumbers(p, q, d, *crt, public).private_key()


class TestRfc9690RsaKem(unittest.TestCase):
    """RSA-KEM with the values of RFC 9690 Appendix D and the ``RsaKemParameters`` of Section 2.3."""

    @classmethod
    def setUpClass(cls):
        """Load Bob's private key."""
        # the appendix labels a PKCS #1 RSAPrivateKey as "PRIVATE KEY"
        pem = VECTOR_KEY.read_bytes().replace(b"PRIVATE KEY", b"RSA PRIVATE KEY")
        cls.key = load_pem_private_key(pem, password=None)

    def test_decapsulation_gives_the_shared_secret_of_the_rfc(self):
        """
        GIVEN the private key and the ciphertext of RFC 9690 Appendix D,
        WHEN they are decapsulated with id-kem-rsa and a length of 16,
        THEN the shared secret of the RFC comes out, also without an identifier.
        """
        alg_id = kem_alg_id(self.key)
        self.assertEqual(encoder.encode(alg_id).hex(), "3009060728818c71020204")
        self.assertEqual(decaps_with_alg_id(self.key, alg_id, CT, key_length=16), SS)
        self.assertEqual(compute_decaps(self.key, CT, key_length=16), SS)

    def test_encapsulation_with_the_integer_of_the_rfc(self):
        """
        GIVEN the integer z of RFC 9690 Appendix D from the CSPRNG,
        WHEN it is encapsulated with and without RsaKemParameters,
        THEN the ciphertext of the RFC and KDF3 over the named hash come out.
        """
        for alg_id, secret in (
            (kem_alg_id(self.key), SS),
            (_rsa_kem(), SS),
            (_rsa_kem(rfc4055.id_sha384), hashlib.sha384(b"\x00\x00\x00\x01" + Z).digest()[:16]),
        ):
            with mock.patch("secrets.randbelow", return_value=int.from_bytes(Z, "big")):
                result = encaps_with_alg_id(self.key.public_key(), alg_id, key_length=16)
            self.assertEqual(result, (secret, CT))

    def test_the_kdf3_hash_of_the_parameters_is_used(self):
        """
        GIVEN RsaKemParameters with KDF3 over SHA-224, SHA-256, SHA-384 or SHA-512, hash parameters absent or NULL,
        WHEN the ciphertext of the RFC is decapsulated,
        THEN the shared secret is KDF3 of z over that hash.
        """
        for hash_oid, name in (
            (rfc4055.id_sha224, "sha224"),
            (rfc4055.id_sha256, "sha256"),
            (rfc4055.id_sha384, "sha384"),
            (rfc4055.id_sha512, "sha512"),
        ):
            for hash_params in (None, b"\x05\x00"):
                with self.subTest(hash=name, parameters=hash_params):
                    alg_id = _rsa_kem(hash_oid, hash_params=hash_params)
                    expected = hashlib.new(name, b"\x00\x00\x00\x01" + Z).digest()[:16]
                    self.assertEqual(decaps_with_alg_id(self.key, alg_id, CT, key_length=16), expected)

    def test_parameters_given_as_a_structure(self):
        """
        GIVEN identifiers whose RsaKemParameters or KDF3 hash are typed objects, decoded with open types or built,
        WHEN the ciphertext of the RFC is encapsulated and decapsulated with them,
        THEN the shared secret is KDF3 over the named hash.
        """
        secret = hashlib.sha384(b"\x00\x00\x00\x01" + Z).digest()[:16]
        der = encoder.encode(_rsa_kem(rfc4055.id_sha384, hash_params=b"\x05\x00"))
        params = decoder.decode(_rsa_kem()["parameters"].asOctets(), asn1Spec=rfc5990.RsaKemParameters())[0]
        built = _built_alg_id(rfc5990.id_kem_rsa)
        built["parameters"] = params
        typed_hash = _built_alg_id(rfc5990.id_kem_rsa)
        typed_hash["parameters"] = rfc5990.RsaKemParameters()
        typed_hash["parameters"]["keyDerivationFunction"]["algorithm"] = rfc5990.id_kdf_kdf3
        typed_hash["parameters"]["keyDerivationFunction"]["parameters"] = _alg_id(rfc4055.id_sha384)
        typed_hash["parameters"]["keyLength"] = 16
        for name, alg_id, expected in (
            ("rfc9480 open types", decoder.decode(der, rfc9480.AlgorithmIdentifier(), decodeOpenTypes=True)[0], secret),
            ("rfc5280 open types", decoder.decode(der, rfc5280.AlgorithmIdentifier(), decodeOpenTypes=True)[0], secret),
            ("built parameters", built, SS),
            ("built hash", typed_hash, secret),
        ):
            with self.subTest(name):
                self.assertEqual(decaps_with_alg_id(self.key, alg_id, CT, key_length=16), expected)
                result, ct = encaps_with_alg_id(self.key.public_key(), alg_id, key_length=16)
                self.assertEqual(decaps_with_alg_id(self.key, alg_id, ct, key_length=16), result)

    def test_parameters_that_are_no_complete_structure_are_not_absent(self):
        """
        GIVEN an RsaKemParameters object that is empty or lacks keyLength, or a value of another type,
        WHEN either operation is asked,
        THEN BadAsn1Data is raised instead of the default hash being used.
        """
        no_key_length = rfc5990.RsaKemParameters()
        no_key_length["keyDerivationFunction"]["algorithm"] = rfc5990.id_kdf_kdf3
        no_key_length["keyDerivationFunction"]["parameters"] = univ.Any(encoder.encode(_alg_id(rfc4055.id_sha384)))
        only_huge_key_length = rfc5990.RsaKemParameters()
        only_huge_key_length["keyLength"] = 10**5000
        for name, params in (
            ("empty", rfc5990.RsaKemParameters()),
            ("no keyLength", no_key_length),
            ("only a huge keyLength", only_huge_key_length),
            ("integer", univ.Integer(16)),
        ):
            with self.subTest(name):
                alg_id = _built_alg_id(rfc5990.id_kem_rsa)
                alg_id["parameters"] = params
                with self.assertRaises(BadAsn1Data):
                    decaps_with_alg_id(self.key, alg_id, CT, key_length=16)
                with self.assertRaises(BadAsn1Data):
                    encaps_with_alg_id(self.key.public_key(), alg_id, key_length=16)

    def test_sha1_needs_allow_sha1_on_decapsulation(self):
        """
        GIVEN RsaKemParameters with KDF3 over SHA-1,
        WHEN they are used to encapsulate and to decapsulate,
        THEN only decapsulation without allow_sha1 is BadAlg, and it is raised before the ciphertext is read.
        """
        alg_id = _rsa_kem(rfc4055.id_sha1)
        secret, ct = encaps_with_alg_id(self.key.public_key(), alg_id, key_length=16)
        with self.assertRaises(BadAlg):
            decaps_with_alg_id(self.key, alg_id, b"", key_length=16)
        self.assertEqual(decaps_with_alg_id(self.key, alg_id, ct, key_length=16, allow_sha1=True), secret)

    def test_refused_parameters(self):
        """
        GIVEN RsaKemParameters with another KDF, hash or keyLength, or data that does not decode,
        WHEN they are used for either operation,
        THEN BadAlg or BadAsn1Data is raised.
        """
        kdf2 = rfc5990.x9_44_components + (1,)
        good = _rsa_kem()["parameters"].asOctets()
        hash_trailing = rfc5990.RsaKemParameters()
        hash_trailing["keyDerivationFunction"]["algorithm"] = rfc5990.id_kdf_kdf3
        hash_trailing["keyDerivationFunction"]["parameters"] = univ.Any(
            encoder.encode(_alg_id(rfc4055.id_sha256)) + b"\x00"
        )
        hash_trailing["keyLength"] = 16
        cases = {
            "kdf2": (_rsa_kem(kdf_oid=kdf2), BadAlg),
            "unknown kdf": (_rsa_kem(kdf_oid=univ.ObjectIdentifier("1.2.3")), BadAlg),
            "no hash": (_rsa_kem(None), BadAlg),
            "unknown hash": (_rsa_kem(univ.ObjectIdentifier("1.2.3")), BadAlg),
            "shake": (_rsa_kem(rfc9481.id_shake256), BadAlg),
            "hash parameters": (_rsa_kem(hash_params=b"\x02\x01\x01"), BadAlg),
            "keyLength 32": (_rsa_kem(key_length=32), BadAlg),
            "keyLength huge": (_rsa_kem(key_length=10**5000), BadAlg),
            "not a sequence": (_alg_id(rfc5990.id_kem_rsa, b"\x04\x01\x00"), BadAsn1Data),
            "null": (_alg_id(rfc5990.id_kem_rsa, b"\x05\x00"), BadAsn1Data),
            "trailing data": (_built_alg_id(rfc5990.id_kem_rsa, good + b"\x00"), BadAsn1Data),
        }
        # keyLength is INTEGER (1..MAX): a negative value cannot be built, so it is patched into the DER
        negative = bytearray(_rsa_kem(key_length=16)["parameters"].asOctets())
        self.assertEqual(negative[-3:], b"\x02\x01\x10")
        negative[-1] = 0xF0
        cases["trailing data of the hash"] = (
            _built_alg_id(rfc5990.id_kem_rsa, encoder.encode(hash_trailing)),
            BadAsn1Data,
        )
        cases["keyLength negative"] = (_alg_id(rfc5990.id_kem_rsa, bytes(negative)), BadAsn1Data)
        for name, (alg_id, error) in cases.items():
            with self.subTest(name):
                with self.assertRaises(error) as context:
                    decaps_with_alg_id(self.key, alg_id, CT, key_length=16)
                # no traceback of pyasn1, whose text can print a received INTEGER
                self.assertTrue(context.exception.__suppress_context__ or context.exception.__context__ is None)
                with self.assertRaises(error):
                    encaps_with_alg_id(self.key.public_key(), alg_id, key_length=16)

    def test_a_key_length_outside_the_range_is_value_error(self):
        """
        GIVEN a key_length of 0, -1, 65536 or a huge number,
        WHEN either operation is asked for it,
        THEN ValueError is raised that does not hold the number.
        """
        alg_id = kem_alg_id(self.key)
        for key_length in (0, -1, 65536, 10**5000):
            with self.assertRaisesRegex(ValueError, "^key_length must be 1 to 65535.$"):
                decaps_with_alg_id(self.key, alg_id, CT, key_length=key_length)
            with self.assertRaisesRegex(ValueError, "^key_length must be 1 to 65535.$"):
                encaps_with_alg_id(self.key.public_key(), alg_id, key_length=key_length)
        secret, ct = encaps_with_alg_id(self.key.public_key(), alg_id, key_length=65535)
        self.assertEqual((len(secret), decaps_with_alg_id(self.key, alg_id, ct, key_length=65535)), (65535, secret))

    def test_a_ciphertext_out_of_range_fails_like_one_of_the_wrong_length(self):
        """
        GIVEN a ciphertext above the modulus or of the wrong length,
        WHEN it is decapsulated,
        THEN the one ValueError without a cause is raised.
        """
        for ct in (b"\xff" * len(CT), CT[:-1], CT + b"\x00", b""):
            with self.assertRaises(ValueError) as context:
                decaps_with_alg_id(self.key, kem_alg_id(self.key), ct, key_length=16)
            self.assertEqual((str(context.exception), context.exception.__cause__), (FAILED, None))

    def test_a_modulus_too_short_for_oaep(self):
        """
        GIVEN an RSA key of 512 bits, which RSA-OAEP with SHA-256 cannot use,
        WHEN a secret is encapsulated and decapsulated with id-kem-rsa,
        THEN both sides hold it, and a short ciphertext is the one ValueError.
        """
        key = _short_rsa_key(512)
        alg_id = kem_alg_id(key)
        secret, ct = encaps_with_alg_id(key.public_key(), alg_id)
        self.assertEqual(decaps_with_alg_id(key, alg_id, ct), secret)
        with self.assertRaisesRegex(ValueError, f"^{FAILED}$"):
            decaps_with_alg_id(key, alg_id, ct[:-1])


class TestEveryKemFamily(unittest.TestCase):
    """One key of every KEM family, without McEliece if the loaded liboqs was built without it."""

    @classmethod
    def setUpClass(cls):
        """Generate the keys."""
        missing = set() if get_supported_pq_algorithms("mceliece") else {"mceliece-348864"}
        cls.keys = {name: generate_key(name) for name in KEM_NAMES if name not in missing}
        cls.keys["rsa"] = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_round_trip(self):
        """
        GIVEN a key of every KEM family,
        WHEN a secret is encapsulated and decapsulated with its identifier,
        THEN both sides hold it, and the identifier names the OID of the key without parameters.
        """
        for name, key in self.keys.items():
            with self.subTest(name):
                public_key = key.public_key()
                alg_id = kem_alg_id(public_key)
                self.assertEqual(alg_id["algorithm"], rfc5990.id_kem_rsa if name == "rsa" else key.get_oid())
                self.assertFalse(alg_id["parameters"].isValue)
                self.assertEqual(encoder.encode(kem_alg_id(key)), encoder.encode(alg_id))
                secret, ct = encaps_with_alg_id(public_key, alg_id)
                self.assertEqual(decaps_with_alg_id(key, alg_id, ct), secret)
                self.assertEqual(compute_decaps(key, ct), secret)

    def test_composite_decapsulation_does_not_encapsulate(self):
        """
        GIVEN composite keys with an RSA, an X25519 and a P-256 half, and a ciphertext for each,
        WHEN the ciphertext and an empty one are decapsulated while encapsulation is not possible,
        THEN the secret is returned and the empty one is refused: the length check does not encapsulate.
        """
        composite = {name: key for name, key in self.keys.items() if name.startswith("composite")}
        self.assertTrue(composite)
        for name, key in composite.items():
            alg_id = kem_alg_id(key)
            secret, ct = encaps_with_alg_id(key.public_key(), alg_id)
            with self.subTest(name), mock.patch.object(CompositeKEMPublicKey, "encaps", side_effect=AssertionError):
                self.assertEqual(key.public_key().ct_length, len(ct))
                self.assertEqual(decaps_with_alg_id(key, alg_id, ct), secret)
                with self.assertRaisesRegex(ValueError, FAILED):
                    decaps_with_alg_id(key, alg_id, b"")

    def test_every_failed_decapsulation_is_one_value_error(self):
        """
        GIVEN a short, a long and an empty ciphertext for every KEM family,
        WHEN it is decapsulated,
        THEN the one ValueError without a cause is raised.
        """
        for name, key in self.keys.items():
            public_key = key.public_key()
            alg_id = kem_alg_id(public_key)
            _, ct = encaps_with_alg_id(public_key, alg_id)
            for bad in (ct[:-1], ct + b"\x00", b""):
                with self.subTest(name, length=len(bad)):
                    with self.assertRaises(ValueError) as context:
                        decaps_with_alg_id(key, alg_id, bad)
                    self.assertEqual((str(context.exception), context.exception.__cause__), (FAILED, None))

    def test_a_ciphertext_that_the_library_refuses(self):
        """
        GIVEN a ciphertext of the right length with an invalid curve point, or one that McEliece 6960119 refuses,
        WHEN it is decapsulated,
        THEN the one ValueError without a cause is raised.
        """
        for name, algorithm in (
            ("chempat", "chempat-ml-kem-768-ecdh-secp256r1"),
            ("composite", "composite-kem-ml-kem-768-ecdh-secp256r1"),
            ("x25519", "composite-kem-ml-kem-768-x25519"),
            ("mceliece", "mceliece-6960119"),
        ):
            with self.subTest(name):
                key = generate_key_or_skip(self, algorithm)
                alg_id = kem_alg_id(key)
                _, ct = encaps_with_alg_id(key.public_key(), alg_id)
                bad = b"\xff" * len(ct) if name == "mceliece" else bytes(len(ct))
                if name == "composite":
                    bad = ct[:-65] + bytes(65)  # the ML-KEM part stays, the point is zero
                if name == "x25519":
                    bad = ct[:-32] + bytes(32)  # an all-zero X25519 value
                with self.assertRaises(ValueError) as context:
                    decaps_with_alg_id(key, alg_id, bad)
                self.assertEqual((str(context.exception), context.exception.__cause__), (FAILED, None))

    def test_other_key_is_the_ephemeral_key_of_a_hybrid_kem(self):
        """
        GIVEN an ephemeral ECDH key,
        WHEN it is passed for hybrid KEMs of its curve, ML-KEM and RSA-KEM,
        THEN the hybrid KEMs send its public key, and the other two are InvalidKeyCombination.
        """
        other = x25519.X25519PrivateKey.generate()
        sent = other.public_key().public_bytes_raw()
        for name in ("chempat-ml-kem-768-x25519", "xwing", "composite-kem-ml-kem-768-x25519"):
            public_key = self.keys[name].public_key()
            _, ct = encaps_with_alg_id(public_key, kem_alg_id(public_key), other_key=other)
            self.assertIn(sent, (ct[:32], ct[-32:]))
        public_key = self.keys["composite-kem-ml-kem-768-ecdh-secp256r1"].public_key()
        ephemeral = ec.generate_private_key(ec.SECP256R1())
        _, ct = encaps_with_alg_id(public_key, kem_alg_id(public_key), other_key=ephemeral)
        self.assertEqual(ct[-64:-32], ephemeral.public_key().public_numbers().x.to_bytes(32, "big"))
        for name in ("ml-kem-768", "rsa"):
            public_key = self.keys[name].public_key()
            with self.assertRaises(InvalidKeyCombination):
                encaps_with_alg_id(public_key, kem_alg_id(public_key), other_key=other)


class TestHostileKeys(unittest.TestCase):
    """Keys whose values or sizes a peer, or a negative test, chooses."""

    def test_an_rsa_public_key_beyond_the_limits_of_openssl(self):
        """
        GIVEN an RSA modulus over 16384 bits, or one over 3072 bits with an exponent over 64 bits,
        WHEN RSA-KEM encapsulates to it,
        THEN InvalidKeyData is raised, and compute_encaps raises ValueError.
        """
        for bits, e in ((16385, 65537), (3073, 2**64 + 1), (16384, 2**64 + 1)):
            with self.subTest(bits=bits, exponent_bits=e.bit_length()):
                key = rsa.RSAPublicNumbers(e, (1 << bits - 1) | 1).public_key()
                with self.assertRaisesRegex(InvalidKeyData, "^KEM encapsulation failed.$"):
                    encaps_with_alg_id(key, kem_alg_id(key))
                with self.assertRaisesRegex(ValueError, "too large"):
                    compute_encaps(key)

    def test_an_rsa_public_key_at_the_limits_of_openssl(self):
        """
        GIVEN 16384 bits with a 64-bit exponent, and 3072 bits with a longer exponent,
        WHEN RSA-KEM encapsulates to it,
        THEN a ciphertext of the length of the modulus comes out.
        """
        for bits, e in ((16384, 2**63 + 1), (3072, 2**64 + 1)):
            with self.subTest(bits=bits, exponent_bits=e.bit_length()):
                key = rsa.RSAPublicNumbers(e, (1 << bits - 1) | 1).public_key()
                self.assertEqual(len(encaps_with_alg_id(key, kem_alg_id(key))[1]), bits // 8)

    def test_an_rsa_private_key_beyond_the_limit_of_openssl(self):
        """
        GIVEN an RSA private key with a modulus of 16386 bits,
        WHEN RSA-KEM decapsulates with it,
        THEN the one ValueError is raised.
        """
        # no primes: nothing is validated, and the small exponent would otherwise give a secret
        p, q, d = (1 << 8192) + 1, (1 << 8193) - 1, 65537
        public = rsa.RSAPublicNumbers(d, p * q)
        numbers = rsa.RSAPrivateNumbers(p, q, d, d, d, pow(q, -1, p), public)
        key = numbers.private_key(unsafe_skip_rsa_key_validation=True)
        with self.assertRaisesRegex(ValueError, f"^{FAILED}$"):
            decaps_with_alg_id(key, kem_alg_id(key), bytes(2049))

    def test_a_public_key_that_the_kem_refuses(self):
        """
        GIVEN hybrid keys with an all-zero ECDH half,
        WHEN a secret is encapsulated to one,
        THEN InvalidKeyData is raised.
        """
        keys = {}
        zeroed = (("xwing", 32), ("composite-kem-ml-kem-768-x25519", 32), ("composite-kem-ml-kem-1024-x448", 56))
        for name, size in zeroed:
            spki = prepare_spki(generate_key(name).public_key())
            data = spki["subjectPublicKey"].asOctets()[:-size] + bytes(size)
            spki["subjectPublicKey"] = univ.BitString.fromOctetString(data)
            keys[name] = load_public_key_from_spki(spki)
        for name, key in keys.items():
            with self.subTest(name):
                with self.assertRaisesRegex(InvalidKeyData, "^KEM encapsulation failed.$"):
                    encaps_with_alg_id(key, kem_alg_id(key))

    def test_an_other_key_that_does_not_fit(self):
        """
        GIVEN hybrid KEM keys and an other_key of another curve, or no ECDH private key,
        WHEN it is passed as the ephemeral key,
        THEN InvalidKeyCombination is raised instead of a random key being used.
        """
        others = (
            ec.generate_private_key(ec.SECP384R1()),
            x25519.X25519PrivateKey.generate().public_key(),
            "rubbish",
            0,
        )
        for name in ("xwing", "composite-kem-ml-kem-768-ecdh-secp256r1", "chempat-ml-kem-768-x25519"):
            public_key = generate_key(name).public_key()
            for other in others:
                with self.subTest(name, other=type(other).__name__):
                    with self.assertRaises(InvalidKeyCombination):
                        encaps_with_alg_id(public_key, kem_alg_id(public_key), other_key=other)

    def test_xwing_refuses_an_other_key_of_the_wrong_type(self):
        """
        GIVEN an X-Wing key and an EC key,
        WHEN compute_encaps gets the EC key as other_key,
        THEN InvalidKeyCombination is raised.
        """
        public_key = generate_key("xwing").public_key()
        with self.assertRaises(InvalidKeyCombination):
            compute_encaps(public_key, other_key=ec.generate_private_key(ec.SECP256R1()))

    def test_a_composite_key_with_an_rsa_size_that_is_not_registered(self):
        """
        GIVEN a composite KEM key with an RSA half of 2056 bits,
        WHEN its identifier is asked, or it decapsulates for the identifier of RSA 2048,
        THEN InvalidKeyCombination is raised for the private key as for the public key.
        """
        trad_key = rsa.generate_private_key(public_exponent=65537, key_size=2056)
        key = CompositeKEMPrivateKey(generate_key("ml-kem-768"), trad_key)
        alg_id = kem_alg_id(generate_key("composite-kem-ml-kem-768-rsa2048"))
        for half in (key, key.public_key()):
            with self.assertRaises(InvalidKeyCombination):
                kem_alg_id(half)
        with self.assertRaises(InvalidKeyCombination):
            decaps_with_alg_id(key, alg_id, b"")


class TestRefusedKeysAndIdentifiers(unittest.TestCase):
    """What is refused before a key is used."""

    @classmethod
    def setUpClass(cls):
        """Generate an ML-KEM and an RSA key."""
        cls.mlkem = generate_key("ml-kem-768")
        cls.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_ecdh_and_dhkem_keys_are_bad_alg(self):
        """
        GIVEN ECDH keys and DHKEM keys,
        WHEN an identifier is asked for them or they are used with one,
        THEN BadAlg is raised.
        """
        ecdh = x25519.X25519PrivateKey.generate()
        alg_id = kem_alg_id(self.mlkem)
        for key in (ecdh, ec.generate_private_key(ec.SECP256R1()), generate_different_public_key(ecdh, "dhkem")):
            with self.subTest(type(key).__name__):
                with self.assertRaises(BadAlg):
                    kem_alg_id(key)
                with self.assertRaises(BadAlg):
                    encaps_with_alg_id(key, alg_id)
                with self.assertRaises(BadAlg):
                    decaps_with_alg_id(key, alg_id, b"")

    def test_an_object_that_is_no_kem_key_is_bad_alg(self):
        """
        GIVEN a signature key, bytes and None,
        WHEN an identifier is asked for them,
        THEN BadAlg is raised.
        """
        for key in (ed25519.Ed25519PrivateKey.generate(), b"key", None):
            with self.assertRaises(BadAlg):
                kem_alg_id(key)

    def test_the_oid_must_be_the_one_of_the_key(self):
        """
        GIVEN id-kem-rsa for ML-KEM, and the ML-KEM, id-rsa-kem-spki and a huge OID for RSA,
        WHEN either operation is asked,
        THEN InvalidKeyCombination is raised.
        """
        rsa_spki = generate_different_public_key(self.rsa, "rsa-kem").get_oid()
        huge = univ.ObjectIdentifier((1, 2, 10**5000))
        unsent = rfc9480.AlgorithmIdentifier()
        unsent["algorithm"] = huge
        for key, alg_id in (
            (self.mlkem, kem_alg_id(self.rsa)),
            (self.rsa, kem_alg_id(self.mlkem)),
            (self.rsa, _alg_id(rsa_spki)),
            (self.rsa, unsent),
        ):
            with self.assertRaises(InvalidKeyCombination):
                decaps_with_alg_id(key, alg_id, b"")
            with self.assertRaises(InvalidKeyCombination):
                encaps_with_alg_id(key.public_key(), alg_id)

    def test_an_identifier_without_an_oid_is_bad_alg(self):
        """
        GIVEN an AlgorithmIdentifier without an OID,
        WHEN either operation is asked,
        THEN BadAlg is raised.
        """
        with self.assertRaises(BadAlg):
            decaps_with_alg_id(self.mlkem, rfc9480.AlgorithmIdentifier(), b"")
        with self.assertRaises(BadAlg):
            encaps_with_alg_id(self.mlkem.public_key(), rfc9480.AlgorithmIdentifier())

    def test_parameters_are_absent_for_other_kems(self):
        """
        GIVEN the ML-KEM OID with NULL parameters,
        WHEN either operation is asked,
        THEN BadAlg is raised.
        """
        alg_id = _alg_id(self.mlkem.get_oid(), b"\x05\x00")
        with self.assertRaises(BadAlg):
            decaps_with_alg_id(self.mlkem, alg_id, b"")
        with self.assertRaises(BadAlg):
            encaps_with_alg_id(self.mlkem.public_key(), alg_id)

    def test_the_wrong_half_of_a_key_is_invalid_key_combination(self):
        """
        GIVEN a private key for encapsulation and a public key for decapsulation,
        WHEN they are used,
        THEN InvalidKeyCombination is raised.
        """
        for key in (self.mlkem, self.rsa):
            alg_id = kem_alg_id(key)
            with self.assertRaises(InvalidKeyCombination):
                encaps_with_alg_id(key, alg_id)
            with self.assertRaises(InvalidKeyCombination):
                decaps_with_alg_id(key.public_key(), alg_id, b"")


if __name__ == "__main__":
    unittest.main()

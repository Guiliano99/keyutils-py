# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

r"""Tests for RSAES-OAEP by ``AlgorithmIdentifier`` (RFC 4055 Section 4.1, RFC 8017 Appendix A.2.1).

The files in ``tests/vectors`` come from OpenSSL 3.5.7, with a self-signed certificate for ``openssl_rsa_key.pem``
(2048 bits) and the message ``oaep test message``, which ``openssl cms`` ends with CR LF::

    openssl cms -encrypt -aes-128-cbc -in msg.txt -recip cert.pem -outform DER -out openssl_ktri_pkcs1.der
    openssl cms -encrypt -aes-128-cbc -in msg.txt -recip cert.pem -keyopt rsa_padding_mode:oaep \
        -keyopt rsa_oaep_md:sha384 -keyopt rsa_mgf1_md:sha256 -outform DER -out openssl_ktri_oaep_sha384_mgf1_sha256.der

and the same with other hashes for ``oaep_sha1`` and ``oaep_sha256``. OpenSSL leaves out the parameters of a hash, and
writes SHA-1 for both hashes as an empty SEQUENCE.
"""

import unittest
from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from keyutils_py import (
    decrypt_data_with_public_key_alg_id,
    encrypt_data_with_public_key_alg_id,
    get_rsa_oaep_padding,
    prepare_rsa_oaep_alg_id,
)
from keyutils_py.exceptions import BadAsn1Data
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc4055, rfc5280, rfc5652

VECTORS = Path(__file__).with_name("vectors")
NULL = b"\x05\x00"
CEK = bytes(range(32))
HASHES = {
    rfc4055.id_sha1: hashes.SHA1,
    rfc4055.id_sha224: hashes.SHA224,
    rfc4055.id_sha256: hashes.SHA256,
    rfc4055.id_sha384: hashes.SHA384,
    rfc4055.id_sha512: hashes.SHA512,
}

# The OID and the DER of the parameters (None: absent) of an AlgorithmIdentifier.
Field = Tuple[univ.ObjectIdentifier, Optional[bytes]]


def _alg_id(oid: univ.ObjectIdentifier, parameters: Optional[bytes] = None) -> rfc5280.AlgorithmIdentifier:
    """Return an ``AlgorithmIdentifier`` with the DER of its parameters."""
    alg_id = rfc5280.AlgorithmIdentifier()
    alg_id["algorithm"] = oid
    if parameters is not None:
        alg_id["parameters"] = univ.Any(parameters)
    return alg_id


def _mgf1(oid: univ.ObjectIdentifier, parameters: Optional[bytes] = NULL) -> Field:
    """Return the fields of MGF1 over a hash."""
    return rfc4055.id_mgf1, encoder.encode(_alg_id(oid, parameters))


def _params(
    hash_func: Optional[Field] = None, mask_gen: Optional[Field] = None, p_source: Optional[Field] = None
) -> rfc4055.RSAES_OAEP_params:
    """Return ``RSAES-OAEP-params`` without the fields that are None."""
    params = rfc4055.RSAES_OAEP_params()
    for name, field in (("hashFunc", hash_func), ("maskGenFunc", mask_gen), ("pSourceFunc", p_source)):
        if field is not None:
            params[name]["algorithm"] = field[0]
            if field[1] is not None:
                params[name]["parameters"] = univ.Any(field[1])
    return params


def _oaep(*fields: Optional[Field]) -> rfc5280.AlgorithmIdentifier:
    """Return an id-RSAES-OAEP identifier with the DER of ``_params(*fields)``."""
    return _alg_id(rfc4055.id_RSAES_OAEP, encoder.encode(_params(*fields)))


SHA256: Field = (rfc4055.id_sha256, NULL)
MGF1_SHA256 = _mgf1(rfc4055.id_sha256)


class TestRsaOaepAlgId(unittest.TestCase):
    """RSA key transport with an id-RSAES-OAEP ``AlgorithmIdentifier``."""

    @classmethod
    def setUpClass(cls):
        """Load the RSA key of the vectors."""
        cls.key = serialization.load_pem_private_key((VECTORS / "openssl_rsa_key.pem").read_bytes(), password=None)

    def _check_padding(self, alg_id, hash_alg, mgf_hash, label=None):
        """Check with ``cryptography`` that ``alg_id`` is OAEP with these parameters, in both directions."""
        pad = padding.OAEP(mgf=padding.MGF1(mgf_hash()), algorithm=hash_alg(), label=label)
        ours = encrypt_data_with_public_key_alg_id(self.key.public_key(), alg_id, CEK)
        self.assertEqual(self.key.decrypt(ours, pad), CEK)
        theirs = self.key.public_key().encrypt(CEK, pad)
        self.assertEqual(decrypt_data_with_public_key_alg_id(self.key, alg_id, theirs), CEK)

    def _check_refused(self, alg_id):
        """Check that encryption and decryption raise BadAsn1Data."""
        with self.assertRaises(BadAsn1Data):
            encrypt_data_with_public_key_alg_id(self.key.public_key(), alg_id, CEK)
        with self.assertRaises(BadAsn1Data):
            decrypt_data_with_public_key_alg_id(self.key, alg_id, bytes(256))

    def test_openssl_files_decrypt(self):
        """
        GIVEN CMS EnvelopedData files that OpenSSL wrote with PKCS #1 v1.5 and with OAEP
        WHEN the content-encryption key is decrypted with the keyEncryptionAlgorithm of the file
        THEN it decrypts the content to the message
        """
        for name in ("pkcs1", "oaep_sha1", "oaep_sha256", "oaep_sha384_mgf1_sha256"):
            with self.subTest(name=name):
                der = (VECTORS / f"openssl_ktri_{name}.der").read_bytes()
                content_info, _ = decoder.decode(der, rfc5652.ContentInfo())
                enveloped, _ = decoder.decode(content_info["content"], rfc5652.EnvelopedData())
                ktri = enveloped["recipientInfos"][0]["ktri"]
                content = enveloped["encryptedContentInfo"]
                iv, _ = decoder.decode(content["contentEncryptionAlgorithm"]["parameters"], univ.OctetString())
                cek = decrypt_data_with_public_key_alg_id(
                    self.key, ktri["keyEncryptionAlgorithm"], ktri["encryptedKey"].asOctets()
                )
                aes = Cipher(algorithms.AES(cek), modes.CBC(iv.asOctets())).decryptor()
                unpadder = PKCS7(128).unpadder()
                data = unpadder.update(aes.update(content["encryptedContent"].asOctets()) + aes.finalize())
                self.assertEqual(data + unpadder.finalize(), b"oaep test message\r\n")

    def test_identifiers_of_the_rfc_4055_module(self):
        """
        GIVEN the five rSAES-OAEP identifiers of the ASN.1 module of RFC 4055, as decoded objects and as DER
        WHEN a key is encrypted and decrypted with them
        THEN cryptography agrees that both hashes are the one in the name
        """
        for name, hash_alg in (
            ("Default", hashes.SHA1),
            ("SHA224", hashes.SHA224),
            ("SHA256", hashes.SHA256),
            ("SHA384", hashes.SHA384),
            ("SHA512", hashes.SHA512),
        ):
            decoded = getattr(rfc4055, f"rSAES_OAEP_{name}_Identifier")
            with_der = _alg_id(rfc4055.id_RSAES_OAEP, encoder.encode(decoded["parameters"]))
            for form, alg_id in (("decoded", decoded), ("DER", with_der)):
                with self.subTest(name=name, form=form):
                    self._check_padding(alg_id, hash_alg, hash_alg)

    def test_every_hash_and_mgf1_hash(self):
        """
        GIVEN each pair of a hash and an MGF1 hash of RFC 4055, with NULL and with absent hash parameters
        WHEN a key is encrypted and decrypted with them
        THEN cryptography agrees on both hashes
        """
        for hash_oid, hash_alg in HASHES.items():
            for mgf_oid, mgf_hash in HASHES.items():
                for parameters in (NULL, None):
                    with self.subTest(hash=hash_alg.name, mgf1=mgf_hash.name, parameters=parameters):
                        alg_id = _oaep((hash_oid, parameters), _mgf1(mgf_oid, parameters))
                        self._check_padding(alg_id, hash_alg, mgf_hash)

    def test_absent_fields_are_the_defaults(self):
        """
        GIVEN OAEP parameters without hashFunc, without maskGenFunc, and with every DEFAULT written out
        WHEN a key is encrypted and decrypted with them
        THEN SHA-1, MGF1 with SHA-1 and the empty label stand for the absent fields
        """
        sha1, sha256 = hashes.SHA1, hashes.SHA256
        self._check_padding(_oaep(None, MGF1_SHA256), sha1, sha256)
        self._check_padding(_oaep(SHA256), sha256, sha1)
        written_out = _oaep((rfc4055.id_sha1, NULL), _mgf1(rfc4055.id_sha1), (rfc4055.id_pSpecified, b"\x04\x00"))
        self._check_padding(written_out, sha1, sha1)

    def test_label(self):
        """
        GIVEN id-pSpecified with a label of 1 octet and of the maximum of 4096 octets, and with one octet more
        WHEN a key is encrypted and decrypted with them
        THEN cryptography agrees on the label, and the label over the maximum is refused
        """
        for label in (b"x", bytes(4096)):
            with self.subTest(length=len(label)):
                alg_id = _oaep(SHA256, MGF1_SHA256, (rfc4055.id_pSpecified, encoder.encode(univ.OctetString(label))))
                self._check_padding(alg_id, hashes.SHA256, hashes.SHA256, label)
        too_long = encoder.encode(univ.OctetString(bytes(4097)))
        self._check_refused(_oaep(SHA256, MGF1_SHA256, (rfc4055.id_pSpecified, too_long)))

    def test_other_hashes_are_refused(self):
        """
        GIVEN SHA3-256, SHAKE128, SHA-512/256, HashML-DSA-65 and SLH-DSA-SHA2-128s as the hash or the MGF1 hash
        WHEN they are used
        THEN BadAsn1Data is raised
        """
        for last_arcs in ("2.8", "2.11", "2.6", "3.33", "3.20"):
            oid = univ.ObjectIdentifier(f"2.16.840.1.101.3.4.{last_arcs}")
            with self.subTest(oid=str(oid), field="hashFunc"):
                self._check_refused(_oaep((oid, None), MGF1_SHA256))
            with self.subTest(oid=str(oid), field="maskGenFunc"):
                self._check_refused(_oaep(SHA256, _mgf1(oid, None)))

    def test_malformed_parameters_are_refused(self):
        """
        GIVEN OAEP parameters that are absent, no RSAES-OAEP-params, or have one wrong field
        WHEN they are used
        THEN BadAsn1Data is raised
        """
        label = encoder.encode(univ.OctetString(b"x"))
        rfc_der = encoder.encode(_params(SHA256, MGF1_SHA256))
        for name, alg_id in {
            "absent": _alg_id(rfc4055.id_RSAES_OAEP),
            "NULL": _alg_id(rfc4055.id_RSAES_OAEP, NULL),
            "cut off": _alg_id(rfc4055.id_RSAES_OAEP, rfc_der[:-1]),
            "trailing data": _alg_id(rfc4055.id_RSAES_OAEP, rfc_der + NULL),
            "hash parameters": _oaep((rfc4055.id_sha256, b"\x04\x00"), MGF1_SHA256),
            "mask function is no MGF1": _oaep(SHA256, (rfc4055.id_sha256, MGF1_SHA256[1])),
            "MGF1 without a hash": _oaep(SHA256, (rfc4055.id_mgf1, None)),
            "MGF1 with a bare hash OID": _oaep(SHA256, (rfc4055.id_mgf1, encoder.encode(rfc4055.id_sha256))),
            "MGF1 trailing data": _oaep(SHA256, (rfc4055.id_mgf1, MGF1_SHA256[1] + NULL)),
            "MGF1 hash parameters": _oaep(SHA256, _mgf1(rfc4055.id_sha256, b"\x04\x00")),
            "label source": _oaep(SHA256, MGF1_SHA256, (rfc4055.id_sha256, label)),
            "no label": _oaep(SHA256, MGF1_SHA256, (rfc4055.id_pSpecified, None)),
            "label is no OCTET STRING": _oaep(SHA256, MGF1_SHA256, (rfc4055.id_pSpecified, NULL)),
            "label trailing data": _oaep(SHA256, MGF1_SHA256, (rfc4055.id_pSpecified, label + NULL)),
        }.items():
            with self.subTest(name=name):
                self._check_refused(alg_id)

    def test_get_rsa_oaep_padding(self):
        """
        GIVEN decoded OAEP parameters with SHA-384, MGF1 with SHA-256 and a label
        WHEN get_rsa_oaep_padding builds the padding
        THEN it opens what cryptography encrypted with the same parameters
        """
        params = _params((rfc4055.id_sha384, NULL), MGF1_SHA256, (rfc4055.id_pSpecified, b"\x04\x01x"))
        pad = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA384(), label=b"x")
        ciphertext = self.key.public_key().encrypt(CEK, pad)
        self.assertEqual(self.key.decrypt(ciphertext, get_rsa_oaep_padding(params)), CEK)

    def test_builder_writes_the_rfc_4055_form(self):
        """
        GIVEN hashes and labels, and the DER of their identifiers written by hand after RFC 4055 Section 4.1
        WHEN prepare_rsa_oaep_alg_id builds the identifier
        THEN the DER is the same: each hash has NULL parameters, and SHA-1, its MGF1 and the empty label are left out
        """
        oid = "06092a864886f70d010107"
        mgf1 = "06092a864886f70d010108"
        sha256 = "300d06096086480165030402010500"
        sha384 = "300d06096086480165030402020500"
        for kwargs, expected in (
            ({}, f"303c{oid}302fa00f{sha256}a11c301a{mgf1}{sha256}"),
            ({"hash_alg": "SHA256"}, f"303c{oid}302fa00f{sha256}a11c301a{mgf1}{sha256}"),
            (
                {"hash_alg": "sha384", "mgf1_hash_alg": "sha256"},
                f"303c{oid}302fa00f{sha384}a11c301a{mgf1}{sha256}",
            ),
            ({"hash_alg": "sha256", "mgf1_hash_alg": "sha1"}, f"301e{oid}3011a00f{sha256}"),
            ({"hash_alg": "sha1", "mgf1_hash_alg": "sha256"}, f"302b{oid}301ea11c301a{mgf1}{sha256}"),
            ({"hash_alg": "sha1"}, f"300d{oid}3000"),
            ({"hash_alg": "sha1", "label": b"x"}, f"301f{oid}3012a210300e06092a864886f70d010109040178"),
        ):
            with self.subTest(**kwargs):
                self.assertEqual(encoder.encode(prepare_rsa_oaep_alg_id(**kwargs)).hex(), expected)

    def test_builder_with_every_hash_pair_and_label(self):
        """
        GIVEN each pair of a hash and an MGF1 hash of RFC 4055, without and with a label
        WHEN a key is encrypted and decrypted with the identifier of prepare_rsa_oaep_alg_id
        THEN cryptography agrees on both hashes and the label
        """
        for hash_alg in HASHES.values():
            for mgf_hash in HASHES.values():
                for label in (b"", b"label"):
                    with self.subTest(hash=hash_alg.name, mgf1=mgf_hash.name, label=label):
                        alg_id = prepare_rsa_oaep_alg_id(hash_alg.name, mgf_hash.name, label)
                        self._check_padding(alg_id, hash_alg, mgf_hash, label or None)

    def test_builder_refuses_other_hashes(self):
        """
        GIVEN SHA3-256, SHAKE128 and an unknown name as the hash or the MGF1 hash
        WHEN prepare_rsa_oaep_alg_id is called
        THEN ValueError is raised
        """
        for name in ("sha3_256", "shake128", "md5"):
            for kwargs in ({"hash_alg": name}, {"hash_alg": "sha256", "mgf1_hash_alg": name}):
                with self.subTest(**kwargs), self.assertRaises(ValueError):
                    prepare_rsa_oaep_alg_id(**kwargs)


if __name__ == "__main__":
    unittest.main()

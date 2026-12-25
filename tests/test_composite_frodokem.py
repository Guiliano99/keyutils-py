# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0
"""Composite FrodoKEM keys follow draft-song-lamps-pq-composite-frodokem-02."""

import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from keyutils_py import (
    compute_decaps,
    compute_encaps,
    generate_key,
    load_private_key_from_file,
    load_private_key_from_one_asym_key,
    load_public_key_from_spki,
    prepare_one_asymmetric_key,
    prepare_spki,
    save_key,
)
from keyutils_py.exceptions import InvalidKeyData
from keyutils_py.utils import encode_to_der
from pyasn1.type import univ

_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "composite_frodokem_vectors.json")

# Section 4.2: the private key is the expanded FrodoKEM key (Table 1) followed by the traditional key.
_X25519_ALG, _X25519_KEY_SIZE = "composite-kem-frodokem-976-shake-x25519", 31296 + 32
_X448_ALG, _X448_KEY_SIZE = "composite-kem-frodokem-1344-aes-x448", 43088 + 56


def _load_vectors():
    with open(_VECTORS, encoding="ascii") as file:
        return json.load(file)["tests"]


class TestCompositeFrodoKEMVectors(unittest.TestCase):
    def test_vectors_of_the_draft(self):
        """GIVEN the private key, ciphertext and shared secret of each of the 8 algorithms of the draft.
        WHEN the key is loaded, used to decapsulate and exported again.
        THEN the shared secret, the public key and the exported private key are those of the draft.
        """
        vectors = _load_vectors()
        self.assertEqual(len(vectors), 8)
        for vector in vectors:
            with self.subTest(alg=vector["tcId"]):
                dk_pkcs8 = bytes.fromhex(vector["dk_pkcs8"])
                key = load_private_key_from_one_asym_key(dk_pkcs8)
                self.assertEqual(compute_decaps(key, bytes.fromhex(vector["c"])).hex(), vector["k"])
                spki = prepare_spki(key.public_key())
                ek = spki["subjectPublicKey"].asOctets()
                self.assertEqual(hashlib.sha256(ek).hexdigest(), vector["ek_sha256"])
                self.assertEqual(load_public_key_from_spki(spki), key.public_key())
                self.assertEqual(encode_to_der(prepare_one_asymmetric_key(key, version="v1")), dk_pkcs8)

    def test_public_key_loads_without_generating_a_key(self):
        """GIVEN the public keys of the draft.
        WHEN they are loaded while no FrodoKEM key can be generated, which takes seconds.
        THEN they load.
        """
        for vector in _load_vectors():
            public_key = load_private_key_from_one_asym_key(bytes.fromhex(vector["dk_pkcs8"])).public_key()
            spki = prepare_spki(public_key)
            with (
                self.subTest(alg=vector["tcId"]),
                mock.patch("keyutils_py.factories.pq_factory.FrodoKEMPrivateKey", side_effect=AssertionError),
            ):
                self.assertEqual(load_public_key_from_spki(spki), public_key)

    def test_ciphertext_of_the_wrong_length_is_refused(self):
        """GIVEN a private key of the draft and its ciphertext, one octet too short or too long.
        WHEN the ciphertext is decapsulated.
        THEN ValueError: the component lengths MUST match the algorithm (Section 3.3).
        """
        for vector in _load_vectors():
            key = load_private_key_from_one_asym_key(bytes.fromhex(vector["dk_pkcs8"]))
            ct = bytes.fromhex(vector["c"])
            for changed in (ct[:-1], ct + b"\x00"):
                with self.subTest(alg=vector["tcId"], length=len(changed)), self.assertRaises(ValueError):
                    compute_decaps(key, changed)


class TestCompositeFrodoKEMKeys(unittest.TestCase):
    def test_generate_from_component_names(self):
        """GIVEN the names of the FrodoKEM and the traditional algorithm, and the RSA length.
        WHEN a composite KEM key is generated from them.
        THEN it is the key of that combination, for each of the 8 of the draft.
        """
        for level, trad_name, length in (
            ("976", "rsa", 3072),
            ("976", "x25519", None),
            ("1344", "rsa", 4096),
            ("1344", "x448", None),
        ):
            for variant in ("shake", "aes"):
                pq_name = f"frodokem-{level}-{variant}"
                with self.subTest(pq_name=pq_name, trad_name=trad_name):
                    key = generate_key("composite-kem", pq_name=pq_name, trad_name=trad_name, length=length)
                    self.assertEqual(key.name, f"composite-kem-{pq_name}-{trad_name}{length or ''}")

    def test_generated_key_is_saved_with_the_expanded_frodokem_key(self):
        """GIVEN generated composite FrodoKEM keys, which know their FrodoKEM seed.
        WHEN they are saved, with and without a save type, and loaded again.
        THEN the file holds the expanded FrodoKEM key, the only form of the draft (Section 3.1), and the key works.
        """
        for alg, size in ((_X25519_ALG, _X25519_KEY_SIZE), (_X448_ALG, _X448_KEY_SIZE)):
            key = generate_key(alg)
            self.assertEqual(key.name, alg)
            self.assertEqual(len(prepare_one_asymmetric_key(key)["privateKey"].asOctets()), size)
            for save_type in (None, "seed", "raw", "seed_and_raw"):
                with self.subTest(alg=alg, save_type=save_type), tempfile.TemporaryDirectory() as directory:
                    path = os.path.join(directory, "key.pem")
                    save_key(key, path, password=None, save_type=save_type)
                    loaded = load_private_key_from_file(path, password=None)
                    self.assertEqual(len(prepare_one_asymmetric_key(loaded)["privateKey"].asOctets()), size)
                    self.assertEqual(loaded.public_key(), key.public_key())
                    shared_secret, ct = compute_encaps(key.public_key())
                    self.assertEqual(compute_decaps(loaded, ct), shared_secret)

    def test_seed_form_is_refused(self):
        """GIVEN a composite FrodoKEM key.
        WHEN the seed form is asked for, or a private key with the FrodoKEM seed is loaded.
        THEN ValueError and InvalidKeyData: "the expanded key MUST be carried in full" (Section 3.1).
        """
        key = generate_key(_X25519_ALG)
        with self.assertRaises(ValueError):
            prepare_one_asymmetric_key(key, key_save_type="seed")
        structure = prepare_one_asymmetric_key(key, version="v1")
        trad_key = structure["privateKey"].asOctets()[-32:]
        structure["privateKey"] = univ.OctetString(key.pq_key.private_numbers() + trad_key)
        with self.assertRaises(InvalidKeyData):
            load_private_key_from_one_asym_key(structure)

    def test_private_key_of_the_wrong_length_is_refused(self):
        """GIVEN composite FrodoKEM private keys that are one octet too short or too long.
        WHEN they are loaded.
        THEN InvalidKeyData.
        """
        for vector in _load_vectors():
            key = load_private_key_from_one_asym_key(bytes.fromhex(vector["dk_pkcs8"]))
            structure = prepare_one_asymmetric_key(key, version="v1")
            data = structure["privateKey"].asOctets()
            for changed in (data[:-1], data + b"\x00", b""):
                structure["privateKey"] = univ.OctetString(changed)
                with self.subTest(alg=vector["tcId"], length=len(changed)), self.assertRaises(InvalidKeyData):
                    load_private_key_from_one_asym_key(structure)


if __name__ == "__main__":
    unittest.main()

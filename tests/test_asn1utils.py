# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""Tests for the DER helpers ``encode_to_der`` and ``try_decode_pyasn1``."""

import unittest

from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280

from keyutils_py import encode_to_der, try_decode_pyasn1
from keyutils_py.exceptions import BadAsn1Data


class TestDerHelpers(unittest.TestCase):
    """encode_to_der and try_decode_pyasn1."""

    def test_round_trip_returns_the_remainder(self):
        """
        GIVEN the DER encoding of an INTEGER, followed by two more octets
        WHEN it is decoded from bytes, an ANY or an OCTET STRING
        THEN the value and the two octets come back
        """
        der = encode_to_der(univ.Integer(5))
        self.assertEqual(der, b"\x02\x01\x05")
        for data in (der + b"\x05\x00", univ.Any(der + b"\x05\x00"), univ.OctetString(der + b"\x05\x00")):
            with self.subTest(type=type(data).__name__):
                value, rest = try_decode_pyasn1(data, univ.Integer())
                self.assertEqual(int(value), 5)
                self.assertEqual(rest, b"\x05\x00")

    def test_undecodable_data_is_refused(self):
        """
        GIVEN empty data, a cut INTEGER and a value of another type
        WHEN they are decoded as an INTEGER
        THEN BadAsn1Data is raised
        """
        for data in (b"", b"\x02\x02\x05", encode_to_der(univ.Null(""))):
            with self.subTest(data=data.hex()), self.assertRaises(BadAsn1Data):
                try_decode_pyasn1(data, univ.Integer())

    def test_field_without_a_value_is_refused(self):
        """
        GIVEN the absent parameters of a decoded AlgorithmIdentifier, and an ANY and an OCTET STRING without a value
        WHEN they are decoded
        THEN BadAsn1Data is raised, not an error of pyasn1
        """
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id["algorithm"] = univ.ObjectIdentifier("1.2.3")
        alg_id, _ = try_decode_pyasn1(encode_to_der(alg_id), rfc5280.AlgorithmIdentifier())
        for name, data in (
            ("parameters", alg_id["parameters"]),
            ("ANY", univ.Any()),
            ("OCTET STRING", univ.OctetString()),
        ):
            with self.subTest(field=name), self.assertRaisesRegex(BadAsn1Data, "no value"):
                try_decode_pyasn1(data, univ.Integer())

    def test_input_of_another_type_is_refused(self):
        """
        GIVEN hex text instead of bytes
        WHEN it is decoded
        THEN TypeError is raised
        """
        with self.assertRaises(TypeError):
            try_decode_pyasn1("020105", univ.Integer())  # type: ignore


if __name__ == "__main__":
    unittest.main()

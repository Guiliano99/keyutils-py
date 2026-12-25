# SPDX-FileCopyrightText: Copyright 2026
# SPDX-License-Identifier: Apache-2.0

"""The exceptions carry a PKIFailureInfo name and bit (RFC 9810) that agree."""

import unittest

from pyasn1_alt_modules import rfc4210

from keyutils_py import exceptions


class TestFailInfo(unittest.TestCase):
    """``failinfo`` and ``bit_num`` of the exceptions."""

    def test_every_class_pairs_its_name_with_its_bit(self):
        """
        GIVEN every KeyUtilsError class of keyutils_py.exceptions.
        WHEN its failinfo name is looked up in PKIFailureInfo.
        THEN the bit of that name is its bit_num.
        """
        classes = [
            obj
            for obj in vars(exceptions).values()
            if isinstance(obj, type) and issubclass(obj, exceptions.KeyUtilsError)
        ]
        for cls in classes:
            with self.subTest(cls=cls.__name__):
                self.assertEqual(cls.bit_num, rfc4210.PKIFailureInfo.namedValues[cls.failinfo])

    def test_each_error_reports_its_failure(self):
        """
        GIVEN one error of each class.
        WHEN get_failinfo() is called.
        THEN it returns the failure that fits the class.
        """
        expected = {
            exceptions.KeyUtilsError: "systemFailure",
            exceptions.BadAlg: "badAlg",
            exceptions.BadSigAlgID: "badAlg",
            exceptions.BadSigAlgIDParams: "badAlg",
            exceptions.BadDataFormat: "badDataFormat",
            exceptions.BadAsn1Data: "badDataFormat",
            exceptions.InvalidKeyData: "badDataFormat",
            exceptions.MismatchingKey: "badDataFormat",
            exceptions.InvalidKeyCombination: "badAlg",
        }
        for cls, failinfo in expected.items():
            with self.subTest(cls=cls.__name__):
                self.assertEqual(cls("x").get_failinfo(), failinfo)

    def test_override_changes_name_and_bit_together(self):
        """
        GIVEN another failinfo name.
        WHEN an error is created with it.
        THEN its name and bit are those of that name.
        """
        errors = [
            exceptions.BadAlg("x", failinfo="badPOP"),
            exceptions.BadAsn1Data("x", failinfo="badPOP"),
        ]
        for err in errors:
            with self.subTest(cls=type(err).__name__):
                self.assertEqual((err.get_failinfo(), err.failinfo, err.bit_num), ("badPOP", "badPOP", 9))


if __name__ == "__main__":
    unittest.main()

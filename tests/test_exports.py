# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""The names that ``keyutils_py`` and its submodules export."""

import inspect
import unittest

import keyutils_py
from keyutils_py import compute, exceptions


class TestExports(unittest.TestCase):
    """What a caller needs can be imported without the internal modules."""

    def test_compute_lists_its_public_functions(self):
        """
        GIVEN the public functions that are defined in ``keyutils_py.compute``.
        WHEN they are compared with its ``__all__``.
        THEN each of them is listed.
        """
        functions = {
            name
            for name, function in inspect.getmembers(compute, inspect.isfunction)
            if function.__module__ == compute.__name__ and not name.startswith("_")
        }
        self.assertEqual(functions - set(compute.__all__), set())

    def test_parameters_error_and_iteration_limit(self):
        """
        GIVEN the error for wrong signature parameters and the limit for PBKDF2 iterations.
        WHEN they are imported from ``keyutils_py``.
        THEN the error is that of ``keyutils_py.exceptions``, the limit is 10 million, and both are in ``__all__``.
        """
        self.assertIs(keyutils_py.BadSigAlgIDParams, exceptions.BadSigAlgIDParams)
        self.assertEqual(keyutils_py.MAX_PBKDF2_ITERATIONS, 10_000_000)
        self.assertLessEqual({"BadSigAlgIDParams", "MAX_PBKDF2_ITERATIONS"}, set(keyutils_py.__all__))


if __name__ == "__main__":
    unittest.main()

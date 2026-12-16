<!--
SPDX-FileCopyrightText: Copyright 2026

SPDX-License-Identifier: Apache-2.0
-->
# Profile: keyutils-py

Use this with `SKILL.md` in the keyutils-py repository. Commands run from the repository root. The tests need liboqs.
`tests/conftest.py` raises `ImportError` without it, but `unittest` does not load it by itself: only `test_smoke.py` and
`test_keystore.py` import it and fail to load. `AGENTS.md`, "Setup and gates", says how to set up; `python3` below is
the interpreter of that environment.

## Where things are

- Tests: `tests/test_*.py` and the folder `tests/tests_pqc_stateful_sigs/` with `tests_hss/`, `tests_xmss/` and
  `tests_xmssmt/`. `unittest` only. `tests/test_helpers.py` is a helper module with a test name and has no tests.
- Runner: `python3 -m unittest discover -s tests` (`make unit_tests`) runs all tests. `-p 'test_ml_kem_encaps.py'`
  runs one file.
- Tests import `tests.conftest` and `tests.test_helpers` as modules, so run from the repository root.

## The rule: call the public API

A test calls what `keyutils_py/__init__.py` lists in `__all__`: `generate_key`, `save_key`,
`load_private_key_from_file`, `sign_data`, `verify_signature`, `compute_encaps`, `compute_decaps`, `prepare_spki`,
`manipulate_sig_based_on_key` and the rest of the list (`AGENTS.md`, "Tests use the public API").

- Do not call a factory class (`keyutils_py.factories.*`) or a private `_helper`, and do not import
  `keyutils_py.utils.manipulate_first_byte`: its docstring says it is not part of the public API. If the public
  function is missing, change the base in its own PR and keep the test as it is.
- Several test files reach into internals: `grep -rlE '^\s*from keyutils_py\.(factories|keys)' tests` lists them
  (`AGENTS.md`), and `grep -rln manipulate_first_byte tests` lists the files that import that helper, among them
  `tests/test_ml_kem_encaps.py` and `tests/test_ml_dsa_sign_verify.py`, the sources of Examples 1 and 2.
  `grep -rnE '^\s*(from|import) keyutils_py\.' tests` lists the imports from a submodule;
  `from keyutils_py import utils` in `tests/test_smoke.py` and `tests/test_pq_keys.py` also imports one. So copy
  only the test bodies of `examples.md`, never the imports of the file they come from. Example 3 also uses
  `get_all_xmss_xmssmt_keys` from `tests/test_helpers.py`, which imports a private function of
  `keyutils.py`; do not copy that helper.
- `generate_key("rsa")` and `generate_key("ed25519")` raise `NotImplementedError`. Make a traditional key with
  `cryptography`, for example `ec.generate_private_key(ec.SECP256R1())` as `tests/test_ecdsa_eddsa_sign.py` does (that
  file imports `TradKeyFactory`; do not copy its imports), and pass it to the function under test; not every function
  takes every type. For DSA use `DSAPrivateKey.generate` from `keyutils_py.types`: the package refuses a `cryptography`
  DSA key.
- `examples.md` has three tests to copy: positive (`tests/test_ml_kem_encaps.py`), negative with `assertRaises`
  (`tests/test_ml_dsa_sign_verify.py`) and `subTest`
  (`tests/tests_pqc_stateful_sigs/test_xmss_xmssmt_key_loading_file.py`).

## Commands

```bash
python3 .agents/skills/python-unit-test-given-when-then/scripts/check_gwt_docstrings.py tests/test_ml_kem_encaps.py
python3 -m unittest discover -s tests -p 'test_ml_kem_encaps.py'
make unit_tests
reuse lint
```

A new test file starts with two header comment lines: a copyright line with the plain year and no company name
(`AGENTS.md`, "Repository rules") and the Apache-2.0 license identifier line, as in `tests/test_trad_keys.py`. Do not
copy the company copyright line of the older test files: it is only for taken-over files. `reuse lint` fails without
the header, because `REUSE.toml` has no annotation for `tests/`.

The checker needs at least one path (exit 2 without). A path is a `.py` file or a folder, searched recursively. It
exits 0 when clean, and 1 on a violation or when none of the paths holds a `.py` file; a path without `.py` files next
to one with them is skipped without a message. It reads the `test_*` functions of a module
and the `test_*` methods of its module-level classes. `ruff.toml` excludes `tests/` but not `.agents/`, so `ruff check`
and `ruff format --check` also read the script.

## What the checker reports on the current tests

Run on `tests`, it exits 1 and prints one line per violation (file, line, test name and reason); a test whose WHEN and
THEN lines are both wrong gets two lines. Most failing tests have one-line docstrings, among them those of
`test_keystore.py` and `test_trad_keys.py`. `test_cryptography_backend.py` and `test_pq_keys.py` also have tests without
a docstring. It is clean on `tests/tests_pqc_stateful_sigs/` and on `test_ml_dsa_sign_verify.py`,
`test_slh_dsa_sign_verify.py`, `test_falcon_sign_verify.py` and `test_ml_kem_encaps.py`.

The tests have four docstring forms: the three-line form, the one-line form `"""GIVEN x / WHEN y / THEN z."""`, which
the checker rejects because it wants three non-empty lines, no docstring, and another form.
`test_cryptography_backend.py` (most of its tests have no docstring) and `test_helpers.py` contain no GIVEN at all.

`SKILL.md` says to write in the style of the existing suites: that is the three-line form of
`tests/test_ml_kem_encaps.py` and `tests/tests_pqc_stateful_sigs/`, not the one-line form.

So: a test you write or change gets the three-line form, and you run the checker on the files you touched. An old
test does not have to pass it; converting the one-line docstrings is a change of its own.

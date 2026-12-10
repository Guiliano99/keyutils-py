# Profile: keyutils-py

Use this with `SKILL.md` in the keyutils-py repository. Commands run from the repository root. The tests need liboqs
(`tests/conftest.py` raises `ImportError` without it). `AGENTS.md`, "Setup and gates", says how to set up and what to
use offline; `python3` below is the interpreter of that environment.

## Where things are

- Tests: `tests/test_*.py` and the folder `tests/tests_pqc_stateful_sigs/` with `tests_hss/`, `tests_xmss/` and
  `tests_xmssmt/`. `unittest` only. `tests/test_helpers.py` is a helper module with a test name and has no tests.
- Runner: `python3 -m unittest discover -s tests` (`make unit_tests`) runs 287 tests. `-p 'test_ml_kem_encaps.py'`
  runs one file.
- Tests import `tests.conftest` and `tests.test_helpers` as modules, so run from the repository root.

## The rule: call the public API

A test calls what `keyutils_py/__init__.py` lists in `__all__`: `generate_key`, `save_key`,
`load_private_key_from_file`, `sign_data`, `verify_signature`, `compute_encaps`, `compute_decaps`, `prepare_spki`,
`manipulate_sig_based_on_key` and the rest of the list (`AGENTS.md`, "Tests use the public API").

- Do not call a factory class (`keyutils_py.factories.*`) or a private `_helper`, and do not import
  `keyutils_py.utils.manipulate_first_byte`: its docstring says it is not part of the public API. If the public
  function is missing, change the base in its own PR and keep the test as it is.
- `AGENTS.md` lists seven test files that reach into internals, and more do: `grep -rln manipulate_first_byte tests`
  finds four, among them `tests/test_ml_kem_encaps.py` and `tests/test_ml_dsa_sign_verify.py`, the sources of Examples 1
  and 2. `grep -rnE '^\s*from keyutils_py\.' tests` lists every import of a submodule. So copy only the test bodies of
  `examples.md`, never the imports of the file they come from. Example 3 also uses `get_all_xmss_xmssmt_keys` from
  `tests/test_helpers.py`, one of the seven; do not copy that helper.
- `generate_key("rsa")` and `generate_key("ed25519")` raise `NotImplementedError`. Make a traditional key with
  `cryptography`, for example `ec.generate_private_key(ec.SECP256R1())` as `tests/test_ecdsa_eddsa_sign.py` does (that
  file imports `TradKeyFactory`; do not copy its imports), and pass it to `prepare_spki`, `sign_data` and the like.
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

A new test file starts with the two header comment lines that `AGENTS.md` ("Repository rules") describes: a plain
`Copyright <year>` line without a company name, and the Apache-2.0 license line. Do not copy the `Siemens AG` line of
the older test files, it is only for taken-over files. `reuse lint` fails without the header, because `REUSE.toml` has
no annotation for `tests/`.

The checker needs at least one path (exit 2 without). A path is a `.py` file or a folder, searched recursively. It
exits 0 when clean and 1 on a violation or on a path without `.py` files. It reads the `test_*` functions of a module
and the `test_*` methods of its module-level classes. `ruff.toml` excludes `tests/` but not `.agents/`, so `ruff check`
and `ruff format --check` also read the script.

## What the checker reports on the current tests

Run on `tests`, it exits 1 with 197 lines in 10 files:
`test_cryptography_backend.py` 33, `test_rsa_pss.py` 31, `test_ecdsa_eddsa_sign.py` 30, `test_dispatch.py` 29,
`test_pq_keys.py` 24, `test_security_utils.py` 24, `test_smoke.py` 12, `test_interop_pq_kem_oqs.py` 6,
`test_keystore.py` 4 and the top-level `test_hss_sign.py` 4. It is clean on `tests/tests_pqc_stateful_sigs/` and on
`test_ml_dsa_sign_verify.py`, `test_slh_dsa_sign_verify.py`, `test_falcon_sign_verify.py` and `test_ml_kem_encaps.py`.

Of the 287 tests, 92 have the three-line form. 151 have the one-line form
`"""GIVEN x / WHEN y / THEN z."""`, which the checker rejects because it wants three non-empty lines. 34 have no
docstring and 10 have another form. Only `test_cryptography_backend.py` (28 of its 33 tests have no docstring) and
`test_helpers.py` contain no GIVEN at all, which is the "27 of the 29 test files" of `AGENTS.md`: that count takes
any form, and `tests/test_keystore.py`, the file `AGENTS.md` points to, uses the one-line form.

So: a test you write or change gets the three-line form, and you run the checker on the files you touched. An old
test does not have to pass it; converting the one-line docstrings is a change of its own.

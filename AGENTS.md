<!--
SPDX-FileCopyrightText: Copyright 2026

SPDX-License-Identifier: Apache-2.0
-->
# AGENTS.md

Guidance for AI coding agents (and humans) working on `keyutils-py`. When this file and the code
disagree, `keyutils_py/__init__.py` and `.github/workflows/check_quality.yml` are right.

## Purpose

`keyutils-py` generates, loads, saves, signs, verifies, encapsulates and decapsulates traditional,
post-quantum, stateful hash-based (HSS/LMS, XMSS, XMSSMT) and hybrid (composite, Chempat, X-Wing)
keys. It was extracted from the [cmp-test-suite](https://github.com/siemens/cmp-test-suite) and is
the key layer that test suites use to check real implementations. It is not a production crypto
library:

- Negative testing is a first-class use: `manipulate_sig_based_on_key` and
  `modify_pq_stateful_sig_private_key` (`keyutils.py`) produce invalid material on purpose. Do not
  harden an API so that invalid output can no longer be produced.
- Convenience defaults are intentional, e.g. the test password `"11111"` of `load_private_key_from_file`.

## Layout

| Path | Role |
|---|---|
| `keyutils_py/keyutils.py` | Generate, save, load, SPKI (`prepare_spki`), alg-id builders, negative-test helpers |
| `keyutils_py/compute.py` | Sign, verify, encaps, decaps, ECDH, RSA key transport |
| `keyutils_py/keys/`, `keyutils_py/factories/` | Key classes and per-family factories (internal) |
| `keyutils_py/fips/` | Vendored FIPS 203/204/205 and FrodoKEM code: keep as is, ruff, pylint and pyright skip it |
| `keyutils_py/data/` | Bundled PEM key fixtures; the tests reach them through `tests/conftest.py` |
| `tests/` | `unittest` tests |

## Public API

`__all__` in `keyutils_py/__init__.py` lists it: `generate_key`, `save_key`,
`load_private_key_from_file`, `load_public_key_from_file`, `prepare_spki`, `get_key_name`,
`sign_data`, `verify_signature`, `sign_with_alg_id`, `verify_signature_with_alg_id`,
`validate_sig_alg_id`, `compute_encaps`, `compute_decaps`, `compute_ecdh`,
`estimate_key_security_strength`, `manipulate_sig_based_on_key`, the RSA key-transport helpers and
`MissingOQSDependencyError`. The README's submodule table (`keyutils_py.spki`, `.gen`, `.info`,
`.keystore`, `.algid_utils`, `.rsa_pss`) and `manipulate_bytes_based_on_key` are stale: none of
them exists on `main`.

## Setup and gates

- Set up: `make setup-dev` (`scripts/setup.sh dev=1` creates `.venv` and runs
  `uv sync --all-extras`). The `pq` extra builds liboqs, which needs system packages (see
  `pyproject.toml`). The tests need liboqs: `tests/conftest.py` raises `ImportError` without it.
- Offline, `uv sync --all-extras` fails (the `nodejs-wheel-binaries` wheel of `pyright[nodejs]` is
  not cached). Then use the tools of another checkout's `.venv` on this one:
  `PYTHONPATH=<this checkout> <other checkout>/.venv/bin/python -m unittest discover -s tests`.
- CI runs the gates below in the `keyutils-dev` image. Run all of them before a push:

| Command | CI job |
|---|---|
| `python -m unittest discover -s tests` (`make unit_tests`) | unit_test |
| `ruff check` and `ruff format --check` (`ruff.toml` excludes `tests/`) | ruff_lint |
| `reuse lint` | license_check |
| `codespell . --check-filenames --skip '*.html,*.pem,*.xml,*venv*,./data/**'` | spelling_check |
| `pylint --fail-under=9.4 keyutils_py` | pylint |
| `pyright` (the job is `continue-on-error`) | type_check |

- `CHANGELOG.md` must keep a `# <version>` heading for the version in `pyproject.toml`
  (job `version_check`).

## Tests use the public API (user rule, 2026-12-10)

- A test calls the exposed API of the package (`keyutils_py.generate_key`, `save_key`,
  `load_private_key_from_file`, `prepare_spki`, ...). That API supports every key type the package
  supports and is what the test suites consume, so a test of it is the contract.
- A test must not call a factory class (`keyutils_py.factories.*`) or a private `_helper` to get
  around a missing public function. If the public function is missing on the base, change the
  base (its own PR) and keep the test as it is; do not rewrite the test to an internal call.
- On this base `load_public_key_from_spki` and `load_private_key_from_one_asym_key` are not in
  `keyutils_py/__init__.py`: they exist only as factory methods and the private
  `_load_private_key_from_one_asym_key` in `keyutils.py`. The public functions arrive with PR #15
  (branch `cms-digest-profile`). Loader tests for them wait for it or stack on it.
- Seven existing test files still reach into internals (`test_pq_keys.py`,
  `test_cryptography_backend.py`, `test_ecdsa_eddsa_sign.py`, `test_helpers.py`,
  `tests_hss/test_hss_keys.py`, `tests_hss/test_hss_key_loading.py`,
  `test_manipulate_pq_stateful_signature_bytes.py`). Do not copy that pattern into new tests.
- Style: `unittest` (no pytest), and a GIVEN/WHEN/THEN docstring per test as in 27 of the 29
  test files (see `tests/test_keystore.py`).
- A fix comes with a test that fails without the fix: run it on the base (RED), then with the
  change (GREEN). The HSS fixes `6b61671` and `da11f9a` each changed code, one test file and
  `CHANGELOG.md` together.
- No duplicated or irrelevant tests. A test lives in the repository whose code it tests and is
  not copied into a sibling repository. A script or Dockerfile is checked by hand, not by a
  committed test.

## pyasn1

- A variable or argument that holds an ASN.1 object is tested with `is None`, never `if obj:`:
  an unpopulated object counts as false.
- A field of a structure is tested with `field.isValue`; an absent field is never `None`.
- `univ.Boolean` has no `asBoolean()`; decode a Boolean field with `bool(field)`.

## Repository rules

- Every file needs copyright and license information, an inline header or a `REUSE.toml`
  annotation (`reuse lint` runs in CI). A new file gets a plain `Copyright <year>` line without a
  company name; the Siemens AG line and the `Code owner` note are only for files taken over from
  the cmp-test-suite. Do not write the REUSE tag names followed by a colon in prose: REUSE reads
  them as real tags.
- Every user-visible change adds an entry under `# Unreleased` in `CHANGELOG.md` (sections used:
  Changed, Removed, Fixed, Not supported).
- One concern per PR, about 400 changed lines and 10 files at most (without lock or generated
  files). Keep dependency and CI changes, fixes, refactors, features and regenerated data in
  separate PRs. Prefer parallel PRs off `main`; stack only on a true dependency.
- Stacked PRs: set the next PR's base to `main` before you merge or delete its base branch. The
  repository does not delete merged branches, and `git push --delete` of a base branch closes the
  dependent PR instead of retargeting it.
- Add a dependency only when a few lines of code cannot do the job, and give it a comment in
  `pyproject.toml` saying what it is for, as the existing ones have. A push of any branch that
  touches `pyproject.toml` or `data/dockerfiles/Dockerfile.*` rebuilds `keyutils-dev:latest`
  (`build_base_images.yml` has no branch filter), the image all CI runs use: keep such a change in
  its own PR.

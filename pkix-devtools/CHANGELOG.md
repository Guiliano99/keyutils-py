<!-- SPDX-FileCopyrightText: Copyright 2026
SPDX-License-Identifier: Apache-2.0 -->

# Changelog

# 0.2.0

- `check-import-boundaries` takes allow-lists: `"src/my_library" = { allow = ["pyasn1"], forbid = [...] }` reports every
  module that is not listed, except the standard library and the package itself. The list form is unchanged.
- `check-import-boundaries` checks relative imports by their absolute name and reports those beyond the top package.
  Until now it skipped them, so a repository can see new violations when it moves its pin, also through
  `python-quality.yml`.
- `check-import-boundaries` ends with 2 for a rule that is mistyped or forbids nothing, such as an empty list. Before,
  such a rule passed or stopped the tool with a traceback.
- `python-quality.yml` and `mutation-check.yml` take a third deploy key, `CRYPTOUTILS_DEPLOY_KEY`, for the private
  cryptoutils-py. It is optional: a caller that does not depend on cryptoutils-py needs no change.

# 0.1.0

- `release-metadata`, `validate-sbom`, `extract-requirements` and `traceability`, moved unchanged from the copies in
  DefaultPy, pkixutils-py, keyutils-py and the OCSP and CMS suites, with their unit tests.
- `add-licenses`, the four copies in one, with the directories as arguments.
- `check-config`, `check-pins` and `check-import-boundaries`, new. `check-pins` refuses a local repository both as a
  direct reference and as a `[tool.uv.sources]` git source, also with `--allow-commit-pins`. For a suite it refuses a
  wildcard (`==0.2.*`), and a dependency without a version whose uv source only names an index.
- `python-quality.yml` and `mutation-check.yml` take a second deploy key, `PKIXCA_DEPLOY_KEY`, for the private
  pkixca-py. Each repository is read through an ssh host of its own, as GitHub takes the repository from the key.
  The keys are removed after the install, and `python-quality.yml` refuses a key in a public repository, where a fork
  could read the private packages from the cached venv.

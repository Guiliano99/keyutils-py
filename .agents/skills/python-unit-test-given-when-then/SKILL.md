---
name: python-unit-test-given-when-then
description: "Add or refactor Python unittest methods to follow deterministic GIVEN/WHEN/THEN style in this repository. Use when suite ownership is already known and the main need is test structure/docstring consistency."
tags: [coding-pattern, python, unit-testing, given-when-then]
---

# Python Unit Tests (GIVEN/WHEN/THEN)

Use this skill to write or update `tests/*.py` in the same style as the
existing test suites.

## Start here

Read the profile of your repository first. It names the test folders, the commands, the tests to copy and what the
checker reports on the existing tests.

- `profiles/keyutils-py.md` for keyutils-py.

## Boundary and handoff

- Use this skill for test-style consistency and GWT docstring enforcement.

## Quick workflow

1. Choose the target suite and nearest similar test file.
2. Draft each new test with the form in [FORMS.md](FORMS.md).
3. Implement setup, action, and assertions with deterministic inputs.
4. Add a three-line GIVEN/WHEN/THEN docstring to every `test_*`.
5. Run focused commands from [reference.md](reference.md).
6. Validate docstrings with `scripts/check_gwt_docstrings.py`.

## Files in this skill

- Main workflow: `SKILL.md`
- Test drafting form and checklist: `FORMS.md`
- Copy/adapt test patterns: `examples.md`
- Validation commands: `reference.md`
- Docstring validator: `scripts/check_gwt_docstrings.py`
- `profiles/keyutils-py.md` - what is specific to keyutils-py.

## GIVEN/WHEN/THEN rules

- Add a docstring to each `test_*` method or function.
- Keep the first three non-empty lines in this order:
  - `GIVEN ...`
  - `WHEN ...`
  - `THEN ...`
- Keep one observable behavior per test case.
- Keep assertions explicit and near the behavior being validated.

## Validation loop

1. Run docstring style check on changed test files.
2. Run focused `unittest` discovery for the changed suite.
3. Fix failures and rerun until green.
4. Run broader `tests` discovery before finishing.

## Implementation checklist

1. Pick the owning `tests` suite by behavior.
2. Copy structure from the nearest existing test file.
3. Draft test scenarios in `FORMS.md`.
4. Add test methods with GIVEN/WHEN/THEN docstrings.
5. Keep setup deterministic and isolated.
6. Add positive, negative, and edge-case coverage.
7. Validate docstring style with the script.
8. Run focused unit tests.
9. Run broader unit test discovery.
10. Report changed tests and coverage intent.

## Completion checklist

- [ ] The correct owning `tests` suite was selected.
- [ ] New tests use GIVEN/WHEN/THEN docstrings consistently.
- [ ] Positive, negative, and edge-case coverage were added where relevant.
- [ ] Docstring style validation and focused unit tests were run.
- [ ] The final report states which scenarios or behaviors the tests now cover.

# Reference

## Locate nearby tests

```bash
grep -Rsn "def test_" tests
grep -Rsn "GIVEN\\|WHEN\\|THEN" tests
```

## Validate GIVEN/WHEN/THEN style

```bash
python3 .agents/skills/python-unit-test-given-when-then/scripts/check_gwt_docstrings.py tests/path/to/test_file.py
```

Validate an entire suite folder:

```bash
python3 .agents/skills/python-unit-test-given-when-then/scripts/check_gwt_docstrings.py tests/tests_pqc_stateful_sigs
```

## Run tests

Run one file:

```bash
python3 -m unittest discover -s tests -p 'test_ml_kem_encaps.py'
```

Run one suite:

```bash
python3 -m unittest discover -s tests/tests_pqc_stateful_sigs -p 'test_*.py'
```

Run all unit tests (`make unit_tests`):

```bash
python3 -m unittest discover -s tests
```

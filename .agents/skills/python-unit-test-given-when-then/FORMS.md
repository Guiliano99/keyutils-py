# Unit Test Draft Form

Use this form before writing or updating a test case.

## Scenario form

- Target module under test:
- Target test file:
- Target function/behavior:
- Positive path assertion:
- Negative path assertion:
- Edge case assertion:

## Test method template

```python
def test_<behavior_name>(self):
    """
    GIVEN <initial context>.
    WHEN <action under test>.
    THEN <expected observable result>.
    """
    # Setup
    ...

    # Action
    ...

    # Assertions
    ...
```

## Pre-commit checklist

- Test name starts with `test_`.
- Docstring has GIVEN, WHEN, THEN in the first three non-empty lines.
- Assertions are explicit (`assertEqual`, `assertTrue`, `assertRaises`, ...).
- No hidden dependencies on mutable global state.
- Inputs use deterministic data unless randomness is explicitly controlled.

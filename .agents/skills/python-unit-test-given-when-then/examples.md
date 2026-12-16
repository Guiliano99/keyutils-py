# Unit Test Examples (GIVEN/WHEN/THEN)

Copy and adapt these examples to match nearby files in `tests/`.

## Example 1: Positive path

From `tests/test_ml_kem_encaps.py`; `setUpClass` sets `cls.key_512 = generate_key("ml-kem-512")`.

```python
def test_mlkem_512_encaps_decaps(self):
    """
    GIVEN an ML-KEM-512 key pair.
    WHEN encapsulating and decapsulating,
    THEN the shared secrets should be equal.
    """
    ss_a, ct = compute_encaps(self.key_512.public_key())
    ss_b = compute_decaps(self.key_512, ct)
    self.assertEqual(ss_a.hex(), ss_b.hex())
```

## Example 2: Negative path with exception

Adapted from `tests/test_ml_dsa_sign_verify.py`, which flips the byte with the internal `manipulate_first_byte`;
the public `manipulate_sig_based_on_key` does the same for this key.

```python
def test_mldsa_invalid_sig_verify(self):
    """
    GIVEN an ML-DSA private key.
    WHEN signing with a context and the signature is manipulated,
    THEN verification should raise InvalidSignature.
    """
    signature = sign_data(self.data, self.key, ctx=self.ctx)
    signature = manipulate_sig_based_on_key(signature, self.key)
    with self.assertRaises(InvalidSignature):
        verify_signature(self.key.public_key(), signature, self.data, ctx=self.ctx)
```

## Example 3: Parameterized behavior with `subTest`

From `tests/tests_pqc_stateful_sigs/test_xmss_xmssmt_key_loading_file.py`; `get_all_xmss_xmssmt_keys` is the helper
of `tests/test_helpers.py` that maps algorithm names to the bundled key files.

```python
def test_xmss_key_loading_file(self):
    """
    GIVEN all XMSS keys.
    WHEN loading each key from file,
    THEN the key is loaded successfully and matches the expected algorithm name.
    """
    keys = get_all_xmss_xmssmt_keys()
    for alg_name, key_path in keys.items():
        alg_name = alg_name.lower()
        if alg_name.startswith("xmssmt-"):
            continue
        with self.subTest(alg_name=alg_name):
            private_key = load_private_key_from_file(key_path)
            self.assertEqual(private_key.name, alg_name, f"Key name mismatch for {alg_name}")
```

## Example 4: Minimum acceptable docstring format

```python
def test_behavior(self):
    """
    GIVEN the precondition.
    WHEN the action is executed.
    THEN the expected result is observed.
    """
```

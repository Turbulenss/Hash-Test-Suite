# Hash Test Suite (HTS)

A **minimal, single-file test suite** for evaluating hash functions.

HTS focuses on **correctness, determinism, diffusion, and basic statistical sanity** — without CLI complexity or adapters.

---

## What HTS Is

HTS evaluates a hash function with this exact contract:

```python
hashFn: (bytes) -> bytes
```

No objects. No state. No wrappers.

If your function takes bytes and returns bytes, HTS can test it.

---

## What HTS Tests

Current suite (`HTS-0.1`) includes:

* API correctness (returns bytes)
* Determinism
* Thread safety (basic)
* Single-bit avalanche effect
* Global bit bias
* Byte entropy

Results are returned as **structured Python data**, not printed output.

---

## Usage

```python
from hts import evaluate

import hashlib

def sha256Hash(m: bytes) -> bytes:
    return hashlib.sha256(m).digest()

report = evaluate(sha256Hash)
print(report)
```

---

## Example Output

```python
{
  'suite': 'HTS-0.1',
  'tests': [...],
  'summary': {
    'passed': 6,
    'failed': 0,
    'total': 6
  }
}
```

---

## Design Philosophy

* **Minimal**: one file, no dependencies
* **Deterministic**: reproducible results
* **Non-opinionated**: HTS reports metrics, not claims
* **Composable**: embed in research, CI, or notebooks

HTS does **not** claim cryptographic security.
It detects obvious flaws and validates expected properties.

---

## Status

* Version: `HTS-0.1`
* Stability: Experimental
* Scope: Statistical + structural sanity checks

---

## License

MIT

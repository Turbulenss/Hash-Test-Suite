# Hash Test Suite (HTS)

A **single-file, research-grade hash function test suite** for evaluating correctness, diffusion, statistical behavior, structural sanity, and performance characteristics.

HTS is intentionally **slow, deep, and data-rich**. It prioritizes **quality of measurement over speed**, and returns structured data suitable for analysis, plotting, or archival.

---

## What HTS Is

HTS evaluates hash functions with the following **strict contract**:

```python
hashFn: (bytes) -> bytes
```

No objects. No state. No wrappers.
If your function accepts `bytes` and returns `bytes`, HTS can evaluate it.

HTS is designed for:

* cryptographic research
* experimental hash designs
* regression testing
* academic / scholarship-grade projects

---

## What HTS Is Not

HTS **does not**:

* prove cryptographic security
* replace formal analysis
* guarantee resistance to real-world attacks

HTS detects **observable weaknesses**, not theoretical impossibilities.

---

## Test Coverage (HTS-0.1)

HTS-0.1 performs **deep, long-running tests** across multiple dimensions.

### Core Correctness

* API compliance (returns bytes)
* Determinism
* Basic thread safety

### Diffusion & Independence

* Single-bit avalanche (deep distribution)
* Bit independence profiling (per-bit bias)

### Statistical Distribution

* Global bit bias
* Per-byte entropy mapping
* Output distribution sanity

### Structural Resistance

* Structured input resistance
* Fixed-point detection
* Rotation sensitivity

### Timing & Performance

* Timing distribution (not just averages)
* Detection of data-dependent execution variance

### Collision Profiling

* High-volume collision stress (non-proof)

Each test returns:

* pass/fail judgement
* thresholds used
* rich summary statistics
* sampled distributions (when applicable)

---

## Deep Mode Philosophy

HTS runs in **deep mode by default**.

This means:

* hundreds of thousands to millions of samples
* runtime measured in minutes, not milliseconds
* full statistical distributions retained

HTS favors **measurement fidelity** over convenience.

---

## Usage

```python
from hts import HTS
import hashlib


def sha256Hash(m: bytes) -> bytes:
    return hashlib.sha256(m).digest()

report = HTS.test(sha256Hash)
```

The returned value is a **pure Python dictionary** containing:

* suite metadata
* configuration parameters
* per-test results
* overall summary

Nothing is printed automatically.

---

## Example Output (Truncated)

```python
{
  'suite': 'HTS-0.1',
  'deepMode': True,
  'samples': {...},
  'results': [
    {
      'id': 'avalanche',
      'passed': True,
      'summary': {
        'mean': 0.5019,
        'stddev': 0.013
      }
    },
    ...
  ],
  'summary': {
    'passed': 9,
    'failed': 1,
    'total': 10
  }
}
```

---

## Design Philosophy

* **Single-file**: no dependencies, no framework
* **Deterministic**: repeatable runs
* **Data-first**: raw metrics over opinions
* **Composable**: embed in CI, notebooks, or research pipelines
* **Honest**: no security claims beyond observable behavior

HTS reports *what happens*, not *what should be believed*.

---

## Status

* Version: `HTS-0.1`
* Stability: Experimental / Research
* Runtime: Long (by design)
* Scope: Behavioral, statistical, structural, and performance analysis

---

## License

MIT

---

## Disclaimer

HTS does **not** prove cryptographic security.

Passing HTS means:

> *"No obvious statistical or structural red flags were observed under these tests."*

Nothing more.

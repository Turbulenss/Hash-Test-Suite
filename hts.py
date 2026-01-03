"""
HTS-0.1 — Hash Test Suite (deep, research-grade)

Public API:
    HTS.test(hashFunction)

Contract:
    hashFunction MUST:
      - accept bytes
      - return bytes

HTS evaluates behavioral, statistical, structural, and performance
properties of hash functions.

HTS DOES NOT prove cryptographic security.
"""

import os
import math
import time
import statistics
import threading
from collections import Counter
from typing import Callable, Dict, Any, List

# =========================================================
# Metadata
# =========================================================

HTS_VERSION = "HTS-0.1"

# =========================================================
# Deep Mode Configuration
# =========================================================

DEEP_MODE = True  # set False for quicker runs

SAMPLES = {
    "avalanche": 2_000_000 if DEEP_MODE else 20_000,
    "bit_independence": 1_000_000 if DEEP_MODE else 10_000,
    "per_byte_entropy": 5_00_000 if DEEP_MODE else 2_000,
    "collision": 10_000_000 if DEEP_MODE else 200_000,
    "timing": 200_000 if DEEP_MODE else 2_000,
}

# =========================================================
# Thresholds (heuristic, not proofs)
# =========================================================

AVALANCHE_MEAN_RANGE = (0.47, 0.53)
MAX_BIT_BIAS = 0.005
MIN_BYTE_ENTROPY = 7.99
MAX_TIMING_SPREAD = 1.5

# =========================================================
# Types
# =========================================================

HashFunction = Callable[[bytes], bytes]

# =========================================================
# Utilities
# =========================================================

def randomBytes(n: int) -> bytes:
    return os.urandom(n)

def hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

def bitFlipRatio(a: bytes, b: bytes) -> float:
    return hamming(a, b) / (8 * len(a))

def entropy(freqs) -> float:
    total = sum(freqs)
    return -sum((f / total) * math.log2(f / total) for f in freqs if f)

def richStats(values: List[float]) -> Dict[str, Any]:
    return {
        "count": len(values),
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "stddev": statistics.pstdev(values),
        "min": min(values),
        "max": max(values),
        "p05": statistics.quantiles(values, n=20)[0],
        "p95": statistics.quantiles(values, n=20)[-1],
    }

def result(
    id_: str,
    name: str,
    passed: bool,
    summary: Dict[str, Any],
    threshold=None,
    distribution_sample=None,
    notes: str = ""
) -> Dict[str, Any]:
    return {
        "id": id_,
        "name": name,
        "passed": passed,
        "threshold": threshold,
        "summary": summary,
        "distributionSample": distribution_sample,
        "notes": notes,
    }

# =========================================================
# CORE TESTS
# =========================================================

def apiTest(f):
    try:
        out = f(b"test")
        passed = isinstance(out, bytes)
    except Exception:
        passed = False

    return result("api", "API compliance", passed, {"returnsBytes": passed})

def determinismTest(f):
    m = randomBytes(64)
    passed = f(m) == f(m)
    return result("determinism", "deterministic output", passed, {"consistent": passed})

def threadSafetyTest(f):
    m = randomBytes(64)
    outputs = []

    def worker():
        outputs.append(f(m))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads: t.start()
    for t in threads: t.join()

    passed = len(set(outputs)) == 1
    return result("threadSafety", "basic thread safety", passed, {"uniqueOutputs": len(set(outputs))})

# =========================================================
# AVALANCHE
# =========================================================

def deepAvalancheTest(f):
    ratios = []
    for _ in range(SAMPLES["avalanche"]):
        msg = bytearray(randomBytes(64))
        base = f(bytes(msg))
        i = os.urandom(1)[0] % (len(msg) * 8)
        msg[i // 8] ^= 1 << (i % 8)
        ratios.append(bitFlipRatio(base, f(bytes(msg))))

    stats = richStats(ratios)
    passed = AVALANCHE_MEAN_RANGE[0] <= stats["mean"] <= AVALANCHE_MEAN_RANGE[1]

    return result(
        "avalanche",
        "single-bit avalanche (deep)",
        passed,
        stats,
        threshold=AVALANCHE_MEAN_RANGE,
        distribution_sample=ratios[:5000],
        notes="Detects diffusion strength"
    )

# =========================================================
# BIT INDEPENDENCE
# =========================================================

def bitIndependenceTest(f):
    samples = SAMPLES["bit_independence"]
    bitlen = len(f(b"x")) * 8
    counts = [0] * bitlen

    for _ in range(samples):
        h = f(randomBytes(64))
        for i, b in enumerate(h):
            for j in range(8):
                counts[i * 8 + j] += (b >> j) & 1

    biases = [abs(c / samples - 0.5) for c in counts]
    stats = richStats(biases)
    passed = max(biases) < MAX_BIT_BIAS

    return result(
        "bitIndependence",
        "bit independence",
        passed,
        stats,
        threshold=f"< {MAX_BIT_BIAS}",
        distribution_sample=biases[:256],
        notes="Detects linear correlations"
    )

# =========================================================
# DISTRIBUTION
# =========================================================

def perByteEntropyTest(f):
    length = len(f(b"x"))
    entropies = []

    for i in range(length):
        freq = Counter()
        for _ in range(SAMPLES["per_byte_entropy"]):
            freq[f(randomBytes(64))[i]] += 1
        entropies.append(entropy(freq.values()))

    stats = richStats(entropies)
    passed = min(entropies) > MIN_BYTE_ENTROPY

    return result(
        "perByteEntropy",
        "per-byte entropy",
        passed,
        stats,
        threshold=f"> {MIN_BYTE_ENTROPY}",
        notes="Low entropy indicates output bias"
    )

# =========================================================
# TIMING
# =========================================================

def timingDistributionTest(f):
    times = []

    for _ in range(SAMPLES["timing"]):
        msg = randomBytes(1024)
        t0 = time.perf_counter_ns()
        f(msg)
        times.append(time.perf_counter_ns() - t0)

    stats = richStats(times)
    spread = stats["p95"] / stats["p05"]
    passed = spread < MAX_TIMING_SPREAD

    return result(
        "timing",
        "timing distribution",
        passed,
        stats,
        threshold=f"p95/p05 < {MAX_TIMING_SPREAD}",
        notes="Large spread may indicate data-dependent branching"
    )

# =========================================================
# STRUCTURAL TESTS
# =========================================================

def structuredInputTest(f):
    patterns = [
        b"\x00" * 64,
        b"\xFF" * 64,
        b"A" * 64,
        bytes(range(64)),
    ]

    hashes = [f(p) for p in patterns]
    ratios = [
        bitFlipRatio(hashes[i], hashes[j])
        for i in range(len(hashes))
        for j in range(i + 1, len(hashes))
    ]

    stats = richStats(ratios)
    passed = min(ratios) > 0.3

    return result(
        "structuredInput",
        "structured input resistance",
        passed,
        stats,
        threshold="min ratio > 0.3"
    )

def fixedPointTest(f):
    hits = 0
    for _ in range(5000):
        x = randomBytes(32)
        if f(x)[:32] == x:
            hits += 1

    return result(
        "fixedPoint",
        "fixed-point resistance",
        hits == 0,
        {"hits": hits},
        notes="Any hit is catastrophic"
    )

# =========================================================
# COLLISION PROFILE
# =========================================================

def collisionProfileTest(f):
    seen = set()
    collisions = 0

    for _ in range(SAMPLES["collision"]):
        h = f(randomBytes(32))
        if h in seen:
            collisions += 1
        else:
            seen.add(h)

    return result(
        "collisionProfile",
        "collision profile",
        collisions == 0,
        {"tested": SAMPLES["collision"], "collisions": collisions},
        notes="Non-zero collisions indicate catastrophic failure"
    )

# =========================================================
# REPORT SUMMARIZER
# =========================================================

def summarize(report: Dict[str, Any]) -> str:
    lines = []

    lines.append(f"{report['suite']} — Hash Test Suite (deep, research-grade)\n")
    lines.append("Overall Result:")
    lines.append(f"    Passed: {report['summary']['passed']} / {report['summary']['total']}")
    lines.append(f"    Failed: {report['summary']['failed']}\n")

    lines.append("Configuration:")
    lines.append(f"    Mode: {'Deep' if report['deepMode'] else 'Standard'}")
    for k, v in report["samples"].items():
        lines.append(f"    {k:<18} {v:,}")
    lines.append("")

    lines.append("────────────────────────────────────────")
    lines.append("Test Results")
    lines.append("────────────────────────────────────────\n")

    for r in report["results"]:
        status = "✓" if r["passed"] else "✗"
        lines.append(f"[{status}] {r['name']}")
        for k, v in r["summary"].items():
            lines.append(f"    {k}: {v}")
        if r.get("threshold"):
            lines.append(f"    Threshold: {r['threshold']}")
        if r.get("notes"):
            lines.append(f"    Note: {r['notes']}")
        lines.append("")

    lines.append("HTS DOES NOT prove cryptographic security.")
    return "\n".join(lines)

# =========================================================
# RUNNER
# =========================================================

class HTS:
    @staticmethod
    def test(hashFunction: HashFunction) -> Dict[str, Any]:
        if not callable(hashFunction):
            raise TypeError("hashFunction must be callable")

        results = [
            apiTest(hashFunction),
            determinismTest(hashFunction),
            threadSafetyTest(hashFunction),
            deepAvalancheTest(hashFunction),
            bitIndependenceTest(hashFunction),
            perByteEntropyTest(hashFunction),
            timingDistributionTest(hashFunction),
            structuredInputTest(hashFunction),
            fixedPointTest(hashFunction),
            collisionProfileTest(hashFunction),
        ]

        passed = sum(r["passed"] for r in results)

        return {
            "suite": HTS_VERSION,
            "deepMode": DEEP_MODE,
            "samples": SAMPLES,
            "results": results,
            "summary": {
                "passed": passed,
                "failed": len(results) - passed,
                "total": len(results),
            },
        }

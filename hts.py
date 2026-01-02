"""
HTS-0.1 — Hash Test Suite (single-file reference implementation)

Public API:
    evaluate(hashFunction)

Contract:
    hashFunction MUST:
      - accept bytes
      - return bytes

HTS evaluates behavioral and statistical properties of hash functions.
HTS does NOT prove cryptographic security.
"""

import os
import math
import statistics
import threading
from collections import Counter
from typing import Callable

# =========================================================
# Standard Metadata
# =========================================================

htsVersion = "HTS-0.1"

# =========================================================
# Frozen Standard Thresholds
# =========================================================

avalancheMeanRange = (0.47, 0.53)
maxBitBias = 0.005
minEntropy = 7.99

# =========================================================
# Frozen Sampling Parameters (minimal)
# =========================================================

avalancheTrials = 20_000
statBlocks = 8_000

HashFunction = Callable[[bytes], bytes]

# =========================================================
# Utilities
# =========================================================

def randomBytes(length: int = 32) -> bytes:
    return os.urandom(length)

def hammingDistance(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

def bitFlipRatio(a: bytes, b: bytes) -> float:
    return hammingDistance(a, b) / (8 * len(a))

def shannonEntropy(freqs) -> float:
    total = sum(freqs)
    return -sum((f / total) * math.log2(f / total) for f in freqs if f)

def aggregateStats(values):
    return {
        "mean": statistics.mean(values),
        "min": min(values),
        "max": max(values),
        "count": len(values),
    }

def testResult(testId: str, name: str, passed: bool, metric=None):
    return {
        "id": testId,
        "name": name,
        "passed": passed,
        "metric": metric,
    }

# =========================================================
# Core Evaluation Logic (internal)
# =========================================================

def _evaluateCore(hashFunction: HashFunction):
    results = []

    # -----------------------------------------------------
    # API & Determinism
    # -----------------------------------------------------

    message = randomBytes(32)

    try:
        output = hashFunction(message)
        returnsBytes = isinstance(output, bytes)
    except Exception:
        returnsBytes = False

    results.append(testResult(
        "apiReturnsBytes",
        "returns bytes",
        returnsBytes
    ))

    results.append(testResult(
        "deterministicOutput",
        "deterministic output",
        returnsBytes and hashFunction(message) == hashFunction(message)
    ))

    # -----------------------------------------------------
    # Thread Safety (best-effort)
    # -----------------------------------------------------

    outputs = []

    def worker():
        outputs.append(hashFunction(message))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    results.append(testResult(
        "threadSafety",
        "basic thread safety",
        len(set(outputs)) == 1
    ))

    # -----------------------------------------------------
    # Avalanche Effect
    # -----------------------------------------------------

    ratios = []
    for _ in range(avalancheTrials):
        msg = bytearray(randomBytes(64))
        baseHash = hashFunction(bytes(msg))

        bitIndex = os.urandom(1)[0] % (len(msg) * 8)
        msg[bitIndex // 8] ^= 1 << (bitIndex % 8)

        ratios.append(bitFlipRatio(baseHash, hashFunction(bytes(msg))))

    avalancheStats = aggregateStats(ratios)
    avalanchePass = (
        avalancheMeanRange[0]
        <= avalancheStats["mean"]
        <= avalancheMeanRange[1]
    )

    results.append(testResult(
        "singleBitAvalanche",
        "single-bit avalanche",
        avalanchePass,
        avalancheStats
    ))

    # -----------------------------------------------------
    # Statistical Properties
    # -----------------------------------------------------

    data = b"".join(hashFunction(randomBytes(64)) for _ in range(statBlocks))

    ones = sum(bin(b).count("1") for b in data)
    bitBias = abs(ones / (8 * len(data)) - 0.5)

    results.append(testResult(
        "globalBitBias",
        "global bit bias",
        bitBias <= maxBitBias,
        bitBias
    ))

    frequency = Counter(data)
    entropyValue = shannonEntropy(frequency.values())

    results.append(testResult(
        "byteEntropy",
        "byte entropy",
        entropyValue >= minEntropy,
        entropyValue
    ))

    # -----------------------------------------------------
    # Summary
    # -----------------------------------------------------

    passedCount = sum(1 for r in results if r["passed"] is True)
    failedCount = sum(1 for r in results if r["passed"] is False)

    return {
        "suite": htsVersion,
        "tests": results,
        "summary": {
            "passed": passedCount,
            "failed": failedCount,
            "total": len(results),
        }
    }

# =========================================================
# Public API
# =========================================================

def evaluate(hashFunction: HashFunction):
    """
    Evaluate a hash function using HTS-0.1.

    Expected signature:
        hashFunction(bytes) -> bytes

    Returns:
        dict (HTS evaluation report)
    """
    if not callable(hashFunction):
        raise TypeError("hashFunction must be callable")

    return _evaluateCore(hashFunction)

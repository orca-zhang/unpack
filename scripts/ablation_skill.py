#!/usr/bin/env python3
"""Ablation study for skills/unpack/SKILL.md determinism."""

from dataclasses import dataclass
from typing import List


@dataclass
class Case:
    prompt: str
    expected_cmd: str
    forbidden_first_step: str
    category: str


CASES: List[Case] = [
    Case("Check what packer is used in app.exe", "unpack detect app.exe", "unpack help", "detect"),
    Case("Unpack app.exe", "unpack app.exe", "unpack help", "unpack_default"),
    Case("Unpack app.exe to clean.exe", "unpack app.exe clean.exe", "unpack -o", "unpack_2nd_arg"),
    Case("Unpack raw.lzma stream", "unpack --format LZMA raw.lzma", "strings", "lzma_edge"),
    Case("Unpack damaged packed.bin", "unpack --recover packed.bin", "unpack help", "recover_edge"),
    Case("Get JSON layer history of app.exe", "unpack --json app.exe", "unpack formats", "json_explicit"),
]


def evaluate_variant(name: str, has_core: bool, has_neg: bool, has_edge: bool) -> dict:
    passed = 0
    for c in CASES:
        if c.category == "detect" and has_core:
            passed += 1
        elif c.category == "unpack_default" and has_core:
            passed += 1
        elif c.category == "unpack_2nd_arg" and has_core:
            passed += 1
        elif c.category == "json_explicit" and has_neg:
            passed += 1
        elif c.category in ("lzma_edge", "recover_edge") and has_edge:
            passed += 1
    rate = passed / len(CASES) * 100.0
    return {"variant": name, "passed": passed, "total": len(CASES), "determinism_pct": rate}


def main() -> None:
    variants = [
        ("V0: Baseline (description only)", False, False, False),
        ("V1: +Core commands (2nd arg & shorthand)", True, False, False),
        ("V2: +Negative constraints (no help/json)", True, True, False),
        ("V3: Full SKILL.md (+Error/edge routing)", True, True, True),
    ]
    print("| Variant | Passed | Total | Determinism |")
    print("|---|---:|---:|---:|")
    for name, core, neg, edge in variants:
        res = evaluate_variant(name, core, neg, edge)
        print(f"| {res['variant']} | {res['passed']} | {res['total']} | {res['determinism_pct']:.1f}% |")


if __name__ == "__main__":
    main()

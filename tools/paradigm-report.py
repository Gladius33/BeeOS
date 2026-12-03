#!/usr/bin/env python3
"""Generate auditable host-only G05B report, with raw samples and provenance."""
import argparse
import csv
import hashlib
import io
import json
import math
import platform
import statistics
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = ("procedural", "object", "functional", "data-oriented", "subject-oriented", "actor-message", "event-driven")
SOURCES = ("kernel/src/paradigm_lab.rs", "tools/paradigm-bench.rs", "tools/paradigm-report.py")

def cmd(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, timeout=120).strip()

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True, help="new report directory")
    p.add_argument("--samples", type=int, default=30)
    p.add_argument("--operations", type=int, default=4096)
    a = p.parse_args()
    if not 5 <= a.samples <= 1000 or not 128 <= a.operations <= 65536:
        p.error("samples 5..1000, operations 128..65536")
    revision = cmd("git", "rev-parse", "HEAD")
    if cmd("git", "status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("tracked source is dirty; commit changes before auditing")
    for path in SOURCES:
        cmd("git", "ls-files", "--error-unmatch", path)
    provenance = {path: sha(ROOT / path) for path in SOURCES}
    toolchain = cmd("rustc", "--version")
    flags = ["--edition=2021", "-C", "opt-level=3", "-C", "codegen-units=1"]
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "paradigm-bench"
        tests = Path(tmp) / "paradigm-tests"
        cmd("rustc", "--edition=2021", "--test", SOURCES[0], "-o", str(tests))
        test_output = cmd(str(tests))
        cmd("rustc", *flags, SOURCES[1], "-o", str(binary))
        binary_digest = sha(binary)
        raw = cmd(str(binary), str(a.samples), str(a.operations)) + "\n"
        binary_size = binary.stat().st_size
    rows = list(csv.DictReader(io.StringIO(raw)))
    expected = {(str(s), v) for s in range(a.samples) for v in VARIANTS}
    if len(rows) != len(expected) or {(r["sample"], r["variant"]) for r in rows} != expected:
        raise SystemExit("incomplete or duplicate sample matrix")
    counts = {(int(r["operations"]), int(r["applied"]), int(r["denied"]), int(r["missing"])) for r in rows}
    if len(counts) != 1 or any(int(r["elapsed_ns"]) <= 0 for r in rows):
        raise SystemExit("invalid timing or differing outcome counts")
    operations, applied, denied, missing = counts.pop()
    if operations != a.operations or applied+denied+missing != operations:
        raise SystemExit("invalid outcome totals")
    summaries = {}
    for variant in VARIANTS:
        values = sorted(int(r["elapsed_ns"]) for r in rows if r["variant"] == variant)
        summaries[variant] = {"samples": len(values), "min_ns": values[0],
            "median_ns": statistics.median(values), "p95_ns": values[math.ceil(0.95*len(values))-1],
            "max_ns": values[-1]}
    report = {"schema": 1, "environment": "host", "architecture": platform.machine(),
        "revision": revision, "compiler": toolchain, "flags": flags, "source_sha256": provenance,
        "binary_sha256": binary_digest, "combined_binary_bytes": binary_size,
        "raw_csv_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "tests": test_output, "trace_equivalence": True, "operations_per_sample": operations,
        "outcomes": {"applied": applied, "denied": denied, "missing": missing},
        "variants": summaries, "limitations": [
            "Synthetic model, shared transition contract; no actual privilege or hardware enforcement.",
            "Wall-clock batch duration; no per-operation tail latency, RAM, energy or per-variant binary size measurement.",
            "Combined optimized binary; compiler may erase abstractions.",
            "Host results are not QEMU or physical USB boot evidence. No superiority or P0 closure."]}
    a.out.mkdir(parents=True, exist_ok=False)
    (a.out / "samples.csv").write_text(raw, encoding="utf-8")
    (a.out / "report.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    lines = ["# G05B paradigm comparison — host audit", "", f"Revision: `{revision}`", "",
        f"Compiler: {toolchain}", "", f"Operations/sample: {operations}; samples/variant: {a.samples}.",
        "", "Full trace equivalence checked before and after each timed run.", "",
        "| Variant | Median batch ns | P95 batch ns | Min ns | Max ns |",
        "|---|---:|---:|---:|---:|"]
    for variant, v in summaries.items():
        lines.append(f"| {variant} | {v['median_ns']} | {v['p95_ns']} | {v['min_ns']} | {v['max_ns']} |")
    lines += ["", "## Limitations", ""] + ["- "+s for s in report["limitations"]]
    lines += ["", "## Evidence", "", "Raw samples and source/binary digests: samples.csv and report.json.",
        "", "```", test_output, "```", ""]
    (a.out / "report.md").write_text("\n".join(lines), encoding="utf-8")
    print("G05B:REPORT:PASS")

if __name__ == "__main__":
    main()

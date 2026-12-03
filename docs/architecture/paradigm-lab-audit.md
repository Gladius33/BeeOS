# G05B — Rust programming-paradigm laboratory and physical audit plan

Status: experimental branch only. No production adoption or physical hardware qualification. A standalone UEFI removable-media prototype has passed OVMF/QEMU; it is not Bee Core.
The research question is how to organize ordinary Rust programs, not how to create a language.
No custom compiler, interpreter, BSL syntax or runtime is required.

## Comparison contract
Seven initial variants are implemented in kernel/src/paradigm_lab.rs: procedural,
object-style (struct/impl), functional fold, data-oriented columns, and subject-oriented
typed task binding, synchronous actor-message dispatch and event-driven dispatch. They share the exact transition contract, input sequence and
evidence output. The host runner checks full traces and final states, not just totals.
This first experiment isolates orchestration/layout costs; it does not establish
a general paradigm, security enforcement or algorithmic superiority.

Extend the matrix as warranted: actors/message passing, event-driven,
state-machine/typestate, ECS, capability-centric, declarative dependency graphs,
and hybrids. Compare alternatives for each subsystem rather than replacing the
whole kernel. Preserve the existing implementation as control, including for
previously implemented subsystems where a measurable benefit is plausible.
Record rejected variants and negative results. No mandatory adoption.
Each candidate must have identical functional/security acceptance criteria,
bounded resource usage and adversarial tests before benchmarking.

## Report procedure
Run from a clean checkout with Rust 1.85.1 (or record an explicitly selected version):
    RUSTUP_TOOLCHAIN=1.85.1 python3 tools/paradigm-report.py --out build/g05b-audit
The directory must not exist. Outputs: samples.csv, report.json, report.md.
The report records checked source hashes, commit, compiler and flags, raw CSV hash,
combined executable size, exact trace agreement, test output and timing distribution.
The initial report measures wall-clock batch time only; memory, per-variant binary size,
concurrency, power and actual hardware effects remain unmeasured.

## USB qualification design (partially implemented)
1. Keep the research branch separate and periodically update it from reviewed main
   without overwriting experiment results. Never use an experimental image as production.
2. Build a single read-only bootable x86-64 USB image with a menu: baseline,
   each equivalent qualified candidate, and optional run-all with isolated resets.
   Prefer UEFI removable-media boot and a legacy BIOS option only if required.
   No firmware settings changed automatically. No installation or access to host disks.
3. Before release, test the exact image hash in QEMU using UEFI and, if offered, BIOS.
   Validate boot menu selection, bounded execution, negative tests, output and reset.
   Existing QEMU-only EDU/VT-d fixture images must never be copied into a physical USB.
4. The physical experiment must initially be pure computation in reserved RAM:
   no DMA programming, device reassignment, disk writes, privileged destructive tests,
   network traffic, persistent telemetry or host-system modification. Do not equate
   physical CPU execution with validated IOMMU/Triphylax hardware enforcement.
   Add hardware-dependent tests only after explicit safety review and applicable P0 gates.
5. Collect results via an on-screen/serial output or explicitly authorized export
   to the dedicated test USB partition once a safe storage path exists. No automatic
   export, no machine serial numbers, MACs, hostnames or personal data.
6. Record image SHA-256, source revision, build toolchain, firmware/CPU class (no unique
   identifiers), RAM, boot mode, selected variant, workload ID, sample order, raw timings,
   memory high-water mark if measured, errors, timeouts, resets, and exact test outcomes.
   Distinguish unsupported, skipped, failed and passed. Never infer a pass from absence
   of a fault. Include limitations and separate host/QEMU/physical evidence.
7. Provide a reproducible image build, checksum, safe removable-device selection
   instructions and an audit report for each release. A physical report requires
   actual user-run observations; it cannot be produced from CI alone.

## Decision gate
For a proposed subsystem change, define acceptance budgets and equivalence before
measuring. Use repeated paired measurements on the same PC, rotate order,
report distributions and noise; do not compare absolute TCG timings with physical
timings. Measure RAM/stack/heap separately, and per-variant binary sizes with equivalent
compiler flags; measure maintenance effort on controlled changes. No change to the
production security backlog, Triphylax authorities or core roadmap without reviewed
evidence. Keep experimental work off the mandatory G05A/G05 critical path.

## Observed evidence — 2026-12-03

CI 47162080885 at a2e7c1d: host-tests, boot-qemu and paradigm-uefi passed. Host tests: 213 passed, including five standalone model tests. Seven variants, 30 samples of 4096 operations each. Median batch ns: procedural 15518; object 15262.5; functional 33971; data-oriented 12556; subject-oriented 19478.5; actor-message 23046.5; event-driven 18096.5. This is a shared synthetic contract, not an architecture-wide result. Actor and event dispatch are synchronous, not actual concurrent runtimes. Results can vary by runner and compiler.

The UEFI image is a standalone no_std application, not the kernel. It runs seven variants in order on 128 fixed requests, checks exact trace equivalence and prints ordered pass markers. OVMF/QEMU verified the exact read-only image, and its SHA-256 remained unchanged. Artifacts: host audit 15754946538, experimental UEFI image 15754201790. The image includes source revision, compiler, checksums, serial log and QEMU audit JSON. No internal disk access by the application, no device reassignment, no network or firmware changes. The firmware itself is outside the experiment's guarantees. No physical boot, selectable menu, physical timing, persistence or secure-boot signature is qualified yet. Do not mix with QEMU-only EDU/VT-d images.
